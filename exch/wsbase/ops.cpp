// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <atomic>
#include <climits>
#include <compare>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <list>
#include <mutex>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>
#include <libHX/ctype_helper.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <gromox/ab_tree.hpp>
#include <gromox/algorithm.hpp>
#include <gromox/clock.hpp>
#include <gromox/element_data.hpp>
#include <gromox/fileio.h>
#include <gromox/freebusy.hpp>
#include <gromox/ical.hpp>
#include <gromox/json.hpp>
#include <gromox/mapitags.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/namedtags.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include <gromox/vcard.hpp>
#include "exceptions.hpp"
#include "ops.hpp"
#include "search.hpp"

namespace gromox::wsbase::Requests {

using namespace gromox;
using namespace gromox::wsbase::Exceptions;
using namespace gromox::wsbase::Structures;

static inline std::string &tolower_inplace(std::string &str)
{
	std::transform(str.begin(), str.end(), str.begin(), HX_tolower);
	return str;
}

/**
 * @brief      Returns whether a folder is a calendar folder
 */
bool isCalendar(const context &ctx, const std::string &dir,
    uint64_t fid)
{
	static constexpr proptag_t tags[] = {PR_CONTAINER_CLASS};
	auto cls = ctx.getFolderProps(dir, fid, tags).get<const char>(PR_CONTAINER_CLASS);
	return cls != nullptr && class_match_prefix(cls, "IPF.Appointment") == 0;
}

/**
 * @brief      Returns the rights of the user on a folder for reading its items
 *
 * frightsFreeBusySimple and frightsFreeBusyDetailed only grant access to
 * the items of calendar folders. Without frightsReadAny they are removed
 * from the rights on any other folder. frightsReadAny grants more than
 * both on every folder, so with it the rights are returned unchanged and
 * the folder class is not looked up.
 */
uint32_t itemRights(const context &ctx, const std::string &dir,
    uint64_t fid)
{
	auto rights = ctx.permissions(dir, fid);
	if (rights & frightsReadAny)
		return rights;
	if (rights & fbRights && !isCalendar(ctx, dir, fid))
		rights &= ~fbRights;
	return rights;
}

/**
 * @brief      Get the property tags a restriction leaf tests
 *
 * @return     Number of tags stored in @p tags
 */
static size_t leafTags(RESTRICTION &r, proptag_t *tags[2])
{
	switch (r.rt) {
	case mapi_rtype::content:
		tags[0] = &r.cont->proptag;
		return 1;
	case mapi_rtype::property:
		tags[0] = &r.prop->proptag;
		return 1;
	case mapi_rtype::propcmp:
		tags[0] = &r.pcmp->proptag1;
		tags[1] = &r.pcmp->proptag2;
		return 2;
	case mapi_rtype::bitmask:
		tags[0] = &r.bm->proptag;
		return 1;
	case mapi_rtype::exist:
		tags[0] = &r.exist->proptag;
		return 1;
	default:
		return 0;
	}
}

/**
 * @brief      Copy a restriction leaf so its tags can be changed
 */
static RESTRICTION copyLeaf(const RESTRICTION &r)
{
	RESTRICTION c;
	c.rt = r.rt;
	switch (r.rt) {
	case mapi_rtype::content:
		c.cont = context::construct<RESTRICTION_CONTENT>(*r.cont);
		break;
	case mapi_rtype::property:
		c.prop = context::construct<RESTRICTION_PROPERTY>(*r.prop);
		break;
	case mapi_rtype::propcmp:
		c.pcmp = context::construct<RESTRICTION_PROPCOMPARE>(*r.pcmp);
		break;
	case mapi_rtype::bitmask:
		c.bm = context::construct<RESTRICTION_BITMASK>(*r.bm);
		break;
	default:
		c.exist = context::construct<RESTRICTION_EXIST>(*r.exist);
		break;
	}
	return c;
}

/**
 * @brief      Build a restriction matching the private or the public items
 *
 * Private items have PR_SENSITIVITY set to SENSITIVITY_PRIVATE, public
 * items are all others.
 */
static RESTRICTION *matchPrivate(bool priv)
{
	auto eq = context::construct<RESTRICTION_PROPERTY>();
	eq->relop = priv ? relop::eq : relop::ne;
	eq->proptag = eq->propval.proptag = PR_SENSITIVITY;
	eq->propval.pvalue = context::construct<uint32_t>(SENSITIVITY_PRIVATE);
	auto res = context::construct<RESTRICTION>();
	res->rt = mapi_rtype::property;
	res->prop = eq;
	return res;
}

/**
 * @brief      Limit a restriction to the properties the reader may read
 *
 * A property that the reader may not read in an item is treated as absent
 * from that item, so the result never depends on its value.
 *
 * - A node on a property that is readable in no item gets property ID 0
 *   in its tag. No message has a property with that ID.
 * - A node on a property that is readable in public items only, see
 *   sShape::Query, becomes (public AND node) OR (private AND node0). In
 *   node0 that property has ID 0.
 * - A node that tests no single property is replaced by RES_EXIST on
 *   property ID 0, which matches no item, unless the reader may read
 *   every property of every item. tRestriction builds no such nodes.
 *   The AQS translator of EWS builds RES_SUBRESTRICTION nodes for the
 *   recipients and the attachments of an item. They are replaced as
 *   well. For a reader with limited rights such a node is false for
 *   every item, and its negation is true for every item.
 */
static void limitRestriction(const sShape &shape, RESTRICTION &r)
{
	switch (r.rt) {
	case mapi_rtype::r_and:
	case mapi_rtype::r_or:
		for (auto &sub : *r.andor)
			limitRestriction(shape, sub);
		return;
	case mapi_rtype::r_not:
		return limitRestriction(shape, r.xnot->res);
	default:
		break;
	}
	proptag_t *tags[2];
	auto n = leafTags(r, tags);
	if (n == 0) {
		if (!shape.allReadable()) {
			r.rt = mapi_rtype::exist;
			r.exist = context::construct<RESTRICTION_EXIST>();
		}
		return;
	}
	bool publicOnly = false;
	for (size_t i = 0; i < n; ++i) {
		auto q = shape.queryable(*tags[i]);
		if (q == sShape::Query::none)
			*tags[i] = PROP_TAG(PROP_TYPE(*tags[i]), 0);
		else if (q == sShape::Query::publicOnly)
			publicOnly = true;
	}
	if (!publicOnly)
		return;
	auto node0 = context::construct<RESTRICTION>(copyLeaf(r));
	n = leafTags(*node0, tags);
	for (size_t i = 0; i < n; ++i)
		if (shape.queryable(*tags[i]) == sShape::Query::publicOnly)
			*tags[i] = PROP_TAG(PROP_TYPE(*tags[i]), 0);
	auto node = context::construct<RESTRICTION>(r);
	r = *tRestriction::any(tRestriction::all(matchPrivate(false), node),
	    tRestriction::all(matchPrivate(true), node0));
}

/**
 * @brief      Limit filter and sort order to the properties the reader may read
 *
 * The filter is edited by limitRestriction(). Each sort key is handled
 * by the items in which the reader may read its property, see
 * sShape::Query.
 *
 * - In all items: the key is kept.
 * - In public items only: the key is kept. Private items then come from
 *   a table of their own, sorted by the keys readable in all items, and
 *   are listed after the others.
 * - In no item: the key is removed.
 *
 * Private items never reveal more than public ones, so no key is readable
 * in private items only.
 *
 * @param      shape     Shape restricted to the folder
 * @param      res       Restriction to limit
 * @param      sort      Sort order to limit
 * @param      privSort  Set to the order of the private items
 *
 * @return     Whether private items need a table of their own
 */
static bool limitQuery(const sShape &shape, RESTRICTION *&res,
    SORTORDER_SET *&sort, SORTORDER_SET *&privSort)
{
	privSort = nullptr;
	if (res != nullptr)
		limitRestriction(shape, *res);
	if (sort == nullptr)
		return false;
	auto keep   = context::construct<SORTORDER_SET>();
	keep->psort = context::alloc<SORT_ORDER>(sort->count);
	auto priv   = context::construct<SORTORDER_SET>();
	priv->psort = context::alloc<SORT_ORDER>(sort->count);
	for (const auto &key : *sort) {
		auto q = shape.queryable(PROP_TAG(key.type, key.propid));
		if (q == sShape::Query::none)
			continue;
		keep->psort[keep->count++] = key;
		if (q == sShape::Query::all)
			priv->psort[priv->count++] = key;
	}
	sort = keep->count > 0 ? keep : nullptr;
	if (priv->count == keep->count)
		return false;
	privSort = priv->count > 0 ? priv : nullptr;
	return true;
}

/**
 * @brief      Search grommunio-web's recipient history for FindPeople matches
 *
 * FindPeople's QuerySources typically ask for both "Directory", referring the
 * ab_tree GAL and handled by the caller, and "Mailbox", referring to people
 * the user has actually corresponded with, regardless of whether they are in
 * any directory. Gromox itself does not track recently-used recipients.
 *
 * g-web maintains PSETID_Gromox:websettings_recipienthistory as a JSON blob of
 * {display_name, smtp_address, count, last_used} entries, updated whenever the
 * user sends mail. Reusing it here means Outlook's autocomplete benefits from
 * the exact same history that g-web webapp already builds, it just never gets
 * contributed to by non-gweb send actions.
 */
void findpeople_search_recipient_history(const context &ctx,
    const std::string &query, std::vector<tPersona> &out) try
{
	const char *user = znul(ctx.auth_info().username);
	std::string dir = ctx.get_maildir(user);
	const property_name propNames[] = {{MNID_STRING, PSETID_Gromox, 0, deconst("websettings_recipienthistory")}};
	PROPID_ARRAY propIds = ctx.getNamedPropIds(dir, propNames);
	if (propIds.size() != 1)
		return;
	const proptag_t tag = PROP_TAG(PT_UNICODE, propIds[0]);
	TPROPVAL_ARRAY props;
	if (!ctx.be().exmdb.get_store_properties(dir.c_str(), CP_ACP, {&tag, 1}, &props))
		return;
	auto json_str = props.get<const char>(tag);
	if (json_str == nullptr || *json_str == '\0')
		return;
	Json::Value root;
	if (!gromox::str_to_json(json_str, root) || !root.isMember("recipients"))
		return;

	for (const auto &entry : root["recipients"]) {
		auto name  = entry.get("display_name", "").asString();
		auto email = entry.get("smtp_address", "").asString();
		if (email.empty())
			continue;
		if (strcasestr(name.c_str(), query.c_str()) == nullptr &&
		    strcasestr(email.c_str(), query.c_str()) == nullptr)
			continue;

		tPersona persona;
		persona.PersonaType = "Person";
		if (!name.empty()) {
			persona.DisplayName = name;
			/*
			 * Outlook Mac's FindPeople request explicitly asks for
			 * persona:GivenName/persona:Surname
			 * (AdditionalProperties). Exchange always sends both,
			 * even for a simple two-word display name. Leaving
			 * them unset might cause Outlook to silently drop the
			 * whole persona since it asked for fields that never
			 * show up in the response.
			 */
			auto space = name.find(' ');
			if (space != std::string::npos) {
				persona.GivenName = name.substr(0, space);
				persona.Surname = name.substr(space + 1);
			} else {
				persona.GivenName = name;
			}
		}

		tEmailAddressType addr;
		addr.Name = persona.DisplayName;
		addr.EmailAddress = email;
		addr.RoutingType  = "SMTP";
		addr.MailboxType  = Enum::Mailbox;
		persona.EmailAddress = std::move(addr);

		tPersonaId pid;
		pid.Id = base64_encode(email);
		persona.PersonaId = std::move(pid);
		persona.RelevanceScore = std::min(entry.get("count", 1).asUInt(),
		                         static_cast<unsigned int>(INT32_MAX));
		out.emplace_back(std::move(persona));
	}
} catch (const std::exception &e) {
	mlog(LV_ERR, "%s: %s", __func__, e.what());
}

/**
 * @brief      Search the requesting user's own Contacts folder for FindPeople matches
 *
 * This function will match PR_DISPLAY_NAME or any of Email1/2/3EmailAddress by
 * substring, using the same restriction as g-web's own ResolveNamesModule::
 * searchContactsFolders()/getAmbigiousContactRestriction().
 */
static void findpeople_search_contacts(const context &ctx,
    const std::string &query, std::vector<tPersona> &out) try
{
	if (query.empty())
		return;
	const char *user = znul(ctx.auth_info().username);
	std::string dir = ctx.get_maildir(user);

	std::array<PROPERTY_NAME, 3> names = {NtEmailAddress1, NtEmailAddress2, NtEmailAddress3};
	PROPID_ARRAY propIds = ctx.getNamedPropIds(dir, names);
	if (propIds.size() != names.size())
		return;
	std::array<proptag_t, 3> emailTags = {PROP_TAG(PT_UNICODE, propIds[0]),
		PROP_TAG(PT_UNICODE, propIds[1]), PROP_TAG(PT_UNICODE, propIds[2])};

	TAGGED_PROPVAL matchValue = {0, deconst(query.c_str())};
	std::array<RESTRICTION_CONTENT, 4> contentRestrictions{};
	std::array<RESTRICTION, 4> childRestrictions{};
	contentRestrictions[0].fuzzy_level = FL_SUBSTRING | FL_IGNORECASE;
	contentRestrictions[0].proptag = PR_DISPLAY_NAME;
	contentRestrictions[0].propval.proptag = PR_DISPLAY_NAME;
	contentRestrictions[0].propval.pvalue = matchValue.pvalue;
	childRestrictions[0].rt = RES_CONTENT;
	childRestrictions[0].cont = &contentRestrictions[0];
	for (size_t i = 0; i < emailTags.size(); ++i) {
		auto &cr = contentRestrictions[i + 1];
		cr.fuzzy_level = FL_SUBSTRING | FL_IGNORECASE;
		cr.proptag = emailTags[i];
		cr.propval.proptag = emailTags[i];
		cr.propval.pvalue = matchValue.pvalue;
		childRestrictions[i + 1].rt = RES_CONTENT;
		childRestrictions[i + 1].cont = &cr;
	}
	RESTRICTION_AND_OR orGroup = {static_cast<uint32_t>(childRestrictions.size()), childRestrictions.data()};
	RESTRICTION restriction = {RES_OR, {&orGroup}};

	uint32_t tableId = 0, rowCount = 0;
	eid_t contactsFid(1, PRIVATE_FID_CONTACTS);
	if (!ctx.be().exmdb.load_content_table(dir.c_str(), CP_ACP,
	    contactsFid, nullptr, TABLE_FLAG_NONOTIFICATIONS, &restriction,
	    nullptr, &tableId, &rowCount))
		return;
	auto cl_tbl = HX::make_scope_exit([&]() {
		ctx.be().exmdb.unload_table(dir.c_str(), tableId);
	});
	if (rowCount == 0)
		return;

	static constexpr uint32_t maxResults = 50;
	std::array<proptag_t, 4> cols = {PR_DISPLAY_NAME, emailTags[0], emailTags[1], emailTags[2]};
	TARRAY_SET rows{};
	if (!ctx.be().exmdb.query_table(dir.c_str(), nullptr, CP_ACP,
	    tableId, cols, 0, std::min(rowCount, maxResults), &rows))
		return;

	for (const auto &row : rows) {
		auto name = row.get<const char>(PR_DISPLAY_NAME);
		const char *email = nullptr;
		for (auto tag : emailTags) {
			email = row.get<const char>(tag);
			if (email != nullptr && *email != '\0')
				break;
		}
		if (email == nullptr || *email == '\0')
			continue;

		std::string dispName = name != nullptr ? name : "";
		tPersona persona;
		persona.PersonaType = "Person";
		if (!dispName.empty()) {
			persona.DisplayName = dispName;
			auto space = dispName.find(' ');
			if (space != std::string::npos) {
				persona.GivenName = dispName.substr(0, space);
				persona.Surname = dispName.substr(space + 1);
			} else {
				persona.GivenName = dispName;
			}
		}

		tEmailAddressType addr;
		addr.Name = persona.DisplayName;
		addr.EmailAddress = email;
		addr.RoutingType  = "SMTP";
		addr.MailboxType  = Enum::Mailbox;
		persona.EmailAddress = std::move(addr);

		tPersonaId pid;
		pid.Id = base64_encode(email);
		persona.PersonaId = std::move(pid);
		persona.RelevanceScore = 1;
		out.emplace_back(std::move(persona));
	}
} catch (const std::exception &e) {
	mlog(LV_ERR, "%s: %s", __func__, e.what());
}

/**
 * @brief      Process FindPeople
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mFindPeopleResponse execute(mFindPeopleRequest &&request, const context &ctx)
{
	mFindPeopleResponse data;
	auto &msg = data;
	const char *user = znul(ctx.auth_info().username);
	const char *at = strchr(user, '@');
	std::string domain = at ? at + 1 : user;

	std::vector<ab_tree::minid> results;
	try {
		uint32_t domId = ctx.getAccountId(domain, true);
		auto base = ab_tree::AB.get(-static_cast<int32_t>(domId));
		if (base && ab_tree::resolvename(*base, request.QueryString.c_str(), results)) {
			for (auto mid : results) {
				ab_tree::ab_node node(base.get(), mid);
				tPersona persona;
				std::string val;
				/*
				 * Outlook Mac silently discards personas with
				 * no PersonaType, even when DisplayName/
				 * EmailAddress are populated - it has no way
				 * to classify the suggestion, so it never
				 * offers it in the autocomplete list.
				 */
				persona.PersonaType = "Person";
				if (node.fetch_prop(PR_DISPLAY_NAME, val) == ecSuccess)
					persona.DisplayName = std::move(val);
				if (node.fetch_prop(PR_GIVEN_NAME, val) == ecSuccess)
					persona.GivenName = std::move(val);
				if (node.fetch_prop(PR_SURNAME, val) == ecSuccess)
					persona.Surname = std::move(val);
				std::string email;
				if (node.fetch_prop(PR_SMTP_ADDRESS, email) == ecSuccess) {
					tEmailAddressType addr;
					addr.Name         = persona.DisplayName;
					addr.EmailAddress = email;
					addr.RoutingType  = "SMTP";
					addr.MailboxType  = Enum::Mailbox;
					persona.EmailAddress = std::move(addr);
					/*
					 * Exchange also always includes a PersonaId.
					 * This will not be a real MAPI EntryID here,
					 * just a stable opaque handle derived from the
					 * address, enough for Outlook to accept the
					 * entry as resolvable/insertable.
					 */
					tPersonaId pid;
					pid.Id = base64_encode(std::move(email));
					persona.PersonaId = std::move(pid);
					persona.RelevanceScore = INT32_MAX;
				}
				if (node.fetch_prop(PR_TITLE, val) == ecSuccess)
					persona.Title = std::move(val);
				if (node.fetch_prop(PR_NICKNAME, val) == ecSuccess)
					persona.Nickname = std::move(val);
				if (node.fetch_prop(PR_PRIMARY_TELEPHONE_NUMBER, val) == ecSuccess)
					persona.BusinessPhoneNumber = std::move(val);
				if (node.fetch_prop(PR_MOBILE_TELEPHONE_NUMBER, val) == ecSuccess)
					persona.MobilePhoneNumber = std::move(val);
				if (node.fetch_prop(PR_HOME_ADDRESS_STREET, val) == ecSuccess)
					persona.HomeAddress = std::move(val);
				if (node.fetch_prop(PR_COMMENT, val) == ecSuccess)
					persona.Comment = std::move(val);
				if (persona.DisplayName || persona.EmailAddress ||
				    persona.Title || persona.Nickname ||
				    persona.BusinessPhoneNumber ||
				    persona.MobilePhoneNumber ||
				    persona.HomeAddress || persona.Comment) {
					if (!msg.People)
						msg.People.emplace();
					msg.People->emplace_back(std::move(persona));
				}
			}
		}

		/* Merge in "Mailbox" source results */
		std::vector<tPersona> history;
		findpeople_search_recipient_history(ctx, request.QueryString, history);
		findpeople_search_contacts(ctx, request.QueryString, history);
		if (!history.empty()) {
			if (!msg.People)
				msg.People.emplace();
			auto &people = *msg.People;
			for (auto &persona : history) {
				const std::string *addr = persona.EmailAddress ? &*persona.EmailAddress->EmailAddress : nullptr;
				bool dup = addr && std::any_of(people.begin(), people.end(),
				           [&](const tPersona &p) {
				                   return p.EmailAddress && p.EmailAddress->EmailAddress &&
				                          strcasecmp(p.EmailAddress->EmailAddress->c_str(), addr->c_str()) == 0;
				           });
				if (!dup)
					people.emplace_back(std::move(persona));
			}
		}
		if (msg.People) {
			msg.TotalNumberOfPeopleInView = msg.People->size();
			/*
			 * Outlook Mac's autocomplete always requests a paged
			 * view (IndexedPageItemView). Capturing Exchange shows
			 * EXC always includes FirstMatchingRowIndex/
			 * FirstLoadedRowIndex alongside
			 * TotalNumberOfPeopleInView, even for a single-page
			 * result. We do not implement actual paging, so both
			 * are always the start of (and only) page.
			 */
			msg.FirstMatchingRowIndex = 0;
			msg.FirstLoadedRowIndex = 0;
		}
	} catch (const mb_error &err) {
		mFindPeopleResponse errdata(err);
		return errdata;
	}

	msg.success();
	return data;
}

/**
 * @brief      Process CreateFolder
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mCreateFolderResponse execute(mCreateFolderRequest &&request, const context &ctx)
{
	mCreateFolderResponse data;

	sFolderSpec parent = ctx.resolveFolder(request.ParentFolderId.FolderId);
	std::string dir = ctx.getDir(parent);
	bool hasAccess = ctx.permissions(dir, parent.folderId);

	for (const sFolder &folder : request.Folders) try {
		if (!hasAccess)
			throw mb_error::AccessDenied(E3191);
		mCreateFolderResponseMessage msg;
		msg.Folders.emplace_back(ctx.create(dir, parent, folder));
		data.ResponseMessages.emplace_back(std::move(msg)).success();
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

static void updateOccRef(const context &ctx, const tItemId &refId,
    uint32_t resp, bool send_message, std::optional<sOccurrenceId> &declinedOcc)
{
	sOccurrenceId oid(refId.Id.data(), refId.Id.size());
	sFolderSpec pf = ctx.resolveFolder(oid);
	std::string rdir = ctx.getDir(pf);
	ctx.validate(rdir, oid);
	auto rights = ctx.permissions(rdir, pf.folderId);
	if (!(rights & frightsEditAny))
		throw mb_error::AccessDenied(E3525);
	/* The response is built from the content of the referenced item */
	if (!(rights & frightsReadAny))
		throw mb_error::AccessDenied(E3602);
	ctx.assertCanReadPrivate(rdir, pf, rights, oid.messageId());
	ctx.checkOccurrence(rdir, oid.messageId(), oid.basedate);
	/* A declined occurrence goes once the reply is out */
	if (resp == respDeclined && send_message) {
		if (!(rights & frightsDeleteAny))
			throw mb_error::AccessDenied(E3131);
		declinedOcc.emplace(oid);
		return;
	}
	uint64_t now = rop_util_current_nttime();
	/* An occurrence has no intended status of its own. Take it from the series. */
	uint32_t busy = ctx.busyForResponse(rdir, oid.messageId(), resp);
	auto pid = [&](const PROPERTY_NAME &name) {
		return ctx.getNamedPropId(rdir, name, true);
	};
	TAGGED_PROPVAL props[] = {
		{PROP_TAG(PT_LONG, pid(NtResponseStatus)), &resp},
		{PROP_TAG(PT_SYSTIME, pid(NtAppointmentReplyTime)), &now},
		{PROP_TAG(PT_LONG, pid(NtBusyStatus)), &busy},
	};
	const TPROPVAL_ARRAY proplist{std::size(props), props};
	ctx.updateOccurrence(rdir, pf.folderId, oid.messageId(),
		oid.basedate, proplist, {});
}

/**
 * @brief      Put the current ChangeKey of a message into its response item
 *
 * @param      ctx   Request context
 * @param      dir   Store directory
 * @param      mid   Message ID
 * @param      item  Response item of the message
 */
static void refresh_changekey(const context &ctx, const std::string &dir,
    uint64_t mid, sItem &item) try
{
	auto ck = ctx.getItemProp<const BINARY>(dir, mid, PR_CHANGE_KEY);
	if (ck == nullptr)
		return;
	std::visit([&](auto &i) {
		if constexpr (std::is_base_of_v<tItem, std::decay_t<decltype(i)>>)
			if (i.ItemId)
				i.ItemId->ChangeKey.emplace(ck);
	}, item);
} catch (const DispatchError &) {
	/*
	 * The mails are out, so keep the older ChangeKey rather than fail.
	 * The client then needs to fetch the item again before an update.
	 */
}

static void updateRef(const context &ctx, const tItemId &refId,
    uint32_t resp, std::string &refDir, std::optional<sMessageEntryId> &refMid,
    bool send_message, std::optional<sOccurrenceId> &declinedOcc,
    std::optional<std::pair<std::string, uint64_t>> *calItem = nullptr,
    uint32_t *calDate = nullptr)
{
	if (refId.type == tItemId::ID_OCCURRENCE)
		return updateOccRef(ctx, refId, resp, send_message, declinedOcc);
	ctx.assertIdType(refId.type, tItemId::ID_ITEM);
	sMessageEntryId mid(refId.Id.data(), refId.Id.size());
	sFolderSpec pf = ctx.resolveFolder(mid);
	std::string rdir = ctx.getDir(pf);
	ctx.validate(rdir, mid);
	auto rights = ctx.permissions(rdir, pf.folderId);
	if (!(rights & frightsEditAny))
		throw mb_error::AccessDenied(E3526);
	if (!(rights & frightsReadAny))
		throw mb_error::AccessDenied(E3602);
	ctx.assertCanReadPrivate(rdir, pf, rights, mid.messageId());
	/* Accepting writes the meeting into the calendar of the same store */
	if ((resp == respAccepted || resp == respTentative) &&
	    pf.location == sFolderSpec::PRIVATE) {
		auto cal = ctx.permissions(rdir, eid_t(1, PRIVATE_FID_CALENDAR));
		if (!(cal & frightsOwner) &&
		    (cal & (frightsCreate | frightsEditAny)) != (frightsCreate | frightsEditAny))
			throw mb_error::AccessDenied(E3600);
	}
	const char *username = ctx.effectiveUser(pf);
	/*
	 * A delegate answering its copy acts for the principal, in the
	 * principal's calendar, see MS-OXOCAL v22.1 §3.1.5.1. Check the rights
	 * before anything is touched.
	 */
	std::optional<std::string> principal;
	if (pf.location == sFolderSpec::PRIVATE) {
		static constexpr proptag_t dtags[] = {
			PR_DELEGATED_BY_RULE, PR_RCVD_REPRESENTING_ADDRTYPE,
			PR_RCVD_REPRESENTING_EMAIL_ADDRESS,
		};
		principal = ctx.delegatePrincipal(ctx.getItemProps(rdir,
		            mid.messageId(), dtags), *pf.target);
	}
	if (principal) {
		ctx.checkPrincipalCalendar(*principal);
		if (send_message)
			ctx.validate_sendas_perms(*principal);
	}
	auto now   = context::construct<uint64_t>(rop_util_current_nttime());
	auto rstat = context::construct<uint32_t>(resp);
	uint32_t state = asfMeeting | asfReceived;
	auto astat = context::construct<uint32_t>(state);
	uint32_t busyValue = ctx.busyForResponse(rdir, mid.messageId(), resp);
	auto bstat     = context::construct<uint32_t>(busyValue);
	auto processed = context::construct<uint8_t>(1);
	auto pidResp  = ctx.getNamedPropId(rdir, NtResponseStatus, true);
	auto pidReply = ctx.getNamedPropId(rdir, NtAppointmentReplyTime, true);
	auto pidState = ctx.getNamedPropId(rdir, NtAppointmentStateFlags, true);
	auto pidBusy  = ctx.getNamedPropId(rdir, NtBusyStatus, true);
	TAGGED_PROPVAL props[] = {
		{PROP_TAG(PT_LONG, pidResp), rstat},
		{PROP_TAG(PT_SYSTIME, pidReply), now},
		{PROP_TAG(PT_LONG, pidState), astat},
		{PROP_TAG(PT_LONG, pidBusy), bstat},
		{PR_PROCESSED, processed},
	};
	TPROPVAL_ARRAY proplist{std::size(props), props};
	auto cls = ctx.getItemProp<char>(rdir, mid.messageId(), PR_MESSAGE_CLASS);
	/*
	 * A declined Meeting object leaves the calendar once the reply is out.
	 * For a delegate copy that is the principal's calendar only.
	 */
	std::optional<uint64_t> declinedCal;
	std::string calDir = rdir;
	bool isRequest = class_match_prefix(cls, "IPM.Schedule.Meeting.Request") == 0;
	if (resp == respDeclined && send_message && calItem != nullptr &&
	    pf.location == sFolderSpec::PRIVATE) {
		uint64_t calFid = pf.folderId;
		if (class_match_prefix(cls, "IPM.Appointment") == 0) {
			if (pf.folderId != eid_t(1, PRIVATE_FID_DELETED_ITEMS))
				declinedCal = mid.messageId();
		} else if (isRequest) {
			declinedCal = ctx.findMeetingObject(refId,
			              principal ? &*principal : nullptr);
			if (principal)
				calDir = ctx.get_maildir(*principal);
			calFid = eid_t(1, PRIVATE_FID_CALENDAR);
		}
		auto calRights = declinedCal ? ctx.permissions(calDir, calFid) : 0;
		if (declinedCal && !(calRights & frightsDeleteAny))
			throw mb_error::AccessDenied(E3131);
		/* The response status is also written to the calendar item */
		if (declinedCal && (calDir != rdir || *declinedCal != mid.messageId()) &&
		    !(calRights & frightsEditAny))
			throw mb_error::AccessDenied(E3603);
	}
	if (!ctx.setItemProps(rdir, username, mid.messageId(), proplist))
		throw mb_error::ItemSave(E3409);
	if (resp == respAccepted || resp == respTentative) {
		auto cal = ctx.createCalendarItemFromMeetingRequest(refId, resp,
		           principal ? &*principal : nullptr, calDate);
		if (cal && calItem != nullptr)
			calItem->emplace(principal ? ctx.get_maildir(*principal) : rdir, *cal);
	}
	if (declinedCal) {
		if (calDir != rdir || *declinedCal != mid.messageId()) {
			/* All but PR_PROCESSED, which is for the request */
			auto cpid = [&](const PROPERTY_NAME &name) {
				return ctx.getNamedPropId(calDir, name, true);
			};
			TAGGED_PROPVAL cprops[] = {
				{PROP_TAG(PT_LONG, cpid(NtResponseStatus)), rstat},
				{PROP_TAG(PT_SYSTIME, cpid(NtAppointmentReplyTime)), now},
				{PROP_TAG(PT_LONG, cpid(NtAppointmentStateFlags)), astat},
				{PROP_TAG(PT_LONG, cpid(NtBusyStatus)), bstat},
			};
			TPROPVAL_ARRAY calProps{std::size(cprops), cprops};
			if (!ctx.setItemProps(calDir, username, *declinedCal, calProps))
				throw mb_error::ItemSave(E3582);
		}
		calItem->emplace(calDir, *declinedCal);
	}
	if (pf.location == sFolderSpec::PRIVATE && rights & frightsDeleteAny &&
	    isRequest) {
		refDir = std::move(rdir);
		refMid = std::move(mid);
	}
}

/*
 * Reply/forward and meeting response objects are treated the same way as a
 * regular tMessage for persistence and sender identity purposes.
 */
static bool is_message_like(const sCreateItem &item)
{
	return std::holds_alternative<tMessage>(item) ||
	       std::holds_alternative<tReplyToItem>(item) ||
	       std::holds_alternative<tReplyAllToItem>(item) ||
	       std::holds_alternative<tForwardItem>(item) ||
	       std::holds_alternative<tAcceptItem>(item) ||
	       std::holds_alternative<tTentativelyAcceptItem>(item) ||
	       std::holds_alternative<tDeclineItem>(item);
}

/*
 * Exchange keeps a SaveOnly message as a draft until it is sent. Importers
 * opt out by setting PR_MESSAGE_FLAGS themselves.
 */
static bool client_sets_msgflags(const sCreateItem &item)
{
	auto &base = std::visit([](const auto &i) -> const tItem & {
		if constexpr (std::is_base_of_v<tItem, std::decay_t<decltype(i)>>)
			return i;
		else
			return i.Message;
	}, item);
	return base.IsDraft || std::any_of(base.ExtendedProperty.begin(),
	       base.ExtendedProperty.end(), [](const tExtendedProperty &p) {
	       	return p.propval.proptag == PR_MESSAGE_FLAGS;
	       });
}

/*
 * Folder for CreateItem when no SavedItemFolderId is given. Exchange keeps
 * the copy of a sent message in Sent Items and an unsent one in Drafts.
 * Calendar items, contacts and tasks go to their own default folder.
 */
static const char *default_folder(const sCreateItem &item,
    const Enum::MessageDispositionType &disp)
{
	if (std::holds_alternative<tCalendarItem>(item))
		return Enum::calendar;
	if (std::holds_alternative<tContact>(item))
		return Enum::contacts;
	if (std::holds_alternative<tTask>(item))
		return Enum::tasks;
	if (is_message_like(item)) {
		if (disp == Enum::SendAndSaveCopy)
			return Enum::sentitems;
		if (disp == Enum::SaveOnly)
			return Enum::drafts;
	}
	return Enum::outbox;
}

/*
 * Exchange marks the item that a sent reply or forward refers to. The mail
 * is out by then, so a failure to mark it does not fail the request.
 */
static void mark_responded(const context &ctx, const sCreateItem &item) try
{
	if (auto r = std::get_if<tReplyToItem>(&item))
		ctx.markResponded(r->ReferenceItemId, EXCHIVERB_REPLYTOSENDER);
	else if (auto ra = std::get_if<tReplyAllToItem>(&item))
		ctx.markResponded(ra->ReferenceItemId, EXCHIVERB_REPLYTOALL);
	else if (auto fw = std::get_if<tForwardItem>(&item))
		ctx.markResponded(fw->ReferenceItemId, EXCHIVERB_FORWARD);
} catch (const std::exception &e) {
	mlog(LV_WARN, "%s: %s", __func__, e.what());
}

/**
 * @brief      Process CreateItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mCreateItemResponse execute(mCreateItemRequest &&request, const context &ctx)
{
	mCreateItemResponse data;

	std::optional<sFolderSpec> savedFolder;
	if (request.SavedItemFolderId)
		savedFolder = ctx.resolveFolder(request.SavedItemFolderId->FolderId);

	if (!request.MessageDisposition)
		request.MessageDisposition = Enum::SaveOnly;
	if (!request.SendMeetingInvitations)
		request.SendMeetingInvitations = Enum::SendToNone;
	bool send_message = request.MessageDisposition == Enum::SendOnly ||
	                    request.MessageDisposition == Enum::SendAndSaveCopy;

	data.ResponseMessages.reserve(request.Items.size());
	for (sCreateItem &item : request.Items) try {
		auto targetFolder = savedFolder;
		if (!targetFolder)
			targetFolder = ctx.resolveFolder(tDistinguishedFolderId(
			               default_folder(item, *request.MessageDisposition)));
		std::string dir = ctx.getDir(*targetFolder);
		if (!(ctx.permissions(dir, targetFolder->folderId) &
		    (frightsOwner | frightsCreate)))
			throw mb_error::AccessDenied(E3130);

		if (auto srr = std::get_if<tSuppressReadReceipt>(&item)) {
			/* Response object, nothing is stored or sent */
			if (srr->ReferenceItemId)
				ctx.suppressReadReceipt(*srr->ReferenceItemId);
			data.ResponseMessages.emplace_back().success();
			continue;
		}
		if (auto ccl = std::get_if<tCancelCalendarItem>(&item)) {
			/* Response object, the cancellation is built from the meeting */
			if (ccl->ReferenceItemId)
				ctx.cancelCalendarItem(*ccl->ReferenceItemId,
					request.MessageDisposition == Enum::SendAndSaveCopy,
					ccl->Comment ? &*ccl->Comment : nullptr);
			data.ResponseMessages.emplace_back().success();
			continue;
		}

		if (auto remove = std::get_if<tRemoveItem>(&item)) {
			/* Response object: nothing is stored and nothing is sent */
			if (remove->ReferenceItemId)
				ctx.removeMeetingCancellation(*remove->ReferenceItemId);
			data.ResponseMessages.emplace_back().success();
			continue;
		}

		mCreateItemResponseMessage msg;
		bool isMessageLike = is_message_like(item);
		bool persist = !(isMessageLike && request.MessageDisposition == Enum::SendOnly);

		auto content = ctx.toContent(dir, *targetFolder, item, persist);

		if (isMessageLike &&
		    request.MessageDisposition == Enum::SaveOnly &&
		    !client_sets_msgflags(item)) {
			auto flags = content->proplist.get<uint32_t>(PR_MESSAGE_FLAGS);
			uint32_t newFlags = (flags != nullptr ? *flags : 0) | MSGFLAG_UNSENT;
			if (content->proplist.set(PR_MESSAGE_FLAGS, &newFlags) == ecServerOOM)
				throw mb_error::NotEnoughMemory(E3358);
		}

		if (isMessageLike &&
		    request.MessageDisposition == Enum::SaveOnly &&
		    !content->proplist.has(PR_SENT_REPRESENTING_EMAIL_ADDRESS)) {
			/*
			 * Only fall back to the mailbox owner's default
			 * identity if the client did not already supply one.
			 */
			const char *sender = ctx.effectiveUser(*targetFolder);
			if (sender == nullptr || *sender == '\0')
				sender = ctx.auth_info().username;

			if (sender != nullptr && *sender != '\0') {
				/* Like submitIdentity, use the address last */
				std::string name;
				if (!mysql_adaptor_get_user_displayname(sender, name) ||
				    name.empty())
					name = sender;
				content->proplist.set(PR_SENT_REPRESENTING_ADDRTYPE, "SMTP");
				content->proplist.set(PR_SENDER_ADDRTYPE, "SMTP");
				content->proplist.set(PR_SENT_REPRESENTING_EMAIL_ADDRESS, sender);
				content->proplist.set(PR_SENDER_EMAIL_ADDRESS, sender);
				content->proplist.set(PR_SENT_REPRESENTING_SMTP_ADDRESS, sender);
				content->proplist.set(PR_SENDER_SMTP_ADDRESS, sender);
				content->proplist.set(PR_SENT_REPRESENTING_NAME, name.c_str());
				content->proplist.set(PR_SENDER_NAME, name.c_str());
			}
		}

		bool isResponse = std::holds_alternative<tAcceptItem>(item) ||
		                  std::holds_alternative<tTentativelyAcceptItem>(item) ||
		                  std::holds_alternative<tDeclineItem>(item);
		/* Responses carry the attendee identity, see sendMeetingResponse */
		if (isMessageLike && !isResponse && send_message)
			ctx.stampSubmitIdentity(dir, *content);
		if (send_message || (std::holds_alternative<tCalendarItem>(item) &&
		    request.SendMeetingInvitations != Enum::SendToNone))
			ctx.validate_sendas_perms(*content);

		const tItemId *responseRef = nullptr;
		if (auto acc = std::get_if<tAcceptItem>(&item))
			responseRef = acc->ReferenceItemId ?
			              &*acc->ReferenceItemId : nullptr;
		else if (auto tent = std::get_if<tTentativelyAcceptItem>(&item))
			responseRef = tent->ReferenceItemId ?
			              &*tent->ReferenceItemId : nullptr;
		else if (auto dec = std::get_if<tDeclineItem>(&item))
			responseRef = dec->ReferenceItemId ?
			              &*dec->ReferenceItemId : nullptr;
		if (send_message && responseRef != nullptr) {
			auto refFolder = ctx.resolveFolder(sMessageEntryId(
			                 responseRef->Id.data(), responseRef->Id.size()));
			if (refFolder.location == sFolderSpec::PRIVATE)
				ctx.validate_sendas_perms(*refFolder.target);
		}

		std::optional<sMessageEntryId> refMid;
		std::string refDir;
		std::optional<sOccurrenceId> declinedOcc;
		std::optional<std::pair<std::string, uint64_t>> calItem;
		uint32_t calDate = 0;
		if (auto acc = std::get_if<tAcceptItem>(&item)) {
			if (acc->ReferenceItemId)
				updateRef(ctx, *acc->ReferenceItemId,
				          respAccepted, refDir, refMid,
				          send_message, declinedOcc, &calItem, &calDate);
		} else if (auto tent = std::get_if<tTentativelyAcceptItem>(&item)) {
			if (tent->ReferenceItemId)
				updateRef(ctx, *tent->ReferenceItemId,
				          respTentative, refDir, refMid,
				          send_message, declinedOcc, &calItem, &calDate);
		} else if (auto dec = std::get_if<tDeclineItem>(&item)) {
			if (dec->ReferenceItemId)
				updateRef(ctx, *dec->ReferenceItemId,
				          respDeclined, refDir, refMid,
				          send_message, declinedOcc, &calItem);
		}
		if (isResponse) {
			bool sent = responseRef != nullptr &&
			            ctx.sendMeetingResponse(*responseRef,
			            *content, send_message);
			/* Keep no copy of a response that was not sent */
			if (send_message && !sent)
				persist = false;
		}
		/*
		 * Exchange returns the calendar item of the attendee along with
		 * the response. macOS Calendar keys its event to the first item.
		 */
		if (calItem) {
			uint64_t calFid = eid_t(1, PRIVATE_FID_CALENDAR);
			/* A declined one is returned from Deleted Items */
			if (std::holds_alternative<tDeclineItem>(item)) {
				auto eid = ctx.getItemEntryId(calItem->first, calItem->second);
				auto bin = static_cast<const BINARY *>(eid.pvalue);
				sMessageEntryId calMeid(bin->pb, bin->cb);
				calFid = eid_t(1, PRIVATE_FID_DELETED_ITEMS);
				calItem->second = ctx.moveCopyItem(calItem->first,
				                  calMeid, calFid, false);
			}
			sShape calShape;
			calShape.add(PR_ENTRYID, sShape::FL_FIELD).add(PR_CHANGE_KEY, sShape::FL_FIELD).add(PR_MESSAGE_CLASS);
			/* The CalendarItemType of a series is derived from these */
			calShape.add(NtAppointmentRecur, PT_BINARY, sShape::FL_FIELD)
			        .add(NtRecurring, PT_BOOLEAN, sShape::FL_FIELD)
			        .add(NtExceptionReplaceTime, PT_SYSTIME, sShape::FL_FIELD);
			/* For one occurrence, Exchange returns that occurrence */
			if (calDate != 0) {
				/* The occurrence times need the series start and zone */
				calShape.add(PR_START_DATE, sShape::FL_FIELD)
				        .add(NtAppointmentTimeZoneDefinitionRecur, PT_BINARY);
				msg.Items.emplace_back(ctx.loadOccurrence(calItem->first,
					calFid, calItem->second, calDate, calShape));
			} else
				msg.Items.emplace_back(ctx.loadItem(calItem->first,
					calFid, calItem->second, calShape));
		}
		/* Exchange moves an answered request to Deleted Items */
		if (refMid)
			ctx.moveCopyItem(refDir, *refMid, eid_t(1, PRIVATE_FID_DELETED_ITEMS), false);
		if (declinedOcc) {
			sFolderSpec pf = ctx.resolveFolder(*declinedOcc);
			ctx.deleteOccurrence(ctx.getDir(pf), pf.folderId,
				declinedOcc->messageId(), declinedOcc->basedate);
		}
		if (isMessageLike &&
		    request.MessageDisposition == Enum::SendAndSaveCopy) {
			auto flags = content->proplist.get<uint32_t>(PR_MESSAGE_FLAGS);
			if (flags != nullptr)
				*flags &= ~(MSGFLAG_SUBMITTED | MSGFLAG_UNSENT);
			content->proplist.set(PR_READ, &byte_value_one);
		}
		/*
		 * Like Exchange, keep the delivery time a client gives and
		 * default it to now. Sending stamps the submit time over the
		 * one the client gave, which also becomes the Date header.
		 */
		auto now = context::construct<uint64_t>(rop_util_current_nttime());
		if (!content->proplist.has(PR_MESSAGE_DELIVERY_TIME) &&
		    content->proplist.set(PR_MESSAGE_DELIVERY_TIME, now) == ecServerOOM)
			throw mb_error::NotEnoughMemory(E3358);
		if ((send_message && isMessageLike) ||
		    !content->proplist.has(PR_CLIENT_SUBMIT_TIME))
			if (content->proplist.set(PR_CLIENT_SUBMIT_TIME, now) == ecServerOOM)
				throw mb_error::NotEnoughMemory(E3358);
		static constexpr uint32_t normal = IMPORTANCE_NORMAL;
		if (!content->proplist.has(PR_IMPORTANCE) &&
		    content->proplist.set(PR_IMPORTANCE, &normal) == ecServerOOM)
			throw mb_error::NotEnoughMemory(E3358);
		/* Send first so that a failed send leaves no copy behind */
		if (isMessageLike && !isResponse && send_message) {
			ctx.send(dir, 0, *content);
			mark_responded(ctx, item);
		}
		if (persist) {
			/* Exchange returns the IDs of attachments it was given */
			bool atts = std::visit([](const auto &i) {
				if constexpr (std::is_base_of_v<tItem, std::decay_t<decltype(i)>>)
					return i.Attachments.has_value();
				else
					return false;
			}, item);
			msg.Items.emplace_back(ctx.create(dir, *targetFolder, *content, atts));
		}
		/* Like Exchange, only save an appointment without attendees */
		bool cal_invite = std::holds_alternative<tCalendarItem>(item) &&
		                  ctx.has_rcpt_address(*content);
		if (cal_invite &&
		    request.SendMeetingInvitations == Enum::SendToAllAndSaveCopy) {
			sFolderSpec sentitems = ctx.resolveFolder(tDistinguishedFolderId(Enum::sentitems));
			uint64_t newMid;
			if (!ctx.be().exmdb.allocate_message_id(dir.c_str(),
				sentitems.folderId, &newMid))
				throw mb_error::InternalServerError(E3424);
			BOOL result;
			auto messageId = *content->proplist.get<const uint64_t>(PidTagMid);
			if (!ctx.be().exmdb.movecopy_message(dir.c_str(), CP_ACP,
				messageId, sentitems.folderId, newMid, false, &result)
				|| !result)
				throw mb_error::InternalServerError(E3427);
			const char* username = ctx.effectiveUser(sentitems);
			TAGGED_PROPVAL props[] = {
				{PR_MESSAGE_CLASS, deconst("IPM.Schedule.Meeting.Request")},
				{PR_RESPONSE_REQUESTED, deconst(&byte_value_one)},
				{PR_CLIENT_SUBMIT_TIME, now},
				{PR_MESSAGE_DELIVERY_TIME, now},
			};
			TPROPVAL_ARRAY proplist{std::size(props), props};
			if (!ctx.setItemProps(dir, username, newMid, proplist))
				throw mb_error::ItemSave(E3410);
			MESSAGE_CONTENT *sendcontent = nullptr;
			if (!ctx.be().exmdb.read_message(dir.c_str(),
				username, CP_ACP, newMid, &sendcontent)
				|| sendcontent == nullptr)
				throw mb_error::ItemNotFound(E3391);
			ctx.send(dir, messageId, *sendcontent);
			/* Exchange reports MeetingRequestWasSent from now on */
			ctx.markInvited(dir, *targetFolder, messageId);
			if (!msg.Items.empty())
				refresh_changekey(ctx, dir, messageId, msg.Items.back());
		}
		if (cal_invite &&
		    request.SendMeetingInvitations == Enum::SendOnlyToAll) {
			content->proplist.set(PR_MESSAGE_CLASS, "IPM.Schedule.Meeting.Request");
			content->proplist.set(PR_CLIENT_SUBMIT_TIME, now);
			content->proplist.set(PR_MESSAGE_DELIVERY_TIME, now);
			ctx.send(dir, 0, *content);
		}
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}
	return data;
}

namespace {

/**
 * Append an attachment to a message and save the message
 *
 * @ctx:       Request context
 * @dir:       Store directory
 * @fid:       Parent folder ID
 * @mid:       Message ID
 * @props:     Properties of the attachment
 *
 * Returns the number of the new attachment.
 */
uint32_t append_attachment(const context &ctx, const std::string &dir,
    uint64_t fid, uint64_t mid, const TPROPVAL_ARRAY &props)
{
	auto mInst = ctx.be().loadCurrentMessageInstance(dir, fid, mid);
	uint32_t aInstId = 0, aNum = 0;
	if (!ctx.be().exmdb.create_attachment_instance(dir.c_str(),
	    mInst->instanceId, &aInstId, &aNum))
		throw mb_error::ItemSave(E3094);
	/* The flush copies the attachment into the message instance */
	auto cl_inst = HX::make_scope_exit([&] {
		ctx.be().exmdb.unload_instance(dir.c_str(), aInstId);
	});

	static constexpr uint32_t rendpos = UINT32_MAX;
	mapitime_t modtime = rop_util_current_nttime();
	const TAGGED_PROPVAL initProps[] = {
		{PR_ATTACH_NUM, &aNum},
		{PR_RENDERING_POSITION, deconst(&rendpos)},
		{PR_CREATION_TIME, &modtime},
		{PR_LAST_MODIFICATION_TIME, &modtime},
	};
	const TPROPVAL_ARRAY initList = {std::size(initProps), deconst(initProps)};
	PROBLEM_ARRAY initProblems;
	if (!ctx.be().exmdb.set_instance_properties(dir.c_str(),
	    aInstId, &initList, &initProblems))
		throw mb_error::ItemSave(E3429);

	attachment_content ac{};
	ac.proplist = props;
	ac.pembedded = nullptr;
	PROBLEM_ARRAY problems;
	if (!ctx.be().exmdb.write_attachment_instance(dir.c_str(),
	    aInstId, &ac, false, &problems))
		throw mb_error::ItemSave(E3430);
	ec_error_t err;
	if (!ctx.be().exmdb.flush_instance(dir.c_str(),
	    aInstId, &err) || err != ecSuccess)
		throw mb_error::ItemSave(E3431);
	ctx.stampInstance(dir, mid, mInst->instanceId);
	if (!ctx.be().exmdb.flush_instance(dir.c_str(),
	    mInst->instanceId, &err) || err != ecSuccess)
		throw mb_error::ItemSave(E3476);
	return aNum;
}

}

/**
 * @brief      Process CreateAttachment
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mCreateAttachmentResponse execute(mCreateAttachmentRequest &&request, const context &ctx)
{
	mCreateAttachmentResponse data;
	try {
		ctx.assertIdType(request.ParentItemId.type, tFolderId::ID_ITEM);
		sMessageEntryId mid(request.ParentItemId.Id.data(), request.ParentItemId.Id.size());
		sFolderSpec parentFolder = ctx.resolveFolder(mid);
		std::string dir = ctx.getDir(parentFolder);
		ctx.validate(dir, mid);
		// XXX: Permission check is wrong; we must check whether message can be modified
		auto rights = ctx.permissions(dir, parentFolder.folderId);
		if (!(rights & frightsEditAny))
			throw mb_error::AccessDenied(E3190);
		ctx.assertCanReadPrivate(dir, parentFolder, rights, mid.messageId());

		for (const tFileAttachment &att : request.Attachments) try {
			auto props = att.props();
			auto aNum = append_attachment(ctx, dir, parentFolder.folderId,
			            mid.messageId(), {static_cast<uint16_t>(props.size()),
			            props.data()});

			mCreateAttachmentResponseMessage msg;
			sAttachmentId aid(ctx.getItemEntryId(dir, mid.messageId()), aNum);
			msg.Attachments.emplace_back(ctx.loadAttachment(dir, aid));
			msg.success();
			data.ResponseMessages.emplace_back(std::move(msg));
		} catch (const mb_error &err) {
			data.ResponseMessages.emplace_back(err);
		}
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * @brief      Process DeleteAttachment
 *
 * Delete one or more attachments from existing items.
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mDeleteAttachmentResponse execute(mDeleteAttachmentRequest &&request, const context &ctx)
{
	mDeleteAttachmentResponse data;
	data.ResponseMessages.reserve(request.AttachmentIds.size());
	for (const tRequestAttachmentId &raid : request.AttachmentIds) try {
		sAttachmentId aid(raid.Id.data(), raid.Id.size());
		sFolderSpec parentFolder = ctx.resolveFolder(aid);
		std::string dir = ctx.getDir(parentFolder);
		ctx.validate(dir, aid);
		// XXX: Permission check is wrong; we must check whether message can be modified
		auto rights = ctx.permissions(dir, parentFolder.folderId);
		if (!(rights & frightsEditAny))
			throw mb_error::AccessDenied(E3444);
		ctx.assertCanReadPrivate(dir, parentFolder, rights, aid.messageId());

		auto mInst = ctx.be().loadCurrentMessageInstance(dir,
		             parentFolder.folderId, aid.messageId(), true);
		if (!ctx.be().exmdb.delete_message_instance_attachment(dir.c_str(),
		    mInst->instanceId, aid.attachment_num))
			throw mb_error::ItemSave(E3432);
		ctx.stampInstance(dir, aid.messageId(), mInst->instanceId);
		ec_error_t err;
		if (!ctx.be().exmdb.flush_instance(dir.c_str(),
		    mInst->instanceId, &err) || err != ecSuccess)
			throw mb_error::ItemSave(E3433);
		/*
		 * Keep the message instance. A reload would renumber the
		 * attachments and shift the AttachmentIds the client holds.
		 */
		ctx.be().unloadAttachmentInstance(dir, aid.messageId(),
			aid.attachment_num);

		static constexpr proptag_t propids[] = {PR_ENTRYID, PR_CHANGE_KEY};
		static constexpr PROPTAG_ARRAY proptags = {std::size(propids), deconst(propids)};
		TPROPVAL_ARRAY props = ctx.getItemProps(dir, aid.messageId(), proptags);
		auto entryId   = props.get<const BINARY>(PR_ENTRYID);
		auto changeKey = props.get<const BINARY>(PR_CHANGE_KEY);

		mDeleteAttachmentResponseMessage msg;
		if(entryId && changeKey) {
			auto &rootItemId = msg.RootItemId.emplace();
			rootItemId.RootItemId = sMessageEntryId(entryId->pv, entryId->cb).serialize();
			rootItemId.RootItemChangeKey = sBase64Binary(changeKey);
		}
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * @brief      Process DeleteFolder
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mDeleteFolderResponse execute(mDeleteFolderRequest &&request, const context &ctx)
{
	static constexpr proptag_t parentFidTag = PidTagParentFolderId;
	static constexpr PROPTAG_ARRAY parentTags = {1, deconst(&parentFidTag)};

	mDeleteFolderResponse data;
	data.ResponseMessages.reserve(request.FolderIds.size());

	for (const tFolderId &folderId : request.FolderIds) try {
		sFolderSpec folder = ctx.resolveFolder(folderId);
		if (folder.isDistinguished())
			throw mb_error::DeleteDistinguishedFolder(E3156);
		std::string dir = ctx.getDir(folder);
		TPROPVAL_ARRAY parentProps = ctx.getFolderProps(dir, folder.folderId, parentTags);
		auto parentFolderId = parentProps.get<const uint64_t>(parentFidTag);
		if (!parentFolderId)
			throw DispatchError(E3166);
		sFolderSpec parentFolder = folder;
		parentFolder.folderId = *parentFolderId;

		if (request.DeleteType == Enum::MoveToDeletedItems) {
			if (folder.location == folder.PUBLIC)
				throw mb_error::MoveCopyFailed(E3158);
			uint32_t accountId = ctx.getAccountId(ctx.auth_info().username, false);
			uint64_t newParentId = eid_t(1, PRIVATE_FID_DELETED_ITEMS);
			ctx.moveCopyFolder(dir, folder, newParentId, accountId, false);
		} else {
			if (!(ctx.permissions(dir, folder.folderId) & frightsOwner))
				throw mb_error::AccessDenied(E3573);
			bool hard = request.DeleteType == Enum::HardDelete;
			/* exmdb only deletes empty folders, Exchange takes the content along */
			uint32_t flags = DEL_MESSAGES | DEL_FOLDERS | DEL_ASSOCIATED |
			                 (hard ? DELETE_HARD_DELETE : 0);
			BOOL partial;
			if (!ctx.be().exmdb.empty_folder(dir.c_str(), CP_ACP,
			    ctx.effectiveUser(folder), folder.folderId, flags,
			    &partial) || partial)
				throw mb_error::CannotDeleteObject(E3574);
			BOOL result;
			if (!ctx.be().exmdb.delete_folder(dir.c_str(), CP_ACP,
			    folder.folderId, hard ? TRUE : false, &result) || !result)
				throw mb_error::CannotDeleteObject(E3165);
		}
		data.ResponseMessages.emplace_back().success();
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * @brief      Process DeleteItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mDeleteItemResponse execute(mDeleteItemRequest &&request, const context &ctx)
{
	mDeleteItemResponse data;
	data.ResponseMessages.reserve(request.ItemIds.size());
	auto &exmdb = ctx.be().exmdb;

	for (const auto &id : request.ItemIds) try {
		tItemId itemId = id.itemId();
		sMessageEntryId meid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec parent = ctx.resolveFolder(meid);
		std::string dir = ctx.getDir(parent);
		ctx.validate(dir, meid);
		auto rights = ctx.permissions(dir, parent.folderId);
		if (!(rights & frightsDeleteAny))
			throw mb_error::AccessDenied(E3131);
		ctx.assertCanReadPrivate(dir, parent, rights, meid.messageId());

		std::optional<uint32_t> basedate;
		if (auto occ = std::get_if<tOccurrenceItemId>(&id.asVariant())) {
			basedate = ctx.resolveOccurrenceIndex(dir,
			           meid.messageId(), occ->InstanceIndex);
		} else if (itemId.type == tItemId::ID_OCCURRENCE) {
			basedate = sOccurrenceId(itemId.Id.data(),
			           itemId.Id.size()).basedate;
			ctx.checkOccurrence(dir, meid.messageId(), *basedate);
		}

		if (request.SendMeetingCancellations &&
		    *request.SendMeetingCancellations != Enum::SendToNone &&
		    (basedate || itemId.type == tItemId::ID_ITEM) &&
		    ctx.isOrganizer(dir, meid.messageId()))
			ctx.sendMeetingCancellation(dir, meid, parent,
				*request.SendMeetingCancellations == Enum::SendToAllAndSaveCopy,
				basedate);

		if (basedate) {
			ctx.deleteOccurrence(dir, parent.folderId,
				meid.messageId(), *basedate);
			data.ResponseMessages.emplace_back().success();
		} else if (request.DeleteType == Enum::MoveToDeletedItems) {
			uint64_t newMid = 0;
			if (!exmdb.allocate_message_id(dir.c_str(), parent.folderId, &newMid))
				throw mb_error::MoveCopyFailed(E3425);

			sFolderSpec deletedItems = ctx.resolveFolder(tDistinguishedFolderId(Enum::deleteditems));
			BOOL result = false;
			if (!exmdb.movecopy_message(dir.c_str(), CP_ACP,
			    meid.messageId(), deletedItems.folderId, newMid,
			    TRUE, &result) || !result)
				throw mb_error::MoveCopyFailed(E3133);

			data.ResponseMessages.emplace_back().success();
		} else {
			auto eid = meid.messageId();
			auto fid = meid.folderId();
			BOOL hardDelete = request.DeleteType == Enum::HardDelete ? TRUE : false;
			BOOL partial = false;
			if (!ctx.be().exmdb.delete_messages(dir.c_str(),
			    CP_ACP, ctx.effectiveUser(parent), fid, {&eid, 1},
			    hardDelete, &partial) || partial)
				throw mb_error::CannotDeleteObject(E3134);

			data.ResponseMessages.emplace_back().success();
		}
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * @brief      Process EmptyFolder
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mEmptyFolderResponse execute(mEmptyFolderRequest &&request, const context &ctx)
{
	mEmptyFolderResponse data;
	data.ResponseMessages.reserve(request.FolderIds.size());

	if (request.DeleteType == Enum::MoveToDeletedItems)
		throw DispatchError(E3181);
	uint32_t deleteFlags = DEL_MESSAGES | DEL_ASSOCIATED;
	deleteFlags |= (request.DeleteType == Enum::HardDelete ? DELETE_HARD_DELETE : 0) |
	               (request.DeleteSubFolders ? DEL_FOLDERS : 0);
	for (const sFolderId &folderId : request.FolderIds) try {
		sFolderSpec folder = ctx.resolveFolder(folderId);
		std::string dir = ctx.getDir(folder);
		if (!(ctx.permissions(dir, folder.folderId) & frightsDeleteAny))
			throw mb_error::AccessDenied(E3179);
		const char* username = ctx.effectiveUser(folder);
		BOOL partial;
		if (!ctx.be().exmdb.empty_folder(dir.c_str(), CP_ACP,
		    username, folder.folderId, deleteFlags, &partial) || partial)
			throw mb_error::CannotEmptyFolder(E3180);
		data.ResponseMessages.emplace_back().success();
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * Return a resolver object that translates SMTP addresses to ESSDNs, for use
 * with restrictions/evaluations.
 */
static sGetEssdn essdnResolver(const context &ctx)
{
	return [&ctx](const char *addr) {
		std::string essdn;
		if (cvt_username_to_essdn(addr, ctx.be().x500_org_name.c_str(),
		    mysql_adaptor_get_user_ids, mysql_adaptor_get_domain_ids,
		    essdn) != ecSuccess)
			essdn.clear();
		return essdn;
	};
}

/**
 * List the subfolders of a folder.
 *
 * @ctx:         Request context
 * @q:           Query
 * @shape:       Requested folder shape
 * @tableFlags:  Flags for the hierarchy table
 * @paging:      SOAP paging view or nullptr
 * @attr:        Paging attributes of the SOAP response or nullptr
 *
 * A SOAP paging view replaces the offset of the query, because its offset
 * can depend on the row count. Its response attributes are filled in.
 * Returns folders in the requested range.
 */
folder_result find_folders(const context &ctx, const folder_query &q,
    sShape &shape, uint8_t tableFlags, const tBasePagingType *paging,
    tFindResponsePagingAttributes *attr)
{
	auto &exmdb = ctx.be().exmdb;
	const sFolderSpec &folder = q.parent;
	std::string dir = ctx.getDir(folder);
	if (!(itemRights(ctx, dir, folder.folderId) & (frightsVisible | fbRights)))
		throw mb_error::AccessDenied(E3218);

	/* Named properties differ per store */
	sGetNameId getId = [&](const PROPERTY_NAME &name) { return ctx.getNamedPropId(dir, name); };
	const RESTRICTION *res = q.restriction != nullptr ?
	                         q.restriction(q.arg, getId, {}) : nullptr;
	uint32_t tableId = 0, rowCount = 0;
	const char *username = ctx.effectiveUser(folder);
	if (!exmdb.load_hierarchy_table(dir.c_str(), folder.folderId,
	    username, tableFlags, res, &tableId, &rowCount))
		throw mb_error::FolderPropertyRequestFailed(E3219);
	auto unloadTable = HX::make_scope_exit([&, tableId]{exmdb.unload_table(dir.c_str(), tableId);});
	folder_result out;
	if (!rowCount) {
		if (paging != nullptr)
			paging->update(*attr, 0, 0);
		return out;
	}
	ctx.getNamedTags(dir, shape);

	PROPTAG_ARRAY tags = shape.proptags();
	TARRAY_SET table{};
	uint32_t offset  = std::min(paging != nullptr ? paging->offset(rowCount) : q.offset, rowCount);
	uint32_t results = rowCount - offset;
	if (q.limit)
		results = std::min(q.limit, results);
	if (!exmdb.query_table(dir.c_str(), ctx.auth_info().username,
	    CP_UTF8, tableId, tags, offset, results, &table))
		throw mb_error::InternalServerError(E3608);
	out.folders.reserve(results);

	for (const TPROPVAL_ARRAY &props : table) {
		shape.clean();
		shape.properties(props);
		sFolder &child = out.folders.emplace_back(tBaseFolderType::create(shape));
		const auto &fid = std::visit([](auto &&f) STATIC_IN_CXX23 -> std::optional<tFolderId> & {
		                  	return f.FolderId;
		                  }, child);
		if (shape.special && fid)
			std::visit([&](auto &f) {
				ctx.loadSpecial(dir, sFolderEntryId(fid->Id.data(),
					fid->Id.size()).folderId(), f, shape.special);
			}, child);
	}
	if (paging != nullptr)
		paging->update(*attr, results, rowCount);
	out.last  = results + offset >= rowCount;
	out.total = rowCount;
	return out;
}

/**
 * List the subfolders of a folder
 *
 * @ctx:    Request context
 * @q:      Query
 * @shape:  Requested folder shape
 *
 * Returns folders in the requested range.
 */
folder_result find_folders(const context &ctx, const folder_query &q,
    sShape &shape)
{
	return find_folders(ctx, q, shape, q.deep ? TABLE_FLAG_DEPTH : 0,
	       nullptr, nullptr);
}

/**
 * Check whether exmdb may have cut a text of a table row
 *
 * @text: UTF-8 text of the row
 *
 * A content table hands out the first 255 characters of a text.
 * Returns true if the text has 255 characters or more.
 */
static bool text_clamped(const char *text)
{
	size_t chars = 0;
	for (; text != nullptr && *text != '\0'; ++text)
		if ((static_cast<unsigned char>(*text) & 0xC0) != 0x80 &&
		    ++chars >= 255)
			return true;
	return false;
}

/**
 * Compute the size of the body texts and MIME content of an item. They are
 * what makes a page of items large.
 */
static size_t item_bytes(const sItem &item)
{
	return std::visit([](const tItem &i) {
		return (i.Body ? i.Body->size() : 0) +
		       (i.UniqueBody ? i.UniqueBody->size() : 0) +
		       (i.TextBody ? i.TextBody->size() : 0) +
		       (i.MimeContent ? i.MimeContent->size() : 0);
	}, item);
}

/**
 * Reload row values that exmdb clamped
 *
 * @ctx:   Request context
 * @dir:   Store directory
 * @props: Table row
 * @keep:  Tag of a text to leave clamped, or 0
 *
 * A content table cuts a binary value to 510 bytes and a text to 255
 * characters. Values of that size are read again from the item.
 */
static void unclamp_row(const context &ctx, const std::string &dir,
    TPROPVAL_ARRAY &props, proptag_t keep)
{
	std::vector<proptag_t> tags;
	for (const auto &pv : props) {
		if (pv.pvalue == nullptr || pv.proptag == keep)
			continue;
		if (PROP_TYPE(pv.proptag) == PT_BINARY ?
		    static_cast<const BINARY *>(pv.pvalue)->cb == 510 :
		    PROP_TYPE(pv.proptag) == PT_UNICODE &&
		    text_clamped(static_cast<const char *>(pv.pvalue)))
			tags.emplace_back(pv.proptag);
	}
	if (tags.empty())
		return;
	auto eid = props.get<const BINARY>(PR_ENTRYID);
	if (eid == nullptr)
		return;
	sMessageEntryId meid(eid->pb, eid->cb);
	for (const auto &pv : ctx.getItemProps(dir, meid.messageId(), tags))
		if (auto tp = props.find(pv.proptag))
			tp->pvalue = pv.pvalue;
}

namespace {

/* One single appointment or one occurrence of a calendar view */
struct view_key {
	mapitime_t start{}; /* View ordered by time */
	uint32_t row = 0; /* Index of the table row */
	uint32_t basedate = 0; /* Of an occurrence */
	bool occurrence = false;

	auto operator<=>(const view_key &o) const { return start <=> o.start; }
};

}

static constexpr size_t max_view_keys = 1U << 20;

/**
 * For the budget of a page, compute what the texts and binaries of a row take
 * in an item made of that row. The value is known before the item is built,
 * and will never be 0.
 */
static size_t row_weight(const TPROPVAL_ARRAY &props)
{
	size_t n = 1;
	for (const auto &pv : props) {
		if (pv.pvalue == nullptr)
			continue;
		switch (PROP_TYPE(pv.proptag)) {
		case PT_UNICODE:
		case PT_STRING8:
			n += strlen(static_cast<const char *>(pv.pvalue));
			break;
		case PT_BINARY:
			n += static_cast<const BINARY *>(pv.pvalue)->cb;
			break;
		}
	}
	return n;
}

/**
 * Build the page of a calendar view
 *
 * @ctx:      Request context
 * @q:        Query
 * @shape:    Requested item shape
 * @dir:      Store directory
 * @rows:     Table rows, with the values as clamped by exmdb
 * @recurTag: Tag of PidLidAppointmentRecur
 * @startTag: Tag of PidLidAppointmentStartWhole
 * @rowPaged: The offset of the query was applied to the rows
 * @out:      Result
 *
 * A recurring master is reported as its occurrences, and every occurrence
 * is a copy of its master, body included. So the rows are expanded to keys
 * first, and items are built for nothing but the keys of the page.
 */
static void calendar_view_page(const context &ctx, const find_query &q,
    sShape &shape, const std::string &dir,
    const std::vector<TPROPVAL_ARRAY *> &rows, proptag_t recurTag,
    proptag_t startTag, bool rowPaged, find_result &out)
{
	auto skipped = [&](const std::exception &err) {
		/*
		 * An unreadable appointment, e.g. a
		 * PidLidAppointmentRecur blob that cannot be parsed,
		 * must not take down the response for the whole folder.
		 */
		mlog(LV_WARN, "%s: skipped an item in %s: %s",
		     ctx.be().tag, dir.c_str(), err.what());
	};
	std::vector<view_key> keys;
	for (uint32_t r = 0; r < rows.size(); ++r) {
		if (keys.size() >= max_view_keys) {
			mlog(LV_WARN, "%s: calendar view of %s cut after %zu items",
			     ctx.be().tag, dir.c_str(), max_view_keys);
			keys.resize(max_view_keys);
			break;
		}
		const TPROPVAL_ARRAY &props = *rows[r];
		auto recur = props.get<const BINARY>(recurTag);
		auto eid   = props.get<const BINARY>(PR_ENTRYID);
		if (recur == nullptr || recur->cb == 0 || eid == nullptr) {
			auto start = props.get<const uint64_t>(startTag);
			keys.emplace_back(start != nullptr ? *start : 0, r, 0, false);
			continue;
		}
		try {
			/* This is a recurring master. Report its occurrences, not the series. */
			sMessageEntryId meid(eid->pc, eid->cb);
			shape.clean();
			shape.properties(props);
			for (const auto &[date, start] : ctx.occurrenceStarts(dir,
			     meid.messageId(), q.calendar_view->first,
			     q.calendar_view->second, shape, q.view_strict))
				keys.emplace_back(start, r, date, true);
		} catch (const DispatchError &err) {
			skipped(err);
		} catch (const InputError &err) {
			skipped(err);
		}
	}

	size_t total = keys.size();
	/* Occurrences are produced per series, so order by start. */
	std::stable_sort(keys.begin(), keys.end());
	size_t skip = rowPaged ? 0 : std::min<size_t>(q.offset, total);
	keys.erase(keys.begin(), keys.begin() + skip);
	if (q.limit != 0 && keys.size() > q.limit)
		keys.resize(q.limit);

	/* Full values for the rows of the page, as far as the budget goes */
	std::vector<size_t> weight(rows.size());
	uint64_t bytes = 0;
	size_t count = 0;
	while (count < keys.size()) {
		auto r = keys[count++].row;
		if (weight[r] == 0) {
			TPROPVAL_ARRAY &props = *rows[r];
			shape.clean();
			shape.properties(props);
			/* The preview is shorter than the text of a row */
			bool cutBody = (shape.special & (sShape::Preview |
			               sShape::TextBody)) == sShape::Preview &&
			               !shape.requested(PR_BODY, sShape::FL_FIELD |
			               sShape::FL_EXT);
			unclamp_row(ctx, dir, props, cutBody ? PR_BODY : 0);
			weight[r] = row_weight(props);
		}
		bytes += weight[r];
		/* The page ends with the item that passes the budget */
		if (q.max_bytes != 0 && bytes >= q.max_bytes)
			break;
	}
	keys.resize(count);

	/* Row by row, because the shape holds the state of one series */
	std::vector<size_t> order(keys.size());
	for (size_t i = 0; i < order.size(); ++i)
		order[i] = i;
	std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
		return keys[a].row < keys[b].row;
	});
	std::vector<std::optional<sItem>> page(keys.size());
	for (size_t i = 0, j = 0; i < order.size(); i = j) {
		auto r = keys[order[i]].row;
		for (j = i; j < order.size() && keys[order[j]].row == r; )
			++j;
		const TPROPVAL_ARRAY &props = *rows[r];
		shape.clean();
		shape.properties(props);
		try {
			if (keys[order[i]].occurrence) {
				auto eid = props.get<const BINARY>(PR_ENTRYID);
				sMessageEntryId meid(eid->pc, eid->cb);
				std::vector<uint32_t> dates;
				for (size_t k = i; k < j; ++k)
					dates.emplace_back(keys[order[k]].basedate);
				auto occ = ctx.loadOccurrences(dir, meid.folderId(),
				           meid.messageId(), dates, shape);
				for (size_t k = 0; k < occ.size() && i + k < j; ++k)
					page[order[i+k]].emplace(std::move(occ[k]));
				continue;
			}
			sItem child = tItem::create(shape);
			const auto &iid = std::visit([](auto &&it) STATIC_IN_CXX23 -> std::optional<tItemId> & {
			                  	return it.ItemId;
			                  }, child);
			if (shape.specials() && iid) {
				sMessageEntryId meid(iid->Id.data(), iid->Id.size());
				std::visit([&](auto &it) {
					ctx.loadSpecial(dir, meid.folderId(),
						meid.messageId(), it, shape.specials());
				}, child);
			}
			page[order[i]].emplace(std::move(child));
		} catch (const DispatchError &err) {
			skipped(err);
		} catch (const InputError &err) {
			skipped(err);
		}
	}
	out.items.reserve(page.size());
	for (auto &item : page)
		if (item)
			out.items.emplace_back(std::move(*item));
	out.total = total;
	out.rows  = keys.size();
	out.last  = skip + keys.size() >= total;
}

/**
 * List the items of a folder
 *
 * @ctx:     Request context
 * @q:       Query
 * @shape:   Requested item shape
 * @paging:  SOAP paging view or nullptr
 * @attr:    Paging attributes of the SOAP response or nullptr
 *
 * A SOAP paging view replaces the offset of the query, because its offset
 * can depend on the row count. It applies to table rows, also with a
 * calendar view. The restriction builder of such a caller supplies the
 * window restriction of a calendar view. The response attributes of the
 * view are filled in. Returns items in the requested range.
 */
find_result find_items(const context &ctx, const find_query &q,
    sShape &shape, const tBasePagingType *paging,
    tFindResponsePagingAttributes *attr)
{
	shape.special &= ~sShape::AssociatedCalendarItemId;
	shape.x500Org  = ctx.be().x500_org_name.c_str();
	auto &exmdb    = ctx.be().exmdb;
	/*
	 * A calendar view must report the individual occurrences of a series
	 * rather than the series itself. Therefore, recurring masters are
	 * expanded below. Other queries keep returning rows verbatim.
	 */
	bool calView     = q.calendar_view.has_value();
	time_t viewStart = calView ? q.calendar_view->first : 0;
	time_t viewEnd   = calView ? q.calendar_view->second : std::numeric_limits<time_t>::max();

	const sFolderSpec &folder = q.folder;
	std::string dir = ctx.getDir(folder);
	auto rights = itemRights(ctx, dir, folder.folderId);
	if (!(rights & itemReadRights))
		throw mb_error::AccessDenied(E3244);

	/* Such a table spans the store and ignores folder rights */
	if (q.table_flags & TABLE_FLAG_CONVERSATIONMEMBERS && !ctx.actsAsOwner(dir))
		throw mb_error::AccessDenied(E3628);
	ctx.restrictShape(dir, folder, rights, shape);

	/* Named properties differ per store */
	sGetNameId getId = [&](const PROPERTY_NAME &name) { return ctx.getNamedPropId(dir, name); };
	auto res = q.restriction != nullptr ?
		q.restriction(q.arg, getId, essdnResolver(ctx)) : nullptr;
	if (calView && paging == nullptr) {
		/* Zero and the maximum leave that side of the window open */
		std::optional<sTimePoint> start, end;
		if (viewStart > 0)
			start = sTimePoint::fromNT(rop_util_unix_to_nttime(viewStart));
		if (viewEnd < std::numeric_limits<time_t>::max())
			end = sTimePoint::fromNT(rop_util_unix_to_nttime(viewEnd));
		res = tRestriction::all(res, tCalendarView::window(start ? &*start : nullptr,
		      end ? &*end : nullptr, getId, q.view_strict));
	}
	auto sort = q.sort != nullptr ? q.sort(q.arg, getId) : nullptr;

	/* Table of the private items, see limitQuery */
	const RESTRICTION *privRes = nullptr;
	SORTORDER_SET *privSort;
	bool split = limitQuery(shape, res, sort, privSort);
	if (split) {
		auto copy = res != nullptr ? context::construct<RESTRICTION>(*res) : nullptr;
		privRes = tRestriction::all(copy, matchPrivate(true));
		res = tRestriction::all(res, matchPrivate(false));
	}

	uint32_t tableId = 0, rowCount = 0, privTable = 0, privCount = 0;
	if (!exmdb.load_content_table(dir.c_str(), CP_UTF8, folder.folderId,
	    "", q.table_flags, res, sort, &tableId, &rowCount))
		throw mb_error::ItemPropertyRequestFailed(E3245);
	auto unloadTable = HX::make_scope_exit([&, tableId]{exmdb.unload_table(dir.c_str(), tableId);});
	if (split && !exmdb.load_content_table(dir.c_str(), CP_UTF8,
	    folder.folderId, "", q.table_flags, privRes, privSort,
	    &privTable, &privCount))
		throw mb_error::ItemPropertyRequestFailed(E3245);
	auto unloadPriv = HX::make_scope_exit([&, privTable] {
		if (split)
			exmdb.unload_table(dir.c_str(), privTable);
	});

	/* Rows of the private table come after those of the other */
	uint32_t pubCount = rowCount;
	rowCount += privCount;
	find_result out;
	if (!rowCount) {
		if (paging != nullptr)
			paging->update(*attr, 0, 0);
		return out;
	}
	ctx.getNamedTags(dir, shape);
	/*
	 * Expansion needs the recurrence blob and the entry id of every row.
	 * They are appended to the query rather than to the shape, so item
	 * construction, and therefore the response for single appointments,
	 * stays exactly as the client requested it.
	 */
	std::vector<proptag_t> tagvec(shape.proptags_vec());
	proptag_t recurTag = 0, startTag = 0;
	if (calView) {
		recurTag = PROP_TAG(PT_BINARY, ctx.getNamedPropId(dir, NtAppointmentRecur));
		startTag = PROP_TAG(PT_SYSTIME, ctx.getNamedPropId(dir, NtAppointmentStartWhole));
		for (proptag_t extra : {recurTag, startTag, proptag_t(PR_ENTRYID)})
			if (std::find(tagvec.begin(), tagvec.end(), extra) == tagvec.end())
				tagvec.emplace_back(extra);
	}
	PROPTAG_ARRAY tags = {static_cast<uint16_t>(tagvec.size()), tagvec.data()};
	TARRAY_SET table{};
	/* Without a SOAP view, a calendar view pages the occurrences. */
	uint32_t offset = paging != nullptr ? std::min(paging->offset(rowCount), rowCount) :
	                  calView ? 0 : std::min(q.offset, rowCount);
	/*
	 * In a calendar view, the limit counts occurrences, not rows. One row
	 * can expand into many items, and they only come out in order once
	 * every row has been expanded. The cap is therefore applied after
	 * sorting, not while querying.
	 */
	uint32_t results = q.limit && !calView ?
	                   std::min(q.limit, rowCount - offset) : rowCount - offset;
	TARRAY_SET privRows{};
	std::vector<TPROPVAL_ARRAY *> rows;
	if (offset < pubCount)
		if (!exmdb.query_table(dir.c_str(), ctx.auth_info().username,
		    CP_UTF8, tableId, tags, offset,
		    std::min(results, pubCount - offset), &table))
			throw mb_error::InternalServerError(E3608);
	if (offset + results > pubCount) {
		uint32_t privOffset = offset > pubCount ? offset - pubCount : 0;
		if (!exmdb.query_table(dir.c_str(), ctx.auth_info().username,
		    CP_UTF8, privTable, tags, privOffset,
		    offset + results - pubCount - privOffset, &privRows))
			throw mb_error::InternalServerError(E3608);
	}
	rows.insert(rows.end(), table.pparray, table.pparray + table.count);
	rows.insert(rows.end(), privRows.pparray, privRows.pparray + privRows.count);

	auto &items = out.items;
	if (calView) {
		calendar_view_page(ctx, q, shape, dir, rows, recurTag, startTag,
			paging != nullptr, out);
		if (paging != nullptr)
			paging->update(*attr, results, rowCount);
		return out;
	}
	items.reserve(results);
	uint64_t bytes = 0;
	uint32_t seen = 0;
	for (auto row : rows) {
		/* The budget is spent, the other rows wait for the next page */
		if (q.max_bytes != 0 && bytes >= q.max_bytes) {
			results = seen;
			break;
		}
		++seen;
		TPROPVAL_ARRAY &props = *row;
		shape.clean();
		shape.properties(props);
		/* The preview is shorter than the text of a row */
		bool cutBody = (shape.special & (sShape::Preview |
		               sShape::TextBody)) == sShape::Preview &&
		               !shape.requested(PR_BODY, sShape::FL_FIELD |
		               sShape::FL_EXT);
		unclamp_row(ctx, dir, props, cutBody ? PR_BODY : 0);
		try {
			sItem child = tItem::create(shape);
			const auto &iid = std::visit([](auto &&i) STATIC_IN_CXX23 -> std::optional<tItemId> & {
			                  	return i.ItemId;
			                  }, child);
			if (shape.specials() && iid) {
				sMessageEntryId meid(iid->Id.data(), iid->Id.size());
				std::visit([&](auto &i) {
					ctx.loadSpecial(dir, meid.folderId(), meid.messageId(), i, shape.specials());
				}, child);
			}
			bytes += item_bytes(child);
			items.emplace_back(std::move(child));
		} catch (const DispatchError &err) {
			/*
			 * An unreadable appointment, e.g. a
			 * PidLidAppointmentRecur blob that cannot be parsed,
			 * must not take down the response for the whole folder.
			 */
			mlog(LV_WARN, "%s: skipped an item in %s: %s",
			     ctx.be().tag, dir.c_str(), err.what());
		} catch (const InputError &err) {
			mlog(LV_WARN, "%s: skipped an item in %s: %s",
			     ctx.be().tag, dir.c_str(), err.what());
		}
	}
	if (paging != nullptr)
		paging->update(*attr, results, rowCount);
	out.last  = results + offset >= rowCount;
	out.total = rowCount;
	out.rows  = results;
	return out;
}

/**
 * List the items of a folder
 *
 * @ctx:    Request context
 * @q:      Query
 * @shape:  Requested item shape
 *
 * Returns items in the requested range.
 */
find_result find_items(const context &ctx, const find_query &q, sShape &shape)
{
	return find_items(ctx, q, shape, nullptr, nullptr);
}

/**
 * @brief      Process GetAttachment
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetAttachmentResponse execute(mGetAttachmentRequest &&request, const context &ctx)
{
	mGetAttachmentResponse data;
	data.ResponseMessages.reserve(request.AttachmentIds.size());
	for (const tRequestAttachmentId &raid : request.AttachmentIds) try {
		sAttachmentId aid(raid.Id.data(), raid.Id.size());
		sFolderSpec parentFolder = ctx.resolveFolder(aid);
		std::string dir = ctx.getDir(parentFolder);
		ctx.validate(dir, aid);
		auto rights = ctx.permissions(dir, parentFolder.folderId);
		if (!(rights & frightsReadAny))
			throw mb_error::AccessDenied(E3135);
		ctx.assertCanReadPrivate(dir, parentFolder, rights, aid.messageId());
		mGetAttachmentResponseMessage msg;
		msg.Attachments.emplace_back(ctx.loadAttachment(dir, aid));
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * @brief      Process GetFolder
 *
 * Return properties of a list of folders.
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetFolderResponse execute(mGetFolderRequest &&request, const context &ctx)
{
	sShape shape(request.FolderShape);

	mGetFolderResponse data;
	data.ResponseMessages.reserve(request.FolderIds.size());
	for (auto &folderId : request.FolderIds) try {
		sFolderSpec folder;
		folder = ctx.resolveFolder(folderId);
		if (!folder.target)
			folder.target = ctx.auth_info().username;
		folder.normalize();
		std::string dir = ctx.getDir(folder);
		if (!(itemRights(ctx, dir, folder.folderId) & (frightsVisible | fbRights)))
			throw mb_error::AccessDenied(E3136);
		mGetFolderResponseMessage msg;
		msg.Folders.emplace_back(ctx.loadFolder(dir, folder.folderId, shape));
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

namespace {

constexpr eid_t rules_inbox(1, PRIVATE_FID_INBOX);
const PROPERTY_NAME NtFlagRequest = {MNID_ID, PSETID_Common, PidLidFlagRequest};
const PROPERTY_NAME NtRuleTemplate = {MNID_STRING, PSETID_Gromox, 0, deconst("ews_rule_template")};

/**
 * Rows of the Inbox rules table that the rule operations manage
 *
 * Same selection as grommunio-web: PR_RULE_PROVIDER starting with
 * "RuleOrganizer". Delegate, out-of-office and import rules are left out.
 */
struct rule_row {
	uint64_t id = 0;
	uint32_t seq = 0, state = 0;
	TPROPVAL_ARRAY *props = nullptr;
};

/**
 * Mailbox services for the rule mapper
 */
class RulesEnv final : public Rules::Env {
	public:
	RulesEnv(const context &c, const std::string &d, const std::string &u) :
		ctx(c), exmdb(c.be().exmdb), dir(d), user(u)
	{}

	void *alloc(size_t z) override { return context::alloc(z); }

	uint16_t keywords_propid(bool create) override;
	uint16_t flagrequest_propid(bool create) override;

	const char *resolve_folder(const Rules::FolderRef &, MOVECOPY_ACTION &) override;
	const char *deleted_items(MOVECOPY_ACTION &) override;
	const char *resolve_template(const Rules::ItemRef &, REPLY_ACTION &) override;
	const char *resolve_address(Rules::Address &) override;
	bool folder_ref(const MOVECOPY_ACTION &, Rules::FolderRef &, bool &) override;
	bool template_ref(const REPLY_ACTION &, Rules::ItemRef &) override;
	bool essdn_to_smtp(const char *, std::string &) override;
	void rollback();

	std::vector<eid_t> created_templates;

	private:
	uint16_t named(const PROPERTY_NAME &name, bool create)
	{
		try {
			return ctx.getNamedPropId(dir, name, create);
		} catch (const std::exception &) {
			return 0;
		}
	}

	const context &ctx;
	const backend::_exmdb &exmdb;
	std::string dir, user;
};

}

uint16_t RulesEnv::keywords_propid(bool create)
{
	return named(NtCategories, create);
}

uint16_t RulesEnv::flagrequest_propid(bool create)
{
	return named(NtFlagRequest, create);
}

const char *RulesEnv::resolve_folder(const Rules::FolderRef &f, MOVECOPY_ACTION &mc) try
{
	sFolderSpec spec;
	if (f.distinguished) {
		spec = sFolderSpec(tDistinguishedFolderId(f.id));
		spec.target = f.mailbox.empty() ? user : f.mailbox;
	} else {
		auto raw = base64_decode(f.id);
		if (raw.empty() || raw.back() != tBaseItemId::ID_FOLDER)
			return "InvalidFolderId";
		raw.pop_back();
		spec = ctx.resolveFolder(tFolderId(sBase64Binary(std::move(raw)), tBaseItemId::ID_FOLDER));
	}
	/* Rules cannot target public folders */
	if (spec.location != sFolderSpec::PRIVATE)
		return "InvalidFolderId";
	auto tdir = ctx.getDir(spec);
	BOOL exist = false;
	if (!exmdb.is_folder_present(tdir.c_str(), spec.folderId, &exist) || !exist)
		return "FolderDoesNotExist";
	/* Like Exchange, no move into another mailbox */
	if (tdir != dir)
		return "InvalidValue";
	auto sv = context::construct<SVREID>();
	sv->folder_id = eid_t(spec.folderId);
	mc.same_store = 1;
	mc.pfolder_eid = sv;
	return nullptr;
} catch (const std::exception &) {
	return "InvalidFolderId";
}

const char *RulesEnv::deleted_items(MOVECOPY_ACTION &mc)
{
	auto sv = context::construct<SVREID>();
	sv->folder_id = eid_t(1, PRIVATE_FID_DELETED_ITEMS);
	mc.same_store = 1;
	mc.pfolder_eid = sv;
	return nullptr;
}

/**
 * @brief      Find or create the reply template of a ServerReplyWithMessage
 *
 * An existing Inbox reply template is used as is. Any other message of the
 * mailbox is copied into a new one, MS-OXORULE v23.0 §3.1.4.2.5, and marked
 * so it can be removed once no rule refers to it.
 */
const char *RulesEnv::resolve_template(const Rules::ItemRef &ref, REPLY_ACTION &ra) try
{
	auto raw = base64_decode(ref.id);
	if (raw.empty() || raw.back() != tBaseItemId::ID_ITEM)
		return "InvalidValue";
	raw.pop_back();
	sMessageEntryId meid(raw.data(), raw.size());
	if (!meid.isPrivate() || meid.accountId() != ctx.getAccountId(user, false))
		return "InvalidValue";
	/* A delegate must not copy items it cannot read into a template */
	ctx.validate(dir, meid);
	if (!(ctx.permissions(dir, meid.folderId()) & frightsReadAny))
		return "InvalidValue";
	MESSAGE_CONTENT *content = nullptr;
	if (!exmdb.read_message(dir.c_str(), nullptr, CP_ACP, meid.messageId(),
	    &content) || content == nullptr)
		return "InvalidValue";
	auto &pl = content->proplist;
	auto fai = pl.get<const uint8_t>(PR_ASSOCIATED);
	auto cls = pl.get<const char>(PR_MESSAGE_CLASS);
	auto tid = pl.get<const BINARY>(PR_REPLY_TEMPLATE_ID);
	if (fai != nullptr && *fai != 0 && cls != nullptr &&
	    strncasecmp(cls, "IPM.Note.Rules.ReplyTemplate.", 29) == 0 &&
	    meid.folderId() == rules_inbox && tid != nullptr && tid->cb == sizeof(GUID)) {
		ra.template_folder_id = rules_inbox;
		ra.template_message_id = meid.messageId();
		ra.template_guid = rop_util_binary_to_guid(tid);
		return nullptr;
	}

	message_content_ptr copy(content->dup());
	if (copy == nullptr)
		return "UnexpectedError";
	auto &props = copy->proplist;
	static constexpr proptag_t rm[] = {
		PidTagMid, PidTagChangeNumber, PR_CHANGE_KEY,
		PR_PREDECESSOR_CHANGE_LIST, PR_ENTRYID, PR_SOURCE_KEY,
		PR_PARENT_SOURCE_KEY, PR_PARENT_ENTRYID,
	};
	for (auto t : rm)
		props.erase(t);
	auto marker = named(NtRuleTemplate, true);
	if (marker == 0)
		return "UnexpectedError";
	auto guid = GUID::random_new();
	char gbuf[16];
	EXT_PUSH ep;
	if (!ep.init(gbuf, sizeof(gbuf), 0) || ep.p_guid(guid) != pack_result::ok)
		return "UnexpectedError";
	BINARY gbin{sizeof(gbuf), {gbuf}};
	uint8_t one = 1;
	if (props.set(PR_MESSAGE_CLASS, "IPM.Note.Rules.ReplyTemplate.Microsoft") != ecSuccess ||
	    props.set(PR_ASSOCIATED, &one) != ecSuccess ||
	    props.set(PR_REPLY_TEMPLATE_ID, &gbin) != ecSuccess ||
	    props.set(PROP_TAG(PT_BOOLEAN, marker), &one) != ecSuccess)
		return "UnexpectedError";
	uint64_t outmid = 0, outcn = 0;
	ec_error_t err = ecSuccess;
	if (!exmdb.write_message(dir.c_str(), CP_ACP, rules_inbox, copy.get(),
	    {}, &outmid, &outcn, &err) || err != ecSuccess)
		return "UnexpectedError";
	created_templates.emplace_back(eid_t(outmid));
	ra.template_folder_id = rules_inbox;
	ra.template_message_id = eid_t(outmid);
	ra.template_guid = guid;
	return nullptr;
} catch (const std::exception &) {
	return "InvalidValue";
}

/**
 * @brief      Delete templates made for a request that did not go through
 */
void RulesEnv::rollback()
{
	if (created_templates.empty())
		return;
	BOOL partial = false;
	if (!exmdb.delete_messages(dir.c_str(), CP_ACP, nullptr, rules_inbox,
	    created_templates, true, &partial))
		/* Ignore. We already in a "destructor". */;
	created_templates.clear();
}

const char *RulesEnv::resolve_address(Rules::Address &a)
{
	if (strcasecmp(a.routing.c_str(), "EX") == 0) {
		try {
			a.email = ctx.essdn_to_username(a.email);
		} catch (const std::exception &) {
			return "InvalidAddress";
		}
	}
	a.routing = "SMTP";
	if (a.email.find('@') == a.email.npos)
		return "InvalidAddress";
	return nullptr;
}

bool RulesEnv::folder_ref(const MOVECOPY_ACTION &mc, Rules::FolderRef &ref, bool &trash) try
{
	std::string tdir;
	uint64_t fid = 0;
	sBase64Binary eid;
	if (mc.same_store) {
		auto sv = static_cast<const SVREID *>(mc.pfolder_eid);
		if (sv == nullptr || sv->pbin != nullptr)
			return false;
		tdir = dir;
		fid = sv->folder_id;
		eid = sBase64Binary(ctx.getFolderEntryId(dir, fid));
	} else {
		auto se = mc.pstore_eid;
		auto bin = static_cast<const BINARY *>(mc.pfolder_eid);
		if (se == nullptr || bin == nullptr || se->pserver_name == nullptr ||
		    se->wrapped_provider_uid != g_muidStorePrivate)
			return false;
		sFolderEntryId feid(bin->pv, bin->cb);
		if (!feid.isPrivate())
			return false;
		eid = sBase64Binary(bin);
		auto spec = ctx.resolveFolder(tFolderId(eid, tBaseItemId::ID_FOLDER));
		tdir = ctx.getDir(spec);
		fid = spec.folderId;
	}
	/*
	 * Exchange cannot move into another mailbox, and Outlook for Mac
	 * offers to delete such rules. Report them as not supported.
	 */
	if (tdir != dir || !sFolderEntryId(eid.data(), eid.size()).isPrivate())
		return false;
	trash = eid_t(fid).gcv() == PRIVATE_FID_DELETED_ITEMS;
	/* Outlook for Mac crashes on a rule folder without ChangeKey */
	auto ck = ctx.getFolderProp<BINARY>(tdir, fid, PR_CHANGE_KEY);
	if (ck == nullptr)
		return false;
	ref.id = base64_encode(tFolderId(std::move(eid), tBaseItemId::ID_FOLDER).serializeId());
	ref.change_key = base64_encode(*ck);
	return true;
} catch (const std::exception &) {
	return false;
}

bool RulesEnv::template_ref(const REPLY_ACTION &ra, Rules::ItemRef &ref) try
{
	auto eid = ctx.getItemEntryId(dir, ra.template_message_id);
	ref.id = base64_encode(tItemId(sBase64Binary(eid), tBaseItemId::ID_ITEM).serializeId());
	return true;
} catch (const std::exception &) {
	return false;
}

bool RulesEnv::essdn_to_smtp(const char *essdn, std::string &smtp) try
{
	smtp = ctx.essdn_to_username(essdn);
	return true;
} catch (const std::exception &) {
	return false;
}

/**
 * @brief      Resolve the mailbox of a rules request
 *
 * Rules of another mailbox need owner rights on its Inbox, as
 * ropModifyRules does.
 *
 * @return     Home directory and user name
 */
static std::pair<std::string, std::string>
rules_mailbox(const context &ctx, const std::optional<std::string> &smtp)
{
	std::string user = smtp && !smtp->empty() ? *smtp : ctx.auth_info().username;
	sFolderSpec inbox(user, rules_inbox);
	inbox.location = sFolderSpec::PRIVATE;
	auto dir = ctx.getDir(inbox);
	if (!(ctx.permissions(dir, inbox.folderId) & frightsOwner))
		throw mb_error::AccessDenied(E3607);
	return {std::move(dir), std::move(user)};
}

/**
 * @brief      Message ids of the Outlook rule blob FAIs in the Inbox
 */
static std::vector<eid_t> find_rule_blobs(const context &ctx, const std::string &dir)
{
	auto &exmdb = ctx.be().exmdb;
	static constexpr RESTRICTION_EXIST rst_a = {PR_MESSAGE_CLASS};
	static constexpr RESTRICTION_CONTENT rst_b = {FL_IGNORECASE, PR_MESSAGE_CLASS, {PT_UNICODE, deconst("IPM.RuleOrganizer")}};
	static constexpr RESTRICTION rst_c[2] = {{RES_EXIST, {deconst(&rst_a)}}, {RES_CONTENT, {deconst(&rst_b)}}};
	static constexpr RESTRICTION_AND_OR rst_d = {std::size(rst_c), deconst(rst_c)};
	static constexpr RESTRICTION rst_e = {RES_AND, {deconst(&rst_d)}};
	uint32_t table_id = 0, count = 0;
	if (!exmdb.load_content_table(dir.c_str(), CP_ACP, rules_inbox, nullptr,
	    TABLE_FLAG_ASSOCIATED, &rst_e, nullptr, &table_id, &count))
		throw mb_error::InternalServerError(E3608);
	auto cl = HX::make_scope_exit([&]() { exmdb.unload_table(dir.c_str(), table_id); });
	std::vector<eid_t> mids;
	if (count == 0)
		return mids;
	static constexpr proptag_t tags[] = {PidTagMid};
	TARRAY_SET set{};
	if (!exmdb.query_table(dir.c_str(), nullptr, CP_ACP, table_id, {tags, std::size(tags)}, 0, count, &set))
		throw mb_error::InternalServerError(E3608);
	for (const auto &row : set)
		if (auto mid = row.get<const eid_t>(PidTagMid))
			mids.emplace_back(*mid);
	return mids;
}

/**
 * @brief      Load the visible rules of the Inbox, in execution order
 */
static std::vector<rule_row> load_rules(const context &ctx,
    const std::string &dir, bool all = false)
{
	auto &exmdb = ctx.be().exmdb;
	uint32_t table_id = 0, count = 0;
	if (!exmdb.load_rule_table(dir.c_str(), rules_inbox, 0, nullptr, &table_id, &count))
		throw mb_error::InternalServerError(E3606);
	auto cl = HX::make_scope_exit([&]() { exmdb.unload_table(dir.c_str(), table_id); });
	std::vector<rule_row> rows;
	if (count == 0)
		return rows;
	static constexpr proptag_t tags[] = {
		PR_RULE_ID, PR_RULE_SEQUENCE, PR_RULE_STATE, PR_RULE_NAME,
		PR_RULE_PROVIDER, PR_RULE_LEVEL, PR_RULE_CONDITION, PR_RULE_ACTIONS,
	};
	TARRAY_SET set{};
	if (!exmdb.query_table(dir.c_str(), nullptr, CP_ACP, table_id, {tags, std::size(tags)}, 0, count, &set))
		throw mb_error::InternalServerError(E3606);
	for (auto &row : set) {
		auto id = row.get<const uint64_t>(PR_RULE_ID);
		if (id == nullptr || (!all && !Rules::is_visible(row)))
			continue;
		auto seq = row.get<const uint32_t>(PR_RULE_SEQUENCE);
		auto st = row.get<const uint32_t>(PR_RULE_STATE);
		rows.emplace_back(*id, seq != nullptr ? *seq : 0, st != nullptr ? *st : 0, &row);
	}
	std::stable_sort(rows.begin(), rows.end(), [](const rule_row &a, const rule_row &b) {
		return a.seq != b.seq ? a.seq < b.seq : eid_t(a.id).gcv() < eid_t(b.id).gcv();
	});
	return rows;
}

/**
 * @brief      Process GetInboxRulesRequest
 *
 * Returns the Inbox rules managed through the rules organizer, in execution
 * order. Rules that the model cannot express come back with
 * IsNotSupported.
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetInboxRulesResponse execute(mGetInboxRulesRequest &&request, const context &ctx)
{
	mGetInboxRulesResponse data;
	try {
		auto [dir, user] = rules_mailbox(ctx, request.MailboxSmtpAddress);
		/* MS-OXWSRULES v9.0 §3.1.4.1.3.2: always present */
		data.OutlookRuleBlobExists = !find_rule_blobs(ctx, dir).empty();
		RulesEnv env(ctx, dir, user);
		int32_t prio = 0;
		for (const auto &row : load_rules(ctx, dir)) {
			auto rule = Rules::from_mapi(*row.props, env);
			rule.priority = ++prio;
			data.InboxRules.emplace_back(std::move(rule));
		}
		data.success();
	} catch (const mb_error &err) {
		data = mGetInboxRulesResponse();
		static_cast<mResponseMessageType &>(data) = mResponseMessageType(err);
	}
	return data;
}

namespace {

/**
 * @brief      Rule list entry during UpdateInboxRules
 */
struct rule_slot {
	const rule_row *old = nullptr; /* nullptr: created */
	const Rules::Rule *rule = nullptr; /* nullptr: unchanged */
	RESTRICTION *cond = nullptr;
	RULE_ACTIONS *acts = nullptr;
	uint32_t state = 0;
};

/**
 * @brief      Organizer2 provider data, outlook_rule_spec.rst "FAI message: RuleV2"
 */
BINARY *provider_data()
{
	auto bin = context::construct<BINARY>();
	bin->cb = 16;
	bin->pv = context::alloc(16);
	double apptime = static_cast<double>(time(nullptr)) / 86400 + 25569;
	EXT_PUSH ep;
	if (!ep.init(bin->pv, 16, 0) || ep.p_uint32(1) != pack_result::ok ||
	    ep.p_uint32(1) != pack_result::ok || ep.p_double(apptime) != pack_result::ok)
		throw mb_error::NotEnoughMemory(E3129);
	return bin;
}

/**
 * @brief      Delete reply templates of managed rules that no rule uses anymore
 */
void purge_templates(const context &ctx, const std::string &dir)
{
	auto &exmdb = ctx.be().exmdb;
	propid_t marker = 0;
	try {
		marker = ctx.getNamedPropId(dir, NtRuleTemplate, false);
	} catch (const std::exception &) {
		return;
	}
	if (marker == 0)
		return;
	RESTRICTION_EXIST ex{PROP_TAG(PT_BOOLEAN, marker)};
	RESTRICTION res{RES_EXIST, {&ex}};
	uint32_t table_id = 0, count = 0;
	if (!exmdb.load_content_table(dir.c_str(), CP_ACP, rules_inbox, nullptr,
	    TABLE_FLAG_ASSOCIATED, &res, nullptr, &table_id, &count))
		return;
	auto cl = HX::make_scope_exit([&]() { exmdb.unload_table(dir.c_str(), table_id); });
	if (count == 0)
		return;
	static constexpr proptag_t tags[] = {PidTagMid};
	TARRAY_SET set{};
	if (!exmdb.query_table(dir.c_str(), nullptr, CP_ACP, table_id, {tags, std::size(tags)}, 0, count, &set))
		return;
	std::unordered_set<uint64_t> used;
	for (const auto &row : load_rules(ctx, dir, true)) {
		auto acts = row.props->get<const RULE_ACTIONS>(PR_RULE_ACTIONS);
		if (acts == nullptr)
			continue;
		for (const auto &a : *acts)
			if ((a.type == OP_REPLY || a.type == OP_OOF_REPLY) && a.pdata != nullptr)
				used.insert(static_cast<const REPLY_ACTION *>(a.pdata)->template_message_id);
	}
	std::vector<eid_t> orphans;
	for (const auto &row : set)
		if (auto mid = row.get<const eid_t>(PidTagMid); mid != nullptr && !used.contains(*mid))
			orphans.emplace_back(*mid);
	if (orphans.empty())
		return;
	BOOL partial = false;
	if (!exmdb.delete_messages(dir.c_str(), CP_ACP, nullptr, rules_inbox,
	    orphans, true, &partial))
		/* ignore */;
}

}

/**
 * @brief      Process UpdateInboxRulesRequest
 *
 * All operations are validated first. Any error leaves the rules untouched
 * and reports every failed operation, MS-OXWSRULES v9.0 §3.1.4.2. The
 * remaining changes are written in one update_folder_rule batch.
 *
 * Priorities are positions among the rules GetInboxRules returns. The
 * sequence numbers those rules had are reused, so delegate and
 * out-of-office rules keep their place in the execution order.
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mUpdateInboxRulesResponse execute(mUpdateInboxRulesRequest &&request, const context &ctx)
{
	mUpdateInboxRulesResponse data;
	std::optional<RulesEnv> env;
	try {
		auto &exmdb = ctx.be().exmdb;
		auto [dir, user] = rules_mailbox(ctx, request.MailboxSmtpAddress);
		bool remove_blob = request.RemoveOutlookRuleBlob.value_or(false);
		auto blobs = find_rule_blobs(ctx, dir);
		if (!blobs.empty() && !remove_blob)
			throw mb_error::OutlookRuleBlobExists(E3609);
		auto rows = load_rules(ctx, dir);
		env.emplace(ctx, dir, user);

		std::vector<rule_slot> list;
		for (const auto &row : rows)
			list.emplace_back(&row, nullptr, nullptr, nullptr, row.state);
		auto find = [&](const std::string &id) {
			auto v = Rules::decode_rule_id(id);
			return v ? std::find_if(list.begin(), list.end(), [&](const rule_slot &s) {
				return s.old != nullptr && s.old->id == *v;
			}) : list.end();
		};
		std::unordered_set<std::string> touched;
		std::vector<Rules::OperationError> errors;
		for (size_t i = 0; i < request.Operations.size(); ++i) {
			auto &op = request.Operations[i];
			std::string id = op.kind == Rules::Operation::DELETE ? op.rule_id :
			                 op.rule.id.value_or(std::string{});
			std::vector<Rules::ValidationError> ve;
			auto it = list.end();
			if (op.kind == Rules::Operation::DELETE ||
			    (op.kind == Rules::Operation::SET && op.rule.id)) {
				it = find(id);
				if (!id.empty() && !touched.insert(id).second)
					ve.emplace_back("RuleId", "DuplicatedOperationOnTheSameRule",
						"Only one operation per rule is allowed.", id);
				else if (it == list.end())
					ve.emplace_back("RuleId", "RuleNotFound", "The rule was not found.", id);
			}
			if (op.kind == Rules::Operation::DELETE) {
				if (ve.empty())
					list.erase(it);
				else
					errors.emplace_back(static_cast<int32_t>(i), std::move(ve));
				continue;
			}
			Rules::strip_wildcards(op.rule);
			auto rv = Rules::validate(op.rule, op.kind);
			ve.insert(ve.end(), rv.begin(), rv.end());
			if (ve.empty() && it != list.end() && op.kind == Rules::Operation::SET &&
			    Rules::from_mapi(*it->old->props, *env).not_supported.value_or(false))
				ve.emplace_back("IsNotSupported", "UnsupportedRule",
					"The rule cannot be changed through EWS.", id);
			rule_slot slot;
			if (ve.empty() && Rules::to_mapi(op.rule, *env, slot.cond, slot.acts, ve)) {
				uint32_t state = 0;
				if (op.kind == Rules::Operation::SET) {
					slot.old = it->old;
					state = it->state & ~(ST_ENABLED | ST_EXIT_LEVEL);
					if (!op.rule.in_error.value_or(true))
						state &= ~(ST_ERROR | ST_PARSE_ERROR);
					list.erase(it);
				}
				auto &stop = op.rule.actions.v[Rules::A_StopProcessingRules];
				if (op.rule.enabled)
					state |= ST_ENABLED;
				if (stop && stop->flag)
					state |= ST_EXIT_LEVEL;
				slot.rule = &op.rule;
				slot.state = state;
				auto pos = std::min(static_cast<size_t>(op.rule.priority - 1), list.size());
				list.insert(list.begin() + pos, slot);
			}
			if (!ve.empty())
				errors.emplace_back(static_cast<int32_t>(i), std::move(ve));
		}
		if (!errors.empty()) {
			env->rollback();
			data.error("ErrorInboxRulesValidationError",
				"Validation error occurred during rule operation execution.");
			data.RuleOperationErrors = std::move(errors);
			return data;
		}

		if (remove_blob && !blobs.empty()) {
			BOOL partial = false;
			if (!exmdb.delete_messages(dir.c_str(), CP_ACP, nullptr,
			    rules_inbox, blobs, true, &partial))
				throw mb_error::InternalServerError(E3610);
		}

		std::vector<uint32_t> old_seqs;
		for (const auto &row : rows)
			old_seqs.emplace_back(row.seq);
		auto seqs = Rules::assign_sequences(std::move(old_seqs), list.size());
		std::vector<RULE_DATA> batch;
		auto mkrow = [&](uint8_t flags, std::vector<TAGGED_PROPVAL> &&pv) {
			auto arr = context::alloc<TAGGED_PROPVAL>(pv.size());
			std::copy(pv.begin(), pv.end(), arr);
			batch.emplace_back(flags, TPROPVAL_ARRAY{static_cast<uint16_t>(pv.size()), arr});
		};
		for (const auto &row : rows)
			if (std::none_of(list.begin(), list.end(), [&](const rule_slot &s) { return s.old == &row; }))
				mkrow(ROW_REMOVE, {{PR_RULE_ID, deconst(&row.id)}});
		for (size_t i = 0; i < list.size(); ++i) {
			auto &s = list[i];
			auto seq = &seqs[i];
			if (s.old != nullptr && s.rule == nullptr) {
				if (s.old->seq != *seq)
					mkrow(ROW_MODIFY, {{PR_RULE_ID, deconst(&s.old->id)},
						{PR_RULE_SEQUENCE, seq}});
				continue;
			}
			std::vector<TAGGED_PROPVAL> pv = {
				{PR_RULE_NAME, deconst(s.rule->name.c_str())},
				{PR_RULE_SEQUENCE, seq},
				{PR_RULE_STATE, &s.state},
				{PR_RULE_CONDITION, s.cond},
				{PR_RULE_ACTIONS, s.acts},
			};
			if (s.old != nullptr) {
				pv.emplace_back(PR_RULE_ID, deconst(&s.old->id));
				mkrow(ROW_MODIFY, std::move(pv));
				continue;
			}
			pv.emplace_back(PR_RULE_PROVIDER, deconst("RuleOrganizer"));
			pv.emplace_back(PR_RULE_LEVEL, deconst(&uint_value_zero));
			pv.emplace_back(PR_RULE_PROVIDER_DATA, provider_data());
			mkrow(ROW_ADD, std::move(pv));
		}
		/* Removals first so they make room for the additions */
		std::stable_partition(batch.begin(), batch.end(),
			[](const RULE_DATA &r) { return r.flags == ROW_REMOVE; });
		BOOL exceed = false;
		if (!batch.empty() && !exmdb.update_folder_rule(dir.c_str(), rules_inbox,
		    static_cast<uint16_t>(batch.size()), batch.data(), &exceed))
			throw mb_error::InternalServerError(E3611);
		if (exceed)
			throw mb_error::RulesOverQuota(E3612);
		env->created_templates.clear();
		purge_templates(ctx, dir);
		data.success();
	} catch (const mb_error &err) {
		if (env)
			env->rollback();
		data = mUpdateInboxRulesResponse();
		static_cast<mResponseMessageType &>(data) = mResponseMessageType(err);
	}
	return data;
}

/**
 * @brief      Process GetServerTimeZones
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetServerTimeZonesResponse execute(mGetServerTimeZonesRequest &&request, const context &)
{
	bool full = request.ReturnFullTimeZoneData.value_or(true);
	std::vector<std::string_view> blobs;
	if (request.Ids) {
		for (const auto &id : *request.Ids)
			if (auto tzd = wintz_to_tzdef(id.c_str()))
				blobs.emplace_back(*tzd);
	} else {
		blobs = wintz_all_tzdefs();
	}
	mGetServerTimeZonesResponseMessage msg;
	for (auto blob : blobs) {
		auto tzdef = EXT_PULL::bin_to_tzdef(blob);
		if (tzdef && tzdef->keyname.size() > 0)
			msg.TimeZoneDefinitions.emplace_back(std::move(*tzdef), full);
	}
	std::sort(msg.TimeZoneDefinitions.begin(), msg.TimeZoneDefinitions.end(),
		[](const tServerTimeZone &a, const tServerTimeZone &b) { return a.tz.keyname < b.tz.keyname; });
	msg.success();
	mGetServerTimeZonesResponse data;
	data.ResponseMessages.emplace_back(std::move(msg));
	return data;
}

/**
 * @brief      Process GetUserAvailabilityRequest
 *
 * Resolves the request timezone and returns free/busy data for the selected
 * mailboxes. Any per-mailbox failures are reported through the response
 * messages instead of aborting the whole request.
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetUserAvailabilityResponse execute(mGetUserAvailabilityRequest &&request, const context &ctx)
{
	if (!request.FreeBusyViewOptions && !request.SuggestionsViewOptions)
		throw mb_error::InvalidFreeBusyViewType(E3013);
	if (!request.TimeZone && ctx.tz_context())
		request.TimeZone.emplace(*ctx.tz_context());

	mGetUserAvailabilityResponse data;
	data.FreeBusyResponseArray.emplace().reserve(request.MailboxDataArray.size());

	if (!request.TimeZone) {
		const auto err = mb_error::TimeZone(E3014);
		for (size_t i = 0; i < request.MailboxDataArray.size(); ++i) {
			auto& fbr = data.FreeBusyResponseArray->emplace_back();
			fbr.ResponseMessage.emplace(err);
		}
		return data;
	}

	tDuration &TimeWindow = request.FreeBusyViewOptions ?
	                        request.FreeBusyViewOptions->TimeWindow :
	                        request.SuggestionsViewOptions->DetailedSuggestionsWindow;

	tFreeBusyViewOptions default_view_options;
	const auto &view_options = request.FreeBusyViewOptions ?
	                           *request.FreeBusyViewOptions :
	                           default_view_options;

	const tSerializableTimeZone& timezone = *request.TimeZone;
	const auto windowStart = timezone.remove(TimeWindow.StartTime);
	const auto windowEnd = timezone.remove(TimeWindow.EndTime);
	auto start = clock::to_time_t(windowStart);
	auto end   = clock::to_time_t(windowEnd);
	auto interval = view_options.interval();
	if (view_options.merged() && (interval < 5 || interval > 1440 ||
	    interval * 60 > end - start))
		throw mb_error::InvalidMergedFreeBusyInterval(E3614);
	if (view_options.merged() && end - start > 62 * 86400)
		throw mb_error::TimeIntervalTooBig(E3615);

	for (const tMailboxData &MailboxData : request.MailboxDataArray) try {
		std::string maildir;
		try {
			maildir = ctx.get_maildir(MailboxData.Email);
		} catch (const mb_error &) {
			/* Not a local mailbox: report an empty view like Exchange */
			auto &fbr = data.FreeBusyResponseArray->emplace_back();
			fbr.FreeBusyView.emplace();
			fbr.ResponseMessage.emplace(mb_error::MailRecipientNotFound(E3499));
			continue;
		}
		/* No user means the owner, see get_freebusy() */
		tFreeBusyView fbv(maildir == ctx.auth_info().maildir ? nullptr :
			ctx.auth_info().username, maildir.c_str(),
			ctx.be().x500_org_name.c_str(), start, end,
			view_options);
		mFreeBusyResponse& fbr = data.FreeBusyResponseArray->emplace_back(std::move(fbv));
		if (fbr.FreeBusyView && fbr.FreeBusyView->CalendarEventArray) {
			for (auto &event : *fbr.FreeBusyView->CalendarEventArray) {
				event.StartTime.offset = timezone.offset(event.StartTime.time);
				event.EndTime.offset = timezone.offset(event.EndTime.time);
			}
		}
		fbr.ResponseMessage.emplace().success();
	} catch (const mb_error &err) {
		mFreeBusyResponse& fbr = data.FreeBusyResponseArray->emplace_back();
		if (err.type == "ErrorNoFreeBusyAccess")
			fbr.FreeBusyView.emplace();
		fbr.ResponseMessage.emplace(err);
	} catch (const std::exception &err) {
		mlog(LV_ERR, "[%s#%d] failed to resolve availability for %s: %s",
		     ctx.be().tag, ctx.context_id(), MailboxData.Email.Address.c_str(), err.what());
		mFreeBusyResponse& fbr = data.FreeBusyResponseArray->emplace_back();
		fbr.ResponseMessage.emplace(mb_error::InternalServerError(err.what()));
	}

	return data;
}

/**
 * @brief      Process GetUserOofSettingsRequest
 *
 * Provides the functionality of GetUserOofSettingsRequest
 *
 * @todo       Check if error handling can be improved
 *             (using the response message instead of exceptions)
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetUserOofSettingsResponse execute(mGetUserOofSettingsRequest &&request, const context &ctx)
{
	ctx.normalize(request.Mailbox);
	if (strcasecmp(request.Mailbox.Address.c_str(), ctx.auth_info().username)) {
		mGetUserOofSettingsResponse data;
		data.ResponseMessage = mResponseMessageType(mb_error::AccessDenied(E3011));
		return data;
	}

	//Initialize response data structure
	mGetUserOofSettingsResponse data;
	data.OofSettings.emplace();

	//Get OOF state
	std::string maildir = ctx.get_maildir(request.Mailbox);
	static constexpr proptag_t oof_tags[] = {
		PR_EC_OUTOFOFFICE, PR_EC_ALLOW_EXTERNAL, PR_EC_EXTERNAL_AUDIENCE,
		PR_EC_OUTOFOFFICE_FROM, PR_EC_OUTOFOFFICE_UNTIL,
		PR_EC_OUTOFOFFICE_MSG, PR_EC_EXTERNAL_REPLY,
	};
	TPROPVAL_ARRAY props{};
	if (!ctx.be().exmdb.autoreply_getprop(maildir.c_str(), CP_UTF8,
	    {oof_tags, std::size(oof_tags)}, &props))
		throw DispatchError(E3011);
	auto oof_state = props.get<const uint32_t>(PR_EC_OUTOFOFFICE);
	switch (oof_state != nullptr ? *oof_state : 0) {
	case 1:
		data.OofSettings->OofState = "Enabled"; break;
	case 2:
		data.OofSettings->OofState = "Scheduled"; break;
	default:
		data.OofSettings->OofState = "Disabled"; break;
	}
	auto allow_ext = props.get<const uint8_t>(PR_EC_ALLOW_EXTERNAL);
	auto ext_audience = props.get<const uint8_t>(PR_EC_EXTERNAL_AUDIENCE);
	if (allow_ext != nullptr && *allow_ext)
		data.OofSettings->ExternalAudience = (ext_audience != nullptr && *ext_audience) ? "Known" : "All";
	else
		data.OofSettings->ExternalAudience = "None";
	auto start_time = props.get<const mapitime_t>(PR_EC_OUTOFOFFICE_FROM);
	auto end_time = props.get<const mapitime_t>(PR_EC_OUTOFOFFICE_UNTIL);
	if (start_time != nullptr && end_time != nullptr) {
		auto &Duration = data.OofSettings->Duration.emplace();
		Duration.StartTime = rop_util_nttime_to_unix2(*start_time);
		Duration.EndTime = rop_util_nttime_to_unix2(*end_time);
	} else {
		/*
		 * Even when OOF is inactive, some Outlooks crash when XML tags
		 * are missing.
		 */
		auto &dur = data.OofSettings->Duration.emplace();
		dur.StartTime = clock::now();
		dur.EndTime = dur.StartTime + std::chrono::days(1);
	}
	auto int_reply = props.get<const char>(PR_EC_OUTOFOFFICE_MSG);
	if (int_reply != nullptr)
		data.OofSettings->InternalReply.emplace(std::string(int_reply));
	else
		data.OofSettings->InternalReply.emplace(std::string{});
	auto ext_reply = props.get<const char>(PR_EC_EXTERNAL_REPLY);
	if (ext_reply != nullptr)
		data.OofSettings->ExternalReply.emplace(std::string(ext_reply));
	else
		data.OofSettings->ExternalReply.emplace(std::string{});

	//Finalize response
	data.ResponseMessage.success();
	return data;
}

/**
 * Load the organizational photo of a mailbox
 *
 * @ctx: Request context
 * @dir: Store directory
 *
 * Returns the photo data, or nullopt if the store has none.
 */
std::optional<std::string> load_user_photo(const context &ctx, const std::string &dir)
{
	const property_name propNames[] = {{MNID_STRING, PSETID_Gromox, 0, deconst("photo")}};
	PROPID_ARRAY propIds = ctx.getNamedPropIds(dir, propNames);
	if (propIds.size() != 1)
		throw std::runtime_error("failed to get photo property id");
	const proptag_t tag = PROP_TAG(PT_BINARY, propIds[0]);
	TPROPVAL_ARRAY props;
	if (!ctx.be().exmdb.get_store_properties(dir.c_str(),
	    CP_ACP, {&tag, 1}, &props))
		throw std::runtime_error("failed to get some store property");
	auto photodata = props.get<const BINARY>(tag);
	if (photodata == nullptr || photodata->cb == 0)
		return std::nullopt;
	return std::string(*photodata);
}

/**
 * @brief      Process CopyFolder or MoveFolder
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
sMoveCopyFolderResponse execute(const mBaseMoveCopyFolder &request, const context &ctx)
{
	sFolderSpec dstFolder = ctx.resolveFolder(request.ToFolderId.FolderId);
	std::string dir = ctx.getDir(dstFolder);
	uint32_t accountId = ctx.getAccountId(ctx.auth_info().username, false);

	bool dstAccess = ctx.permissions(dir, dstFolder.folderId);

	using MCResponse = sMoveCopyFolderResponse;
	auto data = request.copy ? MCResponse(std::in_place_index_t<0>{}) :
	            MCResponse(std::in_place_index_t<1>{});
	std::visit([&](auto& d){d.ResponseMessages.reserve(request.FolderIds.size());}, data);

	sShape shape = sShape(tFolderResponseShape());

	for (const tFolderId &folderId : request.FolderIds) try {
		if (!dstAccess)
			throw mb_error::AccessDenied(E3167);
		sFolderSpec folder = ctx.resolveFolder(folderId);
		if (folder.location != dstFolder.location)
			/* Attempt to move to a different store */
			throw mb_error::CrossMailboxMoveCopy(E3168);
		folder.folderId = ctx.moveCopyFolder(dir, folder, dstFolder.folderId, accountId, request.copy);
		auto& msg = std::visit([&](auto& d) -> mFolderInfoResponseMessage&
			                    {return static_cast<mFolderInfoResponseMessage&>(d.ResponseMessages.emplace_back());}, data);
		msg.Folders.emplace_back(ctx.loadFolder(dir, folder.folderId, shape));
		msg.success();
	} catch (const mb_error &err) {
		std::visit([&](auto& d){d.ResponseMessages.emplace_back(err);}, data);
	}

	return data;
}

/**
 * @brief      Process CopyItem or MoveItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
sMoveCopyItemResponse execute(const mBaseMoveCopyItem &request, const context &ctx)
{
	sFolderSpec dstFolder = ctx.resolveFolder(request.ToFolderId.FolderId);
	std::string dir = ctx.getDir(dstFolder);

	bool dstAccess = ctx.permissions(dir, dstFolder.folderId);

	using MCResponse = sMoveCopyItemResponse;
	auto data = request.copy ? MCResponse(std::in_place_index_t<0>{}) :
	            MCResponse(std::in_place_index_t<1>{});
	std::visit([&](auto& d){d.ResponseMessages.reserve(request.ItemIds.size());}, data);

	sShape shape = sShape(tItemResponseShape());

	for (const auto &id : request.ItemIds) try {
		tItemId itemId = id.itemId();
		if (!dstAccess)
			throw mb_error::AccessDenied(E3184);
		if (id.isOccurrence())
			throw mb_error::CalendarCannotMoveOrCopyOccurrence(E3480);
		ctx.assertIdType(itemId.type, tItemId::ID_ITEM);
		sMessageEntryId meid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec sourceFolder = ctx.resolveFolder(meid);
		if (sourceFolder.target != dstFolder.target)
			throw mb_error::CrossMailboxMoveCopy(E3186);
		ctx.validate(dir, meid);
		auto rights = ctx.permissions(dir, sourceFolder.folderId);
		if (!(rights & frightsReadAny))
			throw mb_error::AccessDenied(E3185);
		ctx.assertCanReadPrivate(dir, sourceFolder, rights, meid.messageId());
		uint64_t newItemId = ctx.moveCopyItem(dir, meid, dstFolder.folderId, request.copy);
		auto& msg = std::visit([&](auto& d) -> mItemInfoResponseMessage&
			                   {return static_cast<mItemInfoResponseMessage&>(d.ResponseMessages.emplace_back());}, data);
		if (request.ReturnNewItemIds.value_or(true))
			msg.Items.emplace_back(ctx.loadItem(dir, dstFolder.folderId, newItemId, shape));
		msg.success();
	} catch (const mb_error &err) {
		std::visit([&](auto& d){d.ResponseMessages.emplace_back(err);}, data);
	}

	return data;
}

/**
 * @brief      Process SetUserOofSettingsRequest
 *
 * Provides functionality of SetUserOofSettingsRequest
 *
 * @todo       Check if error handling can be improved
 *             (using the response message instead of exceptions)
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mSetUserOofSettingsResponse execute(mSetUserOofSettingsRequest &&request, const context &ctx)
{
	ctx.normalize(request.Mailbox);
	if (strcasecmp(request.Mailbox.Address.c_str(), ctx.auth_info().username)) {
		mSetUserOofSettingsResponse data;
		data.ResponseMessage = mResponseMessageType(mb_error::AccessDenied(E3012));
		return data;
	}
	std::string maildir = ctx.get_maildir(request.Mailbox);

	tUserOofSettings& OofSettings = request.UserOofSettings;

	uint32_t oof_state = OofSettings.OofState;
	std::string externalAudience = OofSettings.ExternalAudience;
	uint8_t allow_external_oof = tolower_inplace(externalAudience) != "none";
	//Note: counterintuitive but intentional: known -> 1, all -> 0
	uint8_t external_audience = externalAudience == "known";
	if (allow_external_oof && !external_audience && externalAudience != "all")
		throw DispatchError(E3009(OofSettings.ExternalAudience));

	std::vector<TAGGED_PROPVAL> pvs;
	pvs.emplace_back(PR_EC_OUTOFOFFICE, &oof_state);
	pvs.emplace_back(PR_EC_ALLOW_EXTERNAL, &allow_external_oof);
	pvs.emplace_back(PR_EC_EXTERNAL_AUDIENCE, &external_audience);
	mapitime_t nt_start{}, nt_end{};
	if (OofSettings.Duration) {
		nt_start = rop_util_unix_to_nttime(OofSettings.Duration->StartTime);
		nt_end = rop_util_unix_to_nttime(OofSettings.Duration->EndTime);
		pvs.emplace_back(PR_EC_OUTOFOFFICE_FROM, &nt_start);
		pvs.emplace_back(PR_EC_OUTOFOFFICE_UNTIL, &nt_end);
	}
	std::string int_msg, ext_msg;
	if (OofSettings.InternalReply && OofSettings.InternalReply->Message)
		int_msg = *OofSettings.InternalReply->Message;
	pvs.emplace_back(PR_EC_OUTOFOFFICE_MSG, deconst(int_msg.c_str()));
	if (OofSettings.ExternalReply && OofSettings.ExternalReply->Message)
		ext_msg = *OofSettings.ExternalReply->Message;
	pvs.emplace_back(PR_EC_EXTERNAL_REPLY, deconst(ext_msg.c_str()));
	/*
	 * Exchange has no OOF reply subject, its replies are titled
	 * "Automatic reply: <subject>". Drop one another client stored.
	 */
	pvs.emplace_back(PR_EC_OUTOFOFFICE_SUBJECT, deconst(""));
	pvs.emplace_back(PR_EC_EXTERNAL_SUBJECT, deconst(""));
	TPROPVAL_ARRAY vals = {static_cast<uint16_t>(pvs.size()), pvs.data()};
	PROBLEM_ARRAY problems{};
	if (!ctx.be().exmdb.autoreply_setprop(maildir.c_str(), CP_UTF8,
	    &vals, &problems))
		throw DispatchError(E3012);

	mSetUserOofSettingsResponse data;
	data.ResponseMessage.success();
	return data;
}

/**
 * Collect the changes of a folder since a sync state
 *
 * @ctx:        Request context
 * @spec:       Folder to sync
 * @syncState:  State of the client, advanced to the page end
 * @filter:     Builder for a filter on the items or nullptr
 * @arg:        Argument for the builder
 * @maxItems:   Maximum number of changes to return
 * @shape:      Requested item shape
 * @soap:       Extras for SyncFolderItems or nullptr
 *
 * Returns the changes of the page.
 */
sync_page sync_items(const context &ctx, const sFolderSpec &spec,
    sSyncState &syncState, res_builder filter, void *arg, uint32_t maxItems,
    sShape &shape, sync_extra *extra)
{
	sFolderSpec folder = spec;
	if (!folder.target)
		folder.target = ctx.auth_info().username;
	std::string dir = ctx.getDir(folder.normalize());

	auto rights = itemRights(ctx, dir, folder.folderId);
	if (!(rights & itemReadRights)) {
		if (extra != nullptr)
			extra->reported = true;
		throw mb_error::AccessDenied(E3138);
	}
	auto &exmdb = ctx.be().exmdb;

	shape.special &= ~sShape::AssociatedCalendarItemId;
	ctx.restrictShape(dir, folder, rights, shape);
	RESTRICTION *res = nullptr;
	if (filter != nullptr) {
		/* Named properties differ per store */
		sGetNameId getId = [&](const PROPERTY_NAME &name) { return ctx.getNamedPropId(dir, name); };
		res = filter(arg, getId, essdnResolver(ctx));
		if (res != nullptr)
			limitRestriction(shape, *res);
	}

	uint32_t fai_count, normal_count;
	uint64_t fai_total, normal_total, last_cn, last_readcn;
	EID_ARRAY updated_mids, chg_mids, given_mids, deleted_mids, nolonger_mids, read_mids, unread_mids;
	bool getFai = extra != nullptr && extra->fai;
	auto pseen_fai = getFai ? &syncState.seen_fai : nullptr;
	if (!exmdb.get_content_sync(dir.c_str(), folder.folderId, ctx.effectiveUser(folder),
	    &syncState.given, &syncState.seen, pseen_fai, &syncState.read,
	    CP_ACP, res, TRUE, &fai_count, &fai_total, &normal_count,
	    &normal_total, &updated_mids, &chg_mids, &last_cn, &given_mids,
	    &deleted_mids, &nolonger_mids, &read_mids, &unread_mids,
	    &last_readcn))
		throw DispatchError(E3031);

	sMailboxInfo mbinfo = ctx.getMailboxInfo(dir, folder.location == folder.PUBLIC);
	// Generate message entry IDs on the fly as we have all necessary information
	// Use template entry ID and fill in the message Id as needed
	sMessageEntryId templId = ctx.be().mkMessageEntryId(mbinfo, folder.folderId, eid_t(1, 0));

	uint32_t maxSync = ctx.be().max_sync_changes;
	if (maxSync != 0 && maxItems > maxSync)
		maxItems = maxSync;
	bool clipped = false;

	if (extra != nullptr)
		extra->reported = true;
	sync_page page;
	if (deleted_mids.size() > maxItems)
		deleted_mids.resize(maxItems);
	maxItems -= deleted_mids.size();
	for (auto mid : deleted_mids) {
		page.deleted.emplace_back(templId.messageId(mid));
		syncState.given.remove(mid);
	}
	clipped = clipped || nolonger_mids.size() > maxItems;
	if (nolonger_mids.size() > maxItems)
		nolonger_mids.resize(maxItems);
	maxItems -= nolonger_mids.size();
	for (auto mid : nolonger_mids) {
		page.deleted.emplace_back(templId.messageId(mid));
		syncState.given.remove(mid);
	}
	clipped = clipped || chg_mids.size() > maxItems;
	if (chg_mids.size() > maxItems)
		chg_mids.resize(maxItems);
	maxItems -= chg_mids.size();
	uint64_t maxBytes = extra != nullptr ? extra->max_bytes : 0, bytes = 0;
	for (auto mid : chg_mids) {
		/* The other changes stay unseen and come with the next page */
		if (maxBytes != 0 && bytes >= maxBytes) {
			clipped = true;
			maxItems = 0;
			break;
		}
		auto changeNum = ctx.getItemProp<const uint64_t>(dir, mid, PidTagChangeNumber);
		if (!changeNum)
			continue;
		try {
			page.changed.emplace_back(ctx.loadItem(dir, folder.folderId, mid, shape));
			bytes += item_bytes(page.changed.back());
			if (extra != nullptr)
				extra->updated.push_back(ct_contains(updated_mids, mid));
		} catch (const std::exception &e) {
			mlog(LV_WARN, "[%s] skipping mid %llxh in sync: %s",
				ctx.be().tag, static_cast<unsigned long long>(mid), e.what());
		}
		if (!syncState.given.append(mid) || !syncState.seen.append(*changeNum))
			throw DispatchError(E3065);
	}
	/*
	 * The read states have no change number of their own to advance, so
	 * readOffset counts those that earlier pages delivered: first the
	 * read ones, then the unread ones. A page carries the next ones only.
	 */
	size_t readSkip = std::min<size_t>(syncState.readOffset, read_mids.size());
	size_t unreadSkip = std::min<size_t>(syncState.readOffset - readSkip,
	                    unread_mids.size());
	size_t readTake = std::min<size_t>(read_mids.size() - readSkip, maxItems);
	clipped = clipped || read_mids.size() - readSkip > readTake;
	maxItems -= readTake;
	for (size_t i = readSkip; i < readSkip + readTake; ++i)
		page.read.emplace_back(templId.messageId(read_mids[i]), true);
	size_t unreadTake = std::min<size_t>(unread_mids.size() - unreadSkip, maxItems);
	clipped = clipped || unread_mids.size() - unreadSkip > unreadTake;
	maxItems -= unreadTake;
	for (size_t i = unreadSkip; i < unreadSkip + unreadTake; ++i)
		page.read.emplace_back(templId.messageId(unread_mids[i]), false);
	if (!clipped) {
		syncState.seen.clear();
		syncState.seen_fai.clear();
		syncState.read.clear();
		if (last_cn) {
			auto gc = eid_t(last_cn).gcv();
			if (!syncState.seen.append_range(1, 1, gc) ||
			    (getFai && !syncState.seen_fai.append_range(1, 1, gc)))
				throw DispatchError(E3066);
		}
		if (last_readcn && !syncState.read.append_range(1, 1, eid_t(last_readcn).gcv()))
			throw DispatchError(E3448);
		syncState.readOffset = 0;
	} else {
		syncState.readOffset = readSkip + readTake + unreadSkip + unreadTake;
	}
	page.last = !clipped;
	return page;
}

/**
 * @brief      Process GetItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 *
 * @todo optimize shape generation
 */
mGetItemResponse execute(mGetItemRequest &&request, const context &ctx)
{
	mGetItemResponse data;
	data.ResponseMessages.reserve(request.ItemIds.size());
	sShape shape(request.ItemShape);
	shape.add(PR_SUBJECT);
	/* Like Exchange, unlike FindItem */
	if (request.ItemShape.BaseShape.index() >= 1)
		shape.special |= sShape::Attendees;
	auto actor = ctx.actor();
	uint32_t max_get = ctx.be().max_get_items, gotten = 0;

	for (const auto &id : request.ItemIds) try {
		if (max_get != 0 && gotten++ >= max_get)
			throw mb_error::ServerBusy(E3453);

		tItemId itemId = id.itemId();
		sMessageEntryId eid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec parentFolder = ctx.resolveFolder(eid);
		std::string dir = ctx.getDir(parentFolder);
		ctx.validate(dir, eid);
		auto rights = itemRights(ctx, dir, parentFolder.folderId);
		if (!(rights & itemReadRights))
			throw mb_error::AccessDenied(E3139);
		ctx.restrictShape(dir, parentFolder, rights, shape);
		mGetItemResponseMessage msg;
		auto mid = eid.messageId();
		if (id.holds_alternative<tOccurrenceItemId>()) {
			const tOccurrenceItemId& occurrenceId = std::get<tOccurrenceItemId>(id.asVariant());
			auto basedate = ctx.resolveOccurrenceIndex(dir, mid, occurrenceId.InstanceIndex);
			msg.Items.emplace_back(ctx.loadOccurrence(dir, parentFolder.folderId, mid, basedate, shape));
		} else if (itemId.type == tItemId::ID_OCCURRENCE) {
			sOccurrenceId oid(itemId.Id.data(), itemId.Id.size());
			ctx.checkOccurrence(dir, mid, oid.basedate);
			msg.Items.emplace_back(ctx.loadOccurrence(dir, parentFolder.folderId, mid, oid.basedate, shape));
		} else {
			msg.Items.emplace_back(ctx.loadItem(dir, parentFolder.folderId, mid, shape));
		}
		if (shape.specials() & sShape::Conflicts && parentFolder.location == sFolderSpec::PRIVATE)
			std::visit([&](auto &item) {
				if constexpr (std::is_base_of_v<sCalendarMeetingRequestCommon, std::decay_t<decltype(item)>>) {
					auto s = shape.get<uint64_t>(NtCommonStart, sShape::FL_ANY);
					auto e = shape.get<uint64_t>(NtCommonEnd, sShape::FL_ANY);
					time_t start = item.Start ? clock::to_time_t(item.Start->time) :
					               s != nullptr ? rop_util_nttime_to_unix(*s) : 0;
					time_t end = item.End ? clock::to_time_t(item.End->time) :
					             e != nullptr ? rop_util_nttime_to_unix(*e) : 0;
					if (start == 0 || end == 0)
						return;
					item.loadConflicts(dir == ctx.auth_info().maildir ? nullptr :
						ctx.auth_info().username, dir.c_str(),
						ctx.be().x500_org_name.c_str(),
						shape.get<BINARY>(NtCleanGlobalObjectId, sShape::FL_ANY), start, end);
					if (item.ConflictingMeetings)
						ctx.conflictItemIds(parentFolder, dir, *item.ConflictingMeetings);
					if (item.AdjacentMeetings)
						ctx.conflictItemIds(parentFolder, dir, *item.AdjacentMeetings);
				}
			}, msg.Items.back());

		auto subject = shape.get<const char>(PR_SUBJECT, sShape::FL_ANY);
		std::string mailbox = "public folders";
		if (parentFolder.location == sFolderSpec::PRIVATE)
			mailbox = "mailbox " + *parentFolder.target;

		mlog(LV_INFO, "%s-audit: %s accessed message \"%s\" in %s",
			ctx.be().tag, znul(actor), txt2cstr(subject).c_str(), mailbox.c_str());

		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	} catch (const std::exception &) {
		data.ResponseMessages.emplace_back(mb_error::ItemCorrupt(E3303));
	}

	return data;
}

/**
 * Check whether a message is left to the store for a later send
 *
 * @ctx:      Request context
 * @dir:      Home directory of the store
 * @folder:   Folder of the message
 * @content:  Message with the completed submit identity
 *
 * The store sends in the name of its owner. Any other sender is served
 * at once, since the store would refuse the message when it is due.
 */
static bool defer_send(const context &ctx, const std::string &dir,
    const sFolderSpec &folder, const MESSAGE_CONTENT &content)
{
	if (!ctx.defer_send() || folder.location != sFolderSpec::PRIVATE ||
	    props_to_defer_interval(content.proplist) == 0 ||
	    !ctx.actsAsOwner(dir))
		return false;
	auto repr = content.proplist.get<const char>(PR_SENT_REPRESENTING_SMTP_ADDRESS);
	return repr != nullptr &&
	       strcasecmp(repr, ctx.storeOwner(dir).c_str()) == 0;
}

/**
 * @brief      Process SendItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mSendItemResponse execute(mSendItemRequest &&request, const context &ctx)
{
	mSendItemResponse data;

	// Specified as explicit error in the documentation
	if (!request.SaveItemToFolder && request.SavedItemFolderId) {
		data.ResponseMessages.emplace_back(mb_error::InvalidSendItemSaveSettings(E3140));
		return data;
	}
	sFolderSpec saveFolder = request.SavedItemFolderId ?
		ctx.resolveFolder(request.SavedItemFolderId->FolderId) :
		sFolderSpec(tDistinguishedFolderId(Enum::sentitems));
	if (request.SavedItemFolderId && !(ctx.permissions(ctx.getDir(saveFolder), saveFolder.folderId) & frightsCreate)) {
		data.ResponseMessages.emplace_back(mb_error::AccessDenied(E3141));
		return data;
	}

	data.ResponseMessages.reserve(request.ItemIds.size());
	for (const auto &id: request.ItemIds) try {
		tItemId itemId = id.itemId();
		if (id.isOccurrence())
			throw mb_error::InvalidId(E3482);
		ctx.assertIdType(itemId.type, tItemId::ID_ITEM);
		sMessageEntryId meid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec folder = ctx.resolveFolder(meid);
		std::string dir = ctx.getDir(folder);
		auto rights = ctx.permissions(dir, folder.folderId);
		if (!(rights & frightsReadAny))
			throw mb_error::AccessDenied(E3142);
		ctx.assertCanReadPrivate(dir, folder, rights, meid.messageId());

		MESSAGE_CONTENT *rdcontent = nullptr;
		if (!ctx.be().exmdb.read_message(dir.c_str(),
		    ctx.effectiveUser(folder), CP_ACP, meid.messageId(),
		    &rdcontent) || rdcontent == nullptr)
			throw mb_error::ItemNotFound(E3403);
		/* read_message memory is ndr_stack backed, so dup() before editing */
		message_content_ptr content(rdcontent->dup());
		if (content == nullptr)
			throw mb_error::NotEnoughMemory(E3532);
		ctx.stampSubmitIdentity(dir, *content);
		ctx.validate_sendas_perms(*content);
		/* A draft carries the times of its first save */
		auto now = context::construct<mapitime_t>(rop_util_current_nttime());
		if (content->proplist.set(PR_CLIENT_SUBMIT_TIME, now) != ecSuccess ||
		    content->proplist.set(PR_MESSAGE_DELIVERY_TIME, now) != ecSuccess)
			throw mb_error::NotEnoughMemory(E3532);
		uint64_t saveFid = 0;
		if (request.SavedItemFolderId) {
			if (saveFolder.target != folder.target)
				throw mb_error::CrossMailboxMoveCopy(E3496);
			saveFid = saveFolder.folderId;
		} else if (folder.location == sFolderSpec::PRIVATE) {
			saveFid = eid_t(1, PRIVATE_FID_SENT_ITEMS);
		}
		if (defer_send(ctx, dir, folder, *content)) {
			ctx.submitDeferred(dir, meid, *rdcontent, request.SaveItemToFolder);
			data.ResponseMessages.emplace_back().success();
			continue;
		}
		ctx.send(dir, meid.messageId().gcv(), *content);

		/* Exchange moves the sent item to the save folder or drops it */
		auto username = ctx.effectiveUser(folder);
		if (!request.SaveItemToFolder) {
			auto eid = meid.messageId();
			BOOL partial = false;
			if (!ctx.be().exmdb.delete_messages(dir.c_str(),
			    CP_ACP, username, folder.folderId, {&eid, 1}, false,
			    &partial) || partial)
				throw mb_error::CannotDeleteObject(E3497);
		} else {
			auto flags = content->proplist.get<const uint32_t>(PR_MESSAGE_FLAGS);
			uint32_t newFlags = (flags != nullptr ? *flags : 0) &
			                    ~(MSGFLAG_SUBMITTED | MSGFLAG_UNSENT);
			const TAGGED_PROPVAL sprops[] = {
				{PR_MESSAGE_FLAGS, &newFlags},
				{PR_READ, deconst(&byte_value_one)},
				{PR_CLIENT_SUBMIT_TIME, now},
				{PR_MESSAGE_DELIVERY_TIME, now},
			};
			std::vector<TAGGED_PROPVAL> kept(std::begin(sprops), std::end(sprops));
			/*
			 * The kept copy names the sender like the mail that
			 * went out and has its Message-ID, for answers to find
			 * it.
			 */
			for (auto tag : {PR_SENT_REPRESENTING_NAME, PR_SENDER_NAME,
			     PR_INTERNET_MESSAGE_ID}) {
				auto name = content->proplist.get<char>(tag);
				auto was = rdcontent->proplist.get<const char>(tag);
				if (name != nullptr && (was == nullptr || strcmp(name, was) != 0))
					kept.emplace_back(tag, name);
			}
			const TPROPVAL_ARRAY proplist = {
				static_cast<uint16_t>(kept.size()), kept.data()};
			/* The copy made by the move gets a change number of its own */
			bool move = saveFid != 0 && saveFid != folder.folderId;
			PROBLEM_ARRAY problems;
			bool ok = move ?
			          ctx.be().exmdb.set_message_properties(dir.c_str(),
			          username, CP_ACP, meid.messageId(), &proplist, &problems) :
			          ctx.setItemProps(dir, username, meid.messageId(), proplist);
			if (!ok)
				throw mb_error::ItemSave(E3498);
			if (move)
				ctx.moveCopyItem(dir, meid, saveFid, false);
		}

		data.ResponseMessages.emplace_back().success();
	} catch (const mb_error &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

/**
 * @brief      Update one folder
 *
 * @param      ctx      Request context
 * @param      folder   Folder to update
 * @param      patch    Source of the changes
 *
 * @return     Folder with id only
 */
sFolder update_folder(const context &ctx, const sFolderSpec &folder,
    const folder_patch &patch)
{
	auto actor = ctx.actor();
	std::string dir = ctx.getDir(folder);
	if (!(ctx.permissions(dir, folder.folderId) & frightsEditAny))
		throw mb_error::AccessDenied(E3174);
	sShape shape;
	patch.declare(patch.arg, shape);
	ctx.getNamedTags(dir, shape, true);
	patch.apply(patch.arg, shape);
	const auto &upd = shape.upd();
	bool permission_change = upd.permissionSet || upd.calendarPermissionSet;
	TPROPVAL_ARRAY props = shape.write();
	PROPTAG_ARRAY tagsRm = shape.remove();
	/*
	 * The store leaves out a name that a folder beside this one has and
	 * writes the rest. Refuse it before anything is written.
	 */
	static constexpr proptag_t parentTag[] = {PidTagParentFolderId};
	auto name = props.get<const char>(PR_DISPLAY_NAME);
	auto parent = name == nullptr ? nullptr : ctx.getFolderProps(dir,
	              folder.folderId, parentTag).get<const uint64_t>(
	              PidTagParentFolderId);
	if (parent != nullptr) {
		uint64_t other = 0;
		if (!ctx.be().exmdb.get_folder_by_name(dir.c_str(), *parent,
		    name, &other))
			throw mb_error::FolderSave(E3697);
		if (other != 0 && other != folder.folderId)
			throw mb_error::FolderExists(E3696);
	}
	PROBLEM_ARRAY problems;
	if (!ctx.be().exmdb.set_folder_properties(dir.c_str(), CP_ACP,
	    folder.folderId, &props, &problems))
		throw mb_error::FolderSave(E3175);
	for (const auto &p : problems)
		if (p.err == ecDuplicateName)
			throw mb_error::FolderExists(E3696);
	if (!ctx.be().exmdb.remove_folder_properties(dir.c_str(),
	    folder.folderId, tagsRm))
		throw mb_error::FolderSave(E3176);
	if (upd.permissionSet) {
		upd.permissionSet.raise();
		ctx.writePermissions(dir, folder.folderId, upd.permissionSet.value->write());
	} else if (upd.calendarPermissionSet) {
		upd.calendarPermissionSet.raise();
		ctx.writePermissions(dir, folder.folderId, upd.calendarPermissionSet.value->write());
	}
	ctx.updated(dir, folder);
	sShape idOnly((tFolderResponseShape()));
	idOnly.add(PR_DISPLAY_NAME);
	sFolder result = ctx.loadFolder(dir, folder.folderId, idOnly);

	if (permission_change) {
		auto folder_name =
			idOnly.get<const char>(PR_DISPLAY_NAME, sShape::FL_ANY);

		std::string mailbox = "public folders";
		if (folder.location == sFolderSpec::PRIVATE)
			mailbox = "mailbox " + *folder.target;

		mlog(LV_INFO, "%s-audit: %s changed permissions on folder \"%s\" in %s",
			ctx.be().tag, znul(actor), txt2cstr(folder_name).c_str(),
			mailbox.c_str());
	}
	return result;
}

///////////////////////////////////////////////////////////////////////////////
// Instant search

namespace {

/* Largest first and largest later page that EXC returns */
static constexpr int64_t searchPageSize = 25, searchPageMax = 200;
/* SortKey counts .NET ticks, whose epoch is 1600 years before FILETIME */
static constexpr int64_t searchTickOffset = 504911232000000000LL;

static const PROPERTY_NAME NtSideEffects = {MNID_ID, PSETID_Common, PidLidSideEffects};
/* EXC reports PR_NORMALIZED_SUBJECT under this name in search results */
static const PROPERTY_NAME NtSearchNormalizedSubject =
	{MNID_ID, PSETID_Common, PROP_ID(PR_NORMALIZED_SUBJECT)};

enum class SearchKind : uint8_t { mail, message, calendar, contacts };

/**
 * @hidePrivate: The reader does not see private items
 */
struct SearchFolder {
	std::string dir;
	uint64_t fid = 0;
	bool hidePrivate = false;
};

/* @folder: Index into the SearchFolder or SearchCursor::Group list */
struct SearchHit {
	uint64_t time = 0, mid = 0;
	size_t folder = 0;

	auto operator<=>(const SearchHit &o) const {
		return std::pair(time, eid_t(mid).gcv()) <=>
		       std::pair(o.time, eid_t(o.mid).gcv());
	}
};

/* Hits of a search so far, for the next page of its session */
struct SearchCursor {
	/*
	 * Folders of one store with one restriction. @time and @mid are where
	 * search_messages goes on.
	 */
	struct Group {
		std::string dir;
		std::vector<eid_t> fids;
		bool hidePrivate = false;
		uint64_t time = UINT64_MAX, mid = UINT64_MAX;
		std::deque<SearchHit> pending;
		bool done = false;
	};

	std::string key;
	std::vector<Group> groups;
	std::vector<SearchHit> hits;
	bool done = false;
	gromox::time_point used;
};

static constexpr size_t searchCursorMax = 64;
static constexpr auto searchCursorLife = std::chrono::minutes(15);
static std::mutex searchCursorLock;
static std::list<SearchCursor> searchCursors;

/* The cursor stays out of the cache while a request uses it */
static std::optional<SearchCursor> searchCursorTake(const std::string &key)
{
	std::lock_guard lk(searchCursorLock);
	auto now = tp_now();
	std::erase_if(searchCursors, [&](const SearchCursor &c)
		{ return now - c.used > searchCursorLife; });
	auto it = std::find_if(searchCursors.begin(), searchCursors.end(),
	          [&](const SearchCursor &c) { return c.key == key; });
	if (it == searchCursors.end())
		return std::nullopt;
	std::optional<SearchCursor> cur(std::move(*it));
	searchCursors.erase(it);
	return cur;
}

static void searchCursorPut(SearchCursor &&cur)
{
	cur.used = tp_now();
	std::lock_guard lk(searchCursorLock);
	searchCursors.emplace_front(std::move(cur));
	while (searchCursors.size() > searchCursorMax)
		searchCursors.pop_back();
}

static std::string searchCursorKey(const std::string &session,
    const context &ctx, const std::string &query, SearchKind kind,
    bool includeDeleted, const std::vector<SearchFolder> &folders)
{
	auto key = fmt::format("{}\n{}\n{}\n{}\n{}", session,
	           znul(ctx.auth_info().username), query,
	           static_cast<int>(kind), includeDeleted);
	for (const auto &f : folders)
		key += fmt::format("\n{}:{:x}:{}", f.dir, f.fid, f.hidePrivate);
	return key;
}

static std::vector<SearchCursor::Group>
searchGroups(const std::vector<SearchFolder> &folders)
{
	std::vector<SearchCursor::Group> groups;
	for (const auto &f : folders) {
		auto same = [&](const SearchCursor::Group &x) {
			return x.dir == f.dir && x.hidePrivate == f.hidePrivate;
		};
		auto g = std::find_if(groups.begin(), groups.end(), same);
		if (g == groups.end())
			g = groups.insert(g, {f.dir, {}, f.hidePrivate});
		g->fids.push_back(f.fid);
	}
	return groups;
}

static bool listNamesAny(const std::optional<std::string> &list)
{
	std::vector<std::string> words;
	if (list.has_value())
		words = gx_split_ws(*list);
	return std::any_of(words.begin(), words.end(),
	       [](const std::string &w) { return w != "None"; });
}

/*
 * Exchange accepts any GUID except the null GUID, even one that
 * StartSearchSession has never seen.
 */
static void checkSearchSession(const std::optional<std::string> &id)
{
	GUID guid{};
	if (!id)
		throw mb_error::InvalidArgument(E3635);
	if (!guid.from_str(id->c_str()))
		throw mb_error::InvalidRequest(E3634);
	if (guid == GUID{})
		throw mb_error::InvalidArgument(E3635);
}

static void checkSearchIdFormat(const std::optional<Enum::IdFormatType> &format)
{
	if (format && *format != Enum::EwsId && *format != Enum::HexEntryId)
		throw mb_error::InvalidArgument(E3638);
}

static SRestriction *resGroup(mapi_rtype rt, const std::vector<SRestriction *> &nodes)
{
	auto list = context::construct<SOrRestriction>();
	list->count = nodes.size();
	list->pres  = nodes.empty() ? nullptr :
	              context::alloc<SRestriction>(nodes.size());
	for (size_t i = 0; i < nodes.size(); ++i)
		list->pres[i] = *nodes[i];
	auto res   = context::construct<SRestriction>();
	res->rt    = rt;
	res->andor = list;
	return res;
}

static SRestriction *resContent(proptag_t tag, const char *text)
{
	auto cont = context::construct<SContentRestriction>();
	cont->fuzzy_level     = FL_SUBSTRING | FL_IGNORECASE;
	cont->proptag         = tag;
	cont->propval.proptag = CHANGE_PROP_TYPE(tag, PT_UNICODE);
	cont->propval.pvalue  = deconst(text);
	auto res  = context::construct<SRestriction>();
	res->rt   = RES_CONTENT;
	res->cont = cont;
	return res;
}

static SRestriction *resContentAny(std::initializer_list<proptag_t> tags,
    const char *text)
{
	std::vector<SRestriction *> nodes;
	for (auto tag : tags)
		nodes.emplace_back(resContent(tag, text));
	return resGroup(RES_OR, nodes);
}

static SRestriction *resSub(proptag_t subobject, const SRestriction *inner)
{
	auto sub = context::construct<SSubRestriction>();
	sub->subobject = subobject;
	sub->res = *inner;
	auto res = context::construct<SRestriction>();
	res->rt  = RES_SUBRESTRICTION;
	res->sub = sub;
	return res;
}

static SRestriction *resBool(proptag_t tag, bool value)
{
	auto prop = context::construct<SPropertyRestriction>();
	prop->relop = relop::eq;
	prop->proptag = prop->propval.proptag = tag;
	prop->propval.pvalue = context::construct<uint8_t>(value);
	auto res  = context::construct<SRestriction>();
	res->rt   = RES_PROPERTY;
	res->prop = prop;
	return res;
}

static SRestriction *resNot(const SRestriction *inner)
{
	auto xnot = context::construct<SNotRestriction>();
	xnot->res = *inner;
	auto res  = context::construct<SRestriction>();
	res->rt   = RES_NOT;
	res->xnot = xnot;
	return res;
}

static SRestriction *resExist(proptag_t tag)
{
	auto exist = context::construct<SExistRestriction>();
	exist->proptag = tag;
	auto res   = context::construct<SRestriction>();
	res->rt    = RES_EXIST;
	res->exist = exist;
	return res;
}

/* The time of @tag lies in [@from, @until), in UTC seconds */
static SRestriction *resTimeRange(proptag_t tag, int64_t from, int64_t until)
{
	std::vector<SRestriction *> nodes{resExist(tag)};
	auto edge = [&](relop op, int64_t t) {
		auto prop = context::construct<SPropertyRestriction>();
		prop->relop = op;
		prop->proptag = prop->propval.proptag = tag;
		prop->propval.pvalue = context::construct<uint64_t>(
		                       rop_util_unix_to_nttime(t));
		auto res  = context::construct<SRestriction>();
		res->rt   = RES_PROPERTY;
		res->prop = prop;
		nodes.emplace_back(res);
	};
	if (from != INT64_MIN)
		edge(relop::ge, from);
	if (until != INT64_MAX)
		edge(relop::lt, until);
	return resGroup(RES_AND, nodes);
}

/* The times that DateTimeReceived falls back to, see tItem::update */
static constexpr proptag_t receivedTags[] = {PR_MESSAGE_DELIVERY_TIME,
	PR_CLIENT_SUBMIT_TIME, PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME};

/* DateTimeReceived lies in [@from, @until) */
static SRestriction *resReceived(int64_t from, int64_t until)
{
	std::vector<SRestriction *> alts, missing;
	for (auto tag : receivedTags) {
		auto nodes = missing;
		nodes.emplace_back(resTimeRange(tag, from, until));
		alts.emplace_back(resGroup(RES_AND, nodes));
		missing.emplace_back(resNot(resExist(tag)));
	}
	return resGroup(RES_OR, alts);
}

static SRestriction *resSender(const char *text)
{
	return resContentAny({PR_SENT_REPRESENTING_NAME, PR_SENDER_NAME,
	       PR_SENT_REPRESENTING_SMTP_ADDRESS, PR_SENDER_SMTP_ADDRESS,
	       PR_SENT_REPRESENTING_EMAIL_ADDRESS, PR_SENDER_EMAIL_ADDRESS}, text);
}

static SRestriction *resRecipients(const char *text)
{
	return resSub(PR_MESSAGE_RECIPIENTS, resContentAny({PR_DISPLAY_NAME,
	       PR_SMTP_ADDRESS, PR_EMAIL_ADDRESS}, text));
}

static bool searchCheap(const Search::Node &n)
{
	/* Times and flags cost less to check than texts */
	using Field = Search::Field;
	return n.kind == Search::Node::Kind::term &&
	       (n.field == Field::received || n.field == Field::sent ||
	       n.field == Field::isread || n.field == Field::hasattachment);
}

/**
 * @categories: Tag of the Keywords property in the searched store, or 0
 *
 * The body comes last because it is the only property that is read from
 * disk.
 */
static SRestriction *searchRestriction(const Search::Node &node, proptag_t categories)
{
	using Kind  = Search::Node::Kind;
	using Field = Search::Field;
	std::vector<SRestriction *> nodes;

	switch (node.kind) {
	case Kind::all:
	case Kind::any:
		for (const auto &c : node.children)
			if (searchCheap(c))
				nodes.emplace_back(searchRestriction(c, categories));
		for (const auto &c : node.children)
			if (!searchCheap(c))
				nodes.emplace_back(searchRestriction(c, categories));
		return resGroup(node.kind == Kind::all ? RES_AND : RES_OR, nodes);
	case Kind::negate:
		return resNot(searchRestriction(node.children.front(),
		              categories));
	case Kind::none:
		/* An empty disjunction matches nothing */
		return resGroup(RES_OR, nodes);
	case Kind::term:
		break;
	}

	const char *text = context::cpystr(node.text);
	switch (node.field) {
	case Field::subject:
		return resContent(PR_SUBJECT, text);
	case Field::body:
		return resContent(PR_BODY, text);
	case Field::from:
		return resSender(text);
	case Field::to:
		/*
		 * A subrestriction cannot tie an address to the recipient type,
		 * so only the display names are compared.
		 */
		return resContent(PR_DISPLAY_TO, text);
	case Field::cc:
		return resContent(PR_DISPLAY_CC, text);
	case Field::participants:
		nodes = {resSender(text), resRecipients(text)};
		return resGroup(RES_OR, nodes);
	case Field::attachment:
		return resSub(PR_MESSAGE_ATTACHMENTS, resContent(PR_ATTACH_LONG_FILENAME, text));
	case Field::category:
		return categories != 0 ? resContent(categories, text) : resGroup(RES_OR, nodes);
	case Field::hasattachment:
		return resBool(PR_HASATTACH, node.text == "true");
	case Field::isread:
		return resBool(PR_READ, node.text == "true");
	case Field::received:
		return resReceived(node.from, node.until);
	case Field::sent:
		return resTimeRange(PR_CLIENT_SUBMIT_TIME, node.from,
		                    node.until);
	case Field::any:
		break;
	}
	nodes = {resContent(PR_SUBJECT, text), resSender(text), resRecipients(text),
		resSub(PR_MESSAGE_ATTACHMENTS, resContent(PR_ATTACH_LONG_FILENAME, text))};
	if (categories != 0)
		nodes.emplace_back(resContent(categories, text));
	nodes.emplace_back(resContent(PR_BODY, text));
	return resGroup(RES_OR, nodes);
}

/*
 * A search of the whole mailbox for mail covers mail, task and note folders,
 * but neither calendars nor contacts. (EXC does this too.)
 */
static bool searchCoversClass(SearchKind kind, const char *cls, bool wholeMailbox)
{
	bool mail = cls == nullptr || *cls == '\0' ||
	            class_match_prefix(cls, "IPF.Note") == 0;
	switch (kind) {
	case SearchKind::calendar:
		return cls != nullptr && class_match_prefix(cls, "IPF.Appointment") == 0;
	case SearchKind::contacts:
		return cls != nullptr && class_match_prefix(cls, "IPF.Contact") == 0;
	case SearchKind::message:
		return mail;
	case SearchKind::mail:
		break;
	}
	if (!wholeMailbox)
		return cls == nullptr || class_match_prefix(cls, "IPF.Contact") != 0;
	return mail || class_match_prefix(cls, "IPF.Task") == 0 ||
	       class_match_prefix(cls, "IPF.StickyNote") == 0;
}

/*
 * Junk E-Mail and Sync Issues are never searched. Deleted Items is searched
 * only on request. Hidden folders are skipped together with their subfolders.
 */
static void searchMailboxFolders(const context &ctx, const sFolderSpec &root,
    SearchKind kind, bool includeDeleted, std::vector<SearchFolder> &folders)
{
	auto &exmdb = ctx.be().exmdb;
	std::string dir = ctx.getDir(root);
	uint32_t tableId, rowCount;
	if (!exmdb.load_hierarchy_table(dir.c_str(), root.folderId,
	    ctx.effectiveUser(root), TABLE_FLAG_DEPTH | TABLE_FLAG_NONOTIFICATIONS,
	    nullptr, &tableId, &rowCount))
		throw mb_error::InternalServerError(E3649);

	auto unloadTable = HX::make_scope_exit([&]{exmdb.unload_table(dir.c_str(), tableId);});
	static constexpr std::array<proptag_t, 6> tags = {PidTagFolderId, PR_DEPTH,
		PR_FOLDER_TYPE, PR_CONTAINER_CLASS, PR_ATTR_HIDDEN, PR_CONTENT_COUNT};
	TARRAY_SET table{};
	if (rowCount != 0 && !exmdb.query_table(dir.c_str(), ctx.auth_info().username,
	    CP_UTF8, tableId, tags, 0, rowCount, &table))
		throw mb_error::InternalServerError(E3649);

	auto fixed = [](uint64_t id) { return eid_t(1, id); };
	bool hidePrivate = !ctx.seesPrivateItems(dir, root, ctx.permissions(dir, root.folderId));
	/* Rows are depth first. A subtree ends where the depth drops back. */
	uint32_t skipBelow = UINT32_MAX;

	for (const TPROPVAL_ARRAY &row : table) {
		auto fid = row.get<const uint64_t>(PidTagFolderId);
		auto depth = row.get<const uint32_t>(PR_DEPTH);
		if (fid == nullptr || depth == nullptr)
			continue;
		if (*depth > skipBelow)
			continue;

		skipBelow = UINT32_MAX;
		auto hidden = row.get<const uint8_t>(PR_ATTR_HIDDEN);
		if ((hidden != nullptr && *hidden) ||
		    (!includeDeleted && *fid == fixed(PRIVATE_FID_DELETED_ITEMS)) ||
		    *fid == fixed(PRIVATE_FID_JUNK) || *fid == fixed(PRIVATE_FID_SYNC_ISSUES)) {
			skipBelow = *depth;
			continue;
		}
		auto type = row.get<const uint32_t>(PR_FOLDER_TYPE);
		auto count = row.get<const uint32_t>(PR_CONTENT_COUNT);
		if ((type != nullptr && *type == FOLDER_SEARCH) ||
		    (count != nullptr && *count == 0) ||
		    !searchCoversClass(kind, row.get<const char>(PR_CONTAINER_CLASS), true))
			continue;
		if (!(itemRights(ctx, dir, *fid) & frightsReadAny))
			continue;
		folders.emplace_back(SearchFolder{dir, *fid, hidePrivate});
	}
}

/* EXC applies IdFormat to the folder ids of the request too */
static tFolderId searchFolderId(const std::string &id, bool hexIds)
{
	std::string bin;
	if (!hexIds)
		bin = base64_decode(id);
	else if (id.size() % 2 == 0)
		bin = hex2bin(id);
	/* Unlike an EWS id, a hex entry id has no type tag */
	if (bin.size() != (hexIds ? 46 : 47))
		throw mb_error::InvalidIdMalformed(E3648);
	tFolderId fid(sBase64Binary(std::move(bin)), tFolderId::ID_GUESS);
	if (fid.type != tFolderId::ID_FOLDER)
		throw mb_error::InvalidIdMalformed(E3648);
	return fid;
}

/*
 * A scope without a folder, or with the IPM subtree, means the whole
 * mailbox. Any other folder is searched without its subfolders, whatever
 * IsDeepTraversal says. EXC does so as well.
 */
static std::vector<SearchFolder> searchFolders(const context &ctx,
    const sSearchScope &scope, SearchKind kind, bool includeDeleted, bool hexIds)
{
	std::vector<SearchFolder> folders;
	static const tDistinguishedFolderId everything(Enum::msgfolderroot);
	for (const auto &primary : scope.PrimaryMailboxSearchScope) {
		sFolderSpec folder = primary.FolderId ?
			ctx.resolveFolder(searchFolderId(*primary.FolderId, hexIds)) :
			ctx.resolveFolder(primary.WellKnownFolder ? *primary.WellKnownFolder : everything);
		std::string dir = ctx.getDir(folder);
		size_t before = folders.size();
		if (folder.location != sFolderSpec::PUBLIC &&
		    folder.folderId == eid_t(1, PRIVATE_FID_IPMSUBTREE)) {
			searchMailboxFolders(ctx, folder, kind, includeDeleted, folders);
		} else {
			auto rights = itemRights(ctx, dir, folder.folderId);
			if (!(rights & frightsReadAny))
				throw mb_error::AccessDenied(E3647);
			static constexpr proptag_t tags[] = {PR_CONTAINER_CLASS};
			auto props = ctx.getFolderProps(dir, folder.folderId, tags);
			auto cls = props.get<const char>(PR_CONTAINER_CLASS);
			if (searchCoversClass(kind, cls, false))
				folders.emplace_back(SearchFolder{dir, folder.folderId,
					!ctx.seesPrivateItems(dir, folder, rights)});
		}
		/* Drop folders that an earlier scope named already */
		for (size_t i = before; i < folders.size(); ) {
			bool h = std::any_of(folders.begin(), folders.begin() + before,
			         [&](const SearchFolder &f) {
			         	return f.fid == folders[i].fid && f.dir == folders[i].dir;
			         });
			if (h)
				folders.erase(folders.begin() + i);
			else
				++i;
		}
	}
	return folders;
}

/*
 * For an exmdb without search_messages. Returns the number of matches, all of
 * which go to @hits, newest first.
 */
template<typename F> static uint64_t searchTables(const context &ctx,
    const std::vector<SearchFolder> &folders, F &&restrictionFor,
    std::vector<SearchHit> &hits)
{
	auto &exmdb = ctx.be().exmdb;
	SORT_ORDER sortKey{PROP_TYPE(PR_MESSAGE_DELIVERY_TIME),
		PROP_ID(PR_MESSAGE_DELIVERY_TIME), TABLE_SORT_DESCEND};
	const SORTORDER_SET sort{1, 0, 0, &sortKey};
	uint64_t total = 0;

	for (size_t i = 0; i < folders.size(); ++i) {
		const auto &folder = folders[i];
		const std::string &dir = folder.dir;
		uint32_t tableId = 0, found = 0;
		if (!exmdb.load_content_table(dir.c_str(), CP_UTF8, folder.fid,
		    nullptr, TABLE_FLAG_NONOTIFICATIONS,
		    restrictionFor(dir, folder.hidePrivate), &sort,
		    &tableId, &found))
			throw mb_error::InternalServerError(E3646);
		auto unloadTable = HX::make_scope_exit([&, tableId] {
			exmdb.unload_table(dir.c_str(), tableId);
		});
		total += found;
		if (found == 0)
			continue;

		static constexpr std::array<proptag_t, 5> tags = {PidTagMid,
			PR_MESSAGE_DELIVERY_TIME, PR_CLIENT_SUBMIT_TIME,
			PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME};
		TARRAY_SET table{};
		if (!exmdb.query_table(dir.c_str(), ctx.auth_info().username,
		    CP_UTF8, tableId, tags, 0, found, &table))
			throw mb_error::InternalServerError(E3646);
		for (const TPROPVAL_ARRAY &row : table) {
			auto mid = row.get<const uint64_t>(PidTagMid);
			if (mid == nullptr)
				continue;
			/* Sort by the time that DateTimeReceived reports */
			const uint64_t *time = nullptr;
			for (auto tag : receivedTags) {
				time = row.get<const uint64_t>(tag);
				if (time != nullptr)
					break;
			}
			hits.emplace_back(SearchHit{time != nullptr ? *time : 0, *mid, i});
		}
	}
	std::stable_sort(hits.begin(), hits.end(), std::greater<>());
	return total;
}

/* EXC reports these elements for every PropertySetName */
static void searchShape(sShape &shape)
{
	for (auto tag : {PR_PARENT_ENTRYID, PR_MESSAGE_CLASS, PR_SUBJECT,
	     PR_SENSITIVITY, PR_MESSAGE_DELIVERY_TIME, PR_MESSAGE_SIZE,
	     PR_IMPORTANCE, PR_MESSAGE_FLAGS, PR_CLIENT_SUBMIT_TIME,
	     PR_CREATION_TIME, PR_DISPLAY_CC, PR_DISPLAY_TO, PR_HASATTACH,
	     PR_LAST_MODIFICATION_TIME, PR_CONVERSATION_ID, PR_FLAG_STATUS,
	     PR_ICON_INDEX, PR_SEARCH_KEY, PR_SENDER_ADDRTYPE,
	     PR_SENDER_EMAIL_ADDRESS, PR_SENDER_NAME, PR_SENDER_SMTP_ADDRESS,
	     PR_SENT_REPRESENTING_ADDRTYPE, PR_SENT_REPRESENTING_EMAIL_ADDRESS,
	     PR_SENT_REPRESENTING_NAME, PR_SENT_REPRESENTING_SMTP_ADDRESS,
	     PR_CONVERSATION_INDEX, PR_READ})
		shape.add(tag, sShape::FL_FIELD);
	shape.add(NtCategories, PT_MV_UNICODE, sShape::FL_FIELD);
	shape.add(NtTaskStartDate, PT_SYSTIME, sShape::FL_FIELD);
	shape.add(NtTaskDueDate, PT_SYSTIME, sShape::FL_FIELD);
	shape.add(NtTaskDateCompleted, PT_SYSTIME, sShape::FL_FIELD);
	shape.add(PR_LOCAL_COMMIT_TIME).add(PR_BODY).add(PR_NORMALIZED_SUBJECT);
	shape.add(NtSideEffects, PT_LONG);
	shape.special |= sShape::Preview;
}

/*
 * EXC reports DisplayTo, DisplayCc and Preview even when they are empty. Of
 * the message flags it reports only IsDraft, and Flag only on flagged items.
 */
static void searchFinishItem(tItem &item, const sShape &shape, const SearchHit &hit,
    const std::optional<int64_t> &maxPreview)
{
	item.IsSubmitted.reset();
	item.IsFromMe.reset();
	item.IsResend.reset();
	item.IsUnmodified.reset();
	if (item.Flag && item.Flag->FlagStatus == Enum::NotFlagged)
		item.Flag.reset();
	if (!item.DisplayCc)
		item.DisplayCc.emplace();
	if (!item.DisplayTo)
		item.DisplayTo.emplace();
	if (!item.Preview)
		item.Preview.emplace();
	if (maxPreview && *maxPreview < static_cast<int64_t>(item.Preview->size())) {
		utf8_truncate(item.Preview->data(), static_cast<int>(*maxPreview));
		item.Preview->resize(strlen(item.Preview->c_str()));
	}
	for (auto time : {&item.DateTimeReceived, &item.DateTimeSent,
	     &item.DateTimeCreated, &item.LastModifiedTime})
		if (*time)
			(*time)->time = std::chrono::floor<std::chrono::seconds>((*time)->time);
	item.SortKey = static_cast<int64_t>(hit.time) + searchTickOffset;
	if (auto prop = shape.get(NtSideEffects, sShape::FL_ANY))
		item.ExtendedProperty.emplace_back(*prop, NtSideEffects);
	if (auto prop = shape.get(PR_NORMALIZED_SUBJECT, sShape::FL_ANY))
		item.ExtendedProperty.emplace_back(*prop, NtSearchNormalizedSubject);
}

}

/* Nothing is prepared ahead of a search. The request is only validated. */
mResponseMessageType execute(mStartSearchSessionRequest &&request, const context &)
{
	checkSearchSession(request.SearchSessionId);
	if (!listNamesAny(request.WarmupOptions))
		throw mb_error::InvalidArgument(E3637);
	if (!request.SearchScope.any)
		throw mb_error::InvalidArgument(E3636);
	checkSearchIdFormat(request.IdFormat);
	mResponseMessageType data;
	data.success();
	return data;
}

/* A session keeps nothing but the cursors of its searches */
mResponseMessageType execute(mEndSearchSessionRequest &&request,
    const context &ctx)
{
	if (request.SearchSessionId) {
		auto prefix = fmt::format("{}\n{}\n", *request.SearchSessionId,
		              znul(ctx.auth_info().username));
		std::lock_guard lk(searchCursorLock);
		std::erase_if(searchCursors, [&](const SearchCursor &c)
			{ return c.key.starts_with(prefix); });
	}
	mResponseMessageType data;
	data.success();
	return data;
}

/*
 * The list of suggestions is always empty. Exchange sends the same when it
 * has nothing to suggest.
 */
mGetSearchSuggestionsResponse execute(mGetSearchSuggestionsRequest &&request, const context &)
{
	static std::atomic<int64_t> batch{0};
	static const std::string instance = GUID::random_new().repr();
	checkSearchSession(request.SearchSessionId);
	if (!listNamesAny(request.SuggestionTypes))
		throw mb_error::InvalidArgument(E3639);
	if (request.MaxSuggestionsCountPerSuggestionType &&
	    *request.MaxSuggestionsCountPerSuggestionType < 0)
		throw mb_error::InvalidArgument(E3640);
	mGetSearchSuggestionsResponse data;
	auto &suggestions = data.SearchSuggestions.emplace();
	auto cur = batch.load(std::memory_order_relaxed);
	int64_t next;
	do {
		next = cur == INT64_MAX ? 0 : cur + 1;
	} while (!batch.compare_exchange_weak(cur, next, std::memory_order_relaxed));
	suggestions.TDSuggestionsBatchId = next;
	suggestions.TDSuggestionsInstanceId = instance;
	data.success();
	return data;
}

/**
 * @filter: Builds the restriction for the SearchRestrictions of the request,
 *          once per store. The parser for those lives in ews.
 */
mExecuteSearchResponse execute(const mExecuteSearchRequest &request,
    const context &ctx, res_builder filter, void *arg)
{
	mExecuteSearchResponse data;
	checkSearchSession(request.SearchSessionId);
	if (!request.SearchScope.any)
		throw mb_error::InvalidArgument(E3636);
	auto types = gx_split_ws(request.ItemTypes.value_or(""));
	if (types.size() != 1 || types[0] == "None")
		throw mb_error::InvalidArgument(E3641);

	SearchKind kind = types[0] == "MailItems" ? SearchKind::mail :
	                  types[0] == "MessageItems" ? SearchKind::message :
	                  types[0] == "CalendarItems" ? SearchKind::calendar :
	                  types[0] == "Contacts" ? SearchKind::contacts :
	                  throw mb_error::InvalidArgument(E3642);
	checkSearchIdFormat(request.IdFormat);
	if (request.SortOrder && *request.SortOrder == "Relevance")
		throw mb_error::InvalidArgument(E3645);
	int64_t rowCount = request.ResultRowCount.value_or(searchPageSize);
	int64_t offset = request.ResultRowOffset.value_or(0);
	if (rowCount < 0 || offset < 0)
		throw mb_error::InvalidArgument(E3643);
	if (request.MaxPreviewLength && *request.MaxPreviewLength < 0)
		throw mb_error::InvalidArgument(E3650);
	rowCount = std::min(rowCount, offset == 0 ? searchPageSize :
	           searchPageMax);
	auto query = Search::parse(request.Query.value_or(std::string()),
	             ctx.culture());
	if (query.tooComplex)
		throw mb_error::InternalServerError(E3644);

	auto &results = data.SearchResults.emplace();
	results.hexIds = request.IdFormat && *request.IdFormat == Enum::HexEntryId;
	results.additionalIds = request.ReturnAdditionalIds.value_or(false);
	results.SearchTerms = std::move(query.terms);
	results.QueryId = GUID::random_new().repr();
	/* Exchange sets MoreResultsAvailable when it did not search at all */
	results.MoreResultsAvailable = query.empty || rowCount == 0;
	bool includeDeleted = request.IncludeDeleted.value_or(false);
	std::vector<SearchFolder> folders;
	if (!results.MoreResultsAvailable)
		folders = searchFolders(ctx, request.SearchScope, kind,
		          includeDeleted, results.hexIds);

	std::unordered_map<std::string, SRestriction *> dirRes;
	auto restrictionFor = [&](const std::string &dir, bool hidePrivate) {
		auto &res = dirRes[dir];
		if (res == nullptr) {
			sGetNameId getId = [&](const property_name &name) {
				return ctx.getNamedPropId(dir, name);
			};
			auto catId = ctx.getNamedPropId(dir, NtCategories);
			proptag_t catTag = catId != 0 ? PROP_TAG(PT_MV_UNICODE, catId) : 0;
			res = searchRestriction(query.root, catTag);
			if (filter != nullptr)
				res = tRestriction::all(res, filter(arg, getId, essdnResolver(ctx)));
		}
		if (!hidePrivate)
			return res;
		return tRestriction::all(context::construct<SRestriction>(*res),
		       matchPrivate(false));
	};

	auto &exmdb = ctx.be().exmdb;
	uint64_t wanted = static_cast<uint64_t>(offset) + rowCount;
	std::vector<SearchHit> hits;
	std::vector<std::string> dirs; /* of SearchHit::folder */
	bool more = false;

	/* Get the next hits of @g */
	auto fetch = [&](SearchCursor::Group &g, size_t gi, uint64_t want) {
		std::vector<eid_t> mids;
		std::vector<uint64_t> times;
		BOOL more_hits = false;
		if (!exmdb.search_messages(g.dir.c_str(), CP_UTF8, g.fids,
		    restrictionFor(g.dir, g.hidePrivate), g.time, g.mid,
		    std::min<uint64_t>(want, UINT32_MAX), &mids, &times,
		    &more_hits) || mids.size() != times.size())
			return false;
		for (size_t i = 0; i < mids.size(); ++i)
			g.pending.emplace_back(SearchHit{times[i], mids[i], gi});
		if (!mids.empty()) {
			g.time = times.back();
			g.mid  = mids.back();
		}
		g.done = !more_hits || mids.empty();
		return true;
	};

	/* SearchRestrictions are not part of the key, so those are not kept */
	auto paged = [&]() {
		auto key = searchCursorKey(*request.SearchSessionId, ctx,
		           request.Query.value_or(""), kind, includeDeleted,
		           folders);
		std::optional<SearchCursor> cur;
		if (filter == nullptr)
			cur = searchCursorTake(key);
		if (!cur) {
			cur.emplace();
			cur->key    = std::move(key);
			cur->groups = searchGroups(folders);
		}
		auto &groups = cur->groups;
		/* One more than the page tells whether there are more */
		uint64_t need = wanted + 1;
		while (cur->hits.size() < need && !cur->done) {
			SearchCursor::Group *best = nullptr;
			for (size_t gi = 0; gi < groups.size(); ++gi) {
				auto &g = groups[gi];
				if (g.pending.empty() && !g.done &&
				    !fetch(g, gi, need - cur->hits.size()))
					return false;
				if (!g.pending.empty() && (best == nullptr ||
				    g.pending.front() > best->pending.front()))
					best = &g;
			}
			if (best == nullptr) {
				cur->done = true;
				break;
			}
			cur->hits.push_back(best->pending.front());
			best->pending.pop_front();
		}
		more = cur->hits.size() > wanted;
		auto end = std::min<uint64_t>(wanted, cur->hits.size());
		if (static_cast<uint64_t>(offset) < end)
			hits.assign(cur->hits.begin() + offset,
			            cur->hits.begin() + end);
		for (const auto &g : groups)
			dirs.emplace_back(g.dir);
		if (filter == nullptr)
			searchCursorPut(std::move(*cur));
		return true;
	};

	if (!folders.empty() && !paged()) {
		hits.clear();
		auto total = searchTables(ctx, folders, restrictionFor, hits);
		if (static_cast<uint64_t>(offset) < hits.size())
			hits.erase(hits.begin(), hits.begin() + offset);
		else
			hits.clear();
		if (hits.size() > static_cast<uint64_t>(rowCount))
			hits.resize(rowCount);
		for (const auto &f : folders)
			dirs.push_back(f.dir);
		more = total > wanted;
	}
	if (!folders.empty())
		results.MoreResultsAvailable = more;

	sShape shape{tItemResponseShape()};
	searchShape(shape);
	for (const auto &hit : hits) try {
		const std::string &dir = dirs[hit.folder];
		ctx.getNamedTags(dir, shape);
		auto props = ctx.getItemProps(dir, hit.mid, shape.proptags_vec());
		shape.clean();
		shape.properties(props);
		sItem &item = results.Items.emplace_back(tItem::create(shape));
		std::visit([&](auto &i) { searchFinishItem(i, shape, hit, request.MaxPreviewLength); }, item);
	} catch (const DispatchError &err) {
		/* The item may have been deleted since the table was read */
		mlog(LV_WARN, "%s: ExecuteSearch skipped an item: %s",
		     ctx.be().tag, err.what());
	}
	results.SearchResultsCount = results.Items.size();
	data.success();
	return data;
}

/**
 * @brief      Keep task status, percentage and completion in step
 *
 * This is for item_patch::apply. Like EXC, a write of task:PercentComplete,
 * task:Status or task:CompleteDate adjusts the other two, in the order of
 * the updates. The state starts from the stored item.
 *
 * @param      ctx    Request context
 * @param      dir    Store directory
 * @param      mid    Message ID of the task
 * @param      f      URI of the field just written to the shape
 * @param      shape  Shape holding the written value
 * @param      task   Task state, loaded on first use
 */
void task_state_touch(const context &ctx, const std::string &dir,
    uint64_t mid, std::string_view f, const sShape &shape,
    std::optional<sTaskState> &task)
{
	if (f != "task:PercentComplete" && f != "task:Status" &&
	    f != "task:CompleteDate")
		return;
	auto stTag = shape.tag(NtTaskStatus);
	auto pcTag = shape.tag(NtPercentComplete);
	auto dcTag = shape.tag(NtTaskDateCompleted);
	if (!task) {
		const proptag_t tags[] = {stTag, pcTag, dcTag};
		auto props = ctx.getItemProps(dir, mid, tags);
		task.emplace();
		if (auto v = props.get<const uint32_t>(stTag))
			task->status = *v;
		if (auto v = props.get<const double>(pcTag))
			task->percent = *v;
		if (auto v = props.get<const uint64_t>(dcTag))
			task->completed = *v;
	}
	const TAGGED_PROPVAL *p;
	if (f == "task:PercentComplete") {
		if ((p = shape.writes(pcTag)) != nullptr)
			task->setPercent(*static_cast<double *>(p->pvalue));
	} else if (f == "task:Status") {
		if ((p = shape.writes(stTag)) != nullptr)
			task->setStatus(*static_cast<uint32_t *>(p->pvalue));
	} else if ((p = shape.writes(dcTag)) != nullptr) {
		task->setCompleteDate(*static_cast<uint64_t *>(p->pvalue));
	}
}

/**
 * @brief      Write the follow-up flag of an update
 *
 * The to-do flags depend on whether the item was sent, and the to-do
 * title on the subject.
 *
 * @param      ctx    Request context
 * @param      dir    Store directory
 * @param      mid    Message ID of the item
 * @param      shape  Shape of the update
 */
static void upd_flag(const context &ctx, const std::string &dir,
    uint64_t mid, sShape &shape)
{
	auto reqTag = shape.tag(NtFlagRequest);
	const proptag_t tags[] = {PR_MESSAGE_CLASS, PR_MESSAGE_FLAGS,
		PR_SUBJECT, reqTag};
	auto props = ctx.getItemProps(dir, mid, tags);
	auto cls = props.get<const char>(PR_MESSAGE_CLASS);
	/* Exchange cannot flag these */
	if (cls != nullptr && (class_match_prefix(cls, "IPM.Task") == 0 ||
	    class_match_prefix(cls, "IPM.Appointment") == 0))
		throw mb_error::InternalServerError(E3626);
	auto flags = props.get<const uint32_t>(PR_MESSAGE_FLAGS);
	auto subject = props.get<const char>(PR_SUBJECT);
	if (auto w = shape.writes(PR_SUBJECT))
		subject = static_cast<const char *>(w->pvalue);
	const auto &flag = shape.upd().flag;
	flag.raise();
	context::writeFlag(*flag.value, shape, subject,
		flags != nullptr && *flags & MSGFLAG_UNSENT,
		reqTag != 0 && props.has(reqTag));
}

/* What an update of one occurrence needs to know about it */
struct occ_info {
	std::optional<std::pair<uint64_t, uint64_t>> times;
	std::optional<TZDEF> start_zone, end_zone;
};

static bool utc_to_local(const TZDEF &zone, time_t utc, time_t &local)
{
	int32_t bias = 0;
	if (!tz_utc_to_offset(zone, utc, bias))
		return false;
	local = utc - bias * 60;
	return true;
}

/**
 * @brief      Read the times of an update in the zones Exchange uses
 *
 * setDatetimeFields converts the times left without offset with the new
 * zone of their side.
 *
 * @param      occ   Times and zones when the update is for one occurrence
 *
 * @return     The sides whose time was taken from the stored item
 */
static uint8_t upd_zone_times(const context &ctx, const std::string &dir,
    uint64_t mid, sShape &shape, const occ_info &occ)
{
	const proptag_t tags[] = {
		shape.tag(NtCommonStart), shape.tag(NtCommonEnd),
		shape.tag(NtAppointmentTimeZoneDefinitionStartDisplay),
		shape.tag(NtAppointmentTimeZoneDefinitionEndDisplay),
	};
	auto &naive = shape.offsetProps;
	bool any = shape.tzWrite != 0;
	for (auto t : {tags[0], tags[1]})
		any |= t != 0 && ct_contains(naive, t);
	if (!any)
		return 0;
	for (const auto &name : {shape.tzStartName, shape.tzEndName})
		if (!name.empty() && !lookup_tz_get_tzdef(name.c_str()))
			throw mb_error::TimeZone(E3623);
	auto props = ctx.getItemProps(dir, mid, proptag_cspan{tags});
	uint64_t stored[2]{};
	bool have[2]{};
	if (occ.times) {
		stored[0] = occ.times->first, stored[1] = occ.times->second;
		have[0] = have[1] = true;
	} else {
		for (int k = 0; k < 2; ++k) {
			auto v = props.get<const uint64_t>(tags[k]);
			if (v != nullptr)
				stored[k] = *v, have[k] = true;
		}
	}
	uint8_t derived = 0;
	auto side = [&](int k, uint8_t bit) {
		auto ttag = tags[k];
		if (ttag == 0)
			return;
		auto zone = k == 0 ? occ.start_zone : occ.end_zone;
		if (!zone)
			zone = binary_to_tzdef(props.get<const BINARY>(tags[k + 2]));
		if (!zone)
			return;
		auto w = shape.writes(ttag);
		bool given = w != nullptr, local = given && ct_contains(naive, ttag);
		if (shape.tzWrite & bit) {
			if (local)
				return;
			if (!given && !have[k])
				return;
			auto t = given ? *static_cast<const uint64_t *>(w->pvalue) : stored[k];
			time_t wall;
			if (!utc_to_local(*zone, rop_util_nttime_to_unix(t), wall))
				return;
			shape.write(TAGGED_PROPVAL{ttag, context::construct<mapitime_t>(
				rop_util_unix_to_nttime(wall))});
			naive.emplace_back(ttag);
			if (!given)
				derived |= bit;
			return;
		}
		if (!local)
			return;
		auto wall = rop_util_nttime_to_unix(*static_cast<const uint64_t *>(w->pvalue));
		int32_t bias = 0;
		if (!tz_to_offset(*zone, wall, bias))
			return;
		shape.write(TAGGED_PROPVAL{ttag, context::construct<mapitime_t>(
			rop_util_unix_to_nttime(wall + bias * 60))});
		std::erase(naive, ttag);
	};
	side(0, sShape::TZ_START);
	side(1, sShape::TZ_END);
	return derived;
}

/**
 * @brief      Refuse an update that leaves the end before the start
 *
 * Exchange answers a zone change that causes it differently from times
 * given that way.
 */
static void upd_check_order(const context &ctx, const std::string &dir,
    uint64_t mid, const sShape &shape, const occ_info &occ, uint8_t derived)
{
	const proptag_t tags[] = {shape.tag(NtCommonStart), shape.tag(NtCommonEnd)};
	auto ws = shape.writes(tags[0]), we = shape.writes(tags[1]);
	if (ws == nullptr && we == nullptr)
		return;
	uint64_t start = 0, end = 0;
	if (occ.times) {
		std::tie(start, end) = *occ.times;
	} else {
		auto props = ctx.getItemProps(dir, mid, proptag_cspan{tags});
		auto s = props.get<const uint64_t>(tags[0]);
		auto e = props.get<const uint64_t>(tags[1]);
		if (s != nullptr)
			start = *s;
		if (e != nullptr)
			end = *e;
	}
	if (ws != nullptr)
		start = *static_cast<const uint64_t *>(ws->pvalue);
	if (we != nullptr)
		end = *static_cast<const uint64_t *>(we->pvalue);
	if (start == 0 || end == 0 || end >= start)
		return;
	if (derived != 0)
		throw mb_error::ItemSavePropertyError(E3621);
	throw mb_error::CalendarEndDateIsEarlierThanStartDate(E3622);
}

/**
 * Refuse to move an occurrence past or onto a neighbour
 *
 * As in EXC, an occurrence stays between the end of the one before
 * and the start of the one after it. Times that touch are accepted.
 */
static void upd_check_bounds(const context &ctx, const std::string &dir,
    uint64_t mid, const sShape &shape, const occ_info &occ, uint32_t basedate)
{
	auto ws = shape.writes(shape.tag(NtCommonStart));
	auto we = shape.writes(shape.tag(NtCommonEnd));
	if (!occ.times || (ws == nullptr && we == nullptr))
		return;
	auto [start, end] = *occ.times;
	if (ws != nullptr)
		start = *static_cast<const uint64_t *>(ws->pvalue);
	if (we != nullptr)
		end = *static_cast<const uint64_t *>(we->pvalue);
	/* A client may send back the times it read */
	if (std::pair(start, end) == *occ.times)
		return;
	auto [after, before] = ctx.occurrenceBounds(dir, mid, basedate);
	if ((after != 0 && start < after) || (before != 0 && end > before))
		throw mb_error::OccurrenceCrossingBoundary(E3695);
}

/**
 * @brief      Refuse a write without the current change key
 *
 * Like Exchange, only AlwaysOverwrite writes without it. A key that
 * cannot be an XID is not compared, as in Exchange.
 */
static void upd_check_change_key(const context &ctx, const std::string &dir,
    uint64_t mid, const std::string &key)
{
	if (key.empty())
		throw mb_error::ChangeKeyRequiredForWriteOperations(E3619);
	/* A GUID and a counter of 1 to 8 bytes */
	if (key.size() < 17 || key.size() > 24)
		return;
	static constexpr proptag_t tags[] = {PR_CHANGE_KEY};
	auto props = ctx.getItemProps(dir, mid, proptag_cspan{tags});
	auto cur = props.get<const BINARY>(PR_CHANGE_KEY);
	if (cur != nullptr && (cur->cb != key.size() ||
	    memcmp(cur->pb, key.data(), cur->cb) != 0))
		throw mb_error::IrresolvableConflict(E3620);
}

/**
 * Check whether the update takes the pattern of a series away
 *
 * @shape: Shape with the pending writes and removals
 */
static bool upd_drops_pattern(const sShape &shape)
{
	const proptag_t tag = shape.tag(NtAppointmentRecur);
	const auto &rm = shape.remove_vec();
	return tag != 0 && shape.writes(tag) == nullptr &&
	       std::find(rm.begin(), rm.end(), tag) != rm.end();
}

/**
 * Cut the times of a series master to whole minutes
 *
 * @ctx:   Request context
 * @dir:   Store directory
 * @mid:   Message ID of the item
 * @shape: Shape with the pending writes
 *
 * The pattern of a series counts in minutes, so every occurrence starts
 * and ends on one. A master with seconds would differ from all of them.
 * Runs before the pattern is written and the reminder is computed.
 */
static void upd_series_minutes(const context &ctx, const std::string &dir,
    uint64_t mid, sShape &shape)
{
	struct side {
		const PROPERTY_NAME &common, &whole;
		proptag_t plain;
	};
	const side sides[] = {
		{NtCommonStart, NtAppointmentStartWhole, PR_START_DATE},
		{NtCommonEnd, NtAppointmentEndWhole, PR_END_DATE},
	};
	bool series = static_cast<bool>(shape.upd().recurrence), odd = false;
	for (const auto &s : sides) {
		auto w = shape.writes(s.common);
		odd |= w != nullptr &&
		       *static_cast<const mapitime_t *>(w->pvalue) % RTIME_FACTOR != 0;
	}
	if (!series && !odd)
		return;
	const proptag_t tags[] = {shape.tag(NtCommonStart),
		shape.tag(NtCommonEnd), shape.tag(NtRecurring)};
	auto props = ctx.getItemProps(dir, mid, tags);
	auto recurring = props.get<const uint8_t>(tags[2]);
	if (!series && (recurring == nullptr || *recurring == 0))
		return;
	for (size_t i = 0; i < std::size(sides); ++i) {
		auto w = shape.writes(sides[i].common);
		auto cur = w != nullptr ? static_cast<const mapitime_t *>(w->pvalue) :
		           props.get<const mapitime_t>(tags[i]);
		if (cur == nullptr || *cur % RTIME_FACTOR == 0)
			continue;
		auto cut = context::construct<mapitime_t>(*cur - *cur % RTIME_FACTOR);
		shape.write(sides[i].common, TAGGED_PROPVAL{PT_SYSTIME, cut});
		shape.write(sides[i].whole, TAGGED_PROPVAL{PT_SYSTIME, cut});
		shape.write(TAGGED_PROPVAL{sides[i].plain, cut});
	}
}

/**
 * @brief      Refuse an UpdateItem whose send would fail
 *
 * Exchange rejects the whole request, the update included, when a
 * recipient of the message to send is not resolved.
 */
static void upd_check_resolved(const context &ctx, const std::string &dir,
    uint64_t mid, const sShape &shape)
{
	void *cls = nullptr;
	if (!ctx.be().exmdb.get_message_property(dir.c_str(), nullptr,
	    CP_ACP, mid, PR_MESSAGE_CLASS, &cls) || cls == nullptr ||
	    class_match_prefix(static_cast<const char *>(cls), "IPM.Note") != 0)
		return;
	static const sShapeUpdate noUpdate;
	auto upd = shape.updates();
	/* To, Cc and Bcc recipients */
	auto &given = (upd != nullptr ? *upd : noUpdate).recipients;
	for (const auto &list : given) {
		if (!list)
			continue;
		for (const auto &addr : *list.value)
			if (!addr.empty() && !addr.addressable())
				throw mb_error::InvalidRecipients(E3618(*addr.Name));
		/* A malformed entry ends the list */
		list.raise();
	}
	TARRAY_SET rows{};
	if (!ctx.be().exmdb.get_message_rcpts(dir.c_str(), mid, &rows))
		throw mb_error::ItemNotFound(E3494);
	for (const auto &row : rows) {
		auto type = row.get<const uint32_t>(PR_RECIPIENT_TYPE);
		auto flags = row.get<const uint32_t>(PR_RECIPIENT_FLAGS);
		/* Same rows as context::send() checks */
		if ((type != nullptr && *type >= MAPI_TO && *type <= MAPI_BCC &&
		    given[*type - MAPI_TO]) ||
		    (flags != nullptr && (*flags & recipOrganizer ||
		    !(*flags & recipSendable))) || ctx.addressable(row))
			continue;
		auto name = row.get<const char>(PR_DISPLAY_NAME);
		throw mb_error::InvalidRecipients(E3618(znul(name)));
	}
}

static void process_upditem_2(const Enum::MessageDispositionType &disposition,
    const context &ctx, const std::string &dir, const char *username,
    sMessageEntryId &mid)
{
	MESSAGE_CONTENT *sendcontent = nullptr;
	if (!ctx.be().exmdb.read_message(dir.c_str(),
	    username, CP_ACP, mid.messageId(), &sendcontent) ||
	    sendcontent == nullptr)
		throw mb_error::ItemNotFound(E3464);
	auto cls = sendcontent->proplist.get<const char>(PR_MESSAGE_CLASS);
	if (cls == nullptr || class_match_prefix(cls, "IPM.Note") != 0)
		return;

	std::vector<TAGGED_PROPVAL> sprops;
	auto now = context::construct<mapitime_t>(rop_util_current_nttime());
	sprops.emplace_back(PR_CLIENT_SUBMIT_TIME, now);
	sprops.emplace_back(PR_MESSAGE_DELIVERY_TIME, now);
	auto flags = sendcontent->proplist.get<const uint32_t>(PR_MESSAGE_FLAGS);
	if (flags != nullptr && *flags & MSGFLAG_UNSENT)
		sprops.emplace_back(PR_MESSAGE_FLAGS,
			context::construct<uint32_t>(*flags & ~MSGFLAG_UNSENT));

	std::vector<proptag_t> drop;
	auto ident = ctx.submitIdentity(dir, sendcontent->proplist, drop);
	sprops.insert(sprops.end(), ident.begin(), ident.end());
	auto msgid = context::submitMessageId(sendcontent->proplist);
	if (msgid != nullptr)
		sprops.emplace_back(PR_INTERNET_MESSAGE_ID, deconst(msgid));

	/* Stamp the draft only after it was sent */
	message_content_ptr content(sendcontent->dup());
	if (content == nullptr)
		throw mb_error::NotEnoughMemory(E3532);
	for (const auto &prop : sprops)
		if (content->proplist.set(prop) != ecSuccess)
			throw mb_error::NotEnoughMemory(E3530);
	for (auto tag : drop)
		content->proplist.erase(tag);
	ctx.validate_sendas_perms(*content);
	ctx.send(dir, mid.messageId().gcv(), *content);

	const TPROPVAL_ARRAY proplist = {static_cast<uint16_t>(sprops.size()), sprops.data()};
	PROBLEM_ARRAY problems;
	if (!ctx.be().exmdb.set_message_properties(dir.c_str(),
	    username, CP_ACP, mid.messageId(), &proplist, &problems))
		throw mb_error::ItemSave(E3465);
	if (!drop.empty() && !ctx.be().exmdb.remove_message_properties(
	    dir.c_str(), CP_ACP, mid.messageId(), drop))
		throw mb_error::ItemSave(E3531);

	if (disposition == Enum::SendAndSaveCopy) {
		sFolderSpec sentitems = ctx.resolveFolder(tDistinguishedFolderId(Enum::sentitems));
		uint64_t newMid = 0;
		if (!ctx.be().exmdb.allocate_message_id(dir.c_str(),
		    sentitems.folderId, &newMid))
			throw mb_error::MoveCopyFailed(E3467);
		BOOL result = false;
		if (!ctx.be().exmdb.movecopy_message(dir.c_str(),
		    CP_ACP, mid.messageId(), sentitems.folderId,
		    newMid, TRUE, &result) || !result)
			throw mb_error::MoveCopyFailed(E3468);
	} else {
		auto eid = mid.messageId();
		auto fid = mid.folderId();
		BOOL partial = false;
		if (!ctx.be().exmdb.delete_messages(dir.c_str(),
		    CP_ACP, username, fid, {&eid, 1}, false, &partial) ||
		    partial)
			throw mb_error::CannotDeleteObject(E3469);
	}
}

/**
 * @brief      Whether the item is the organizer's copy of a meeting
 */
static bool upd_is_organizer_copy(const context &ctx,
    const std::string &dir, uint64_t mid)
{
	void *cls = nullptr;
	if (!ctx.be().exmdb.get_message_property(dir.c_str(), nullptr,
	    CP_ACP, mid, PR_MESSAGE_CLASS, &cls) || cls == nullptr)
		return false;
	return class_match_prefix(static_cast<const char *>(cls),
	       "IPM.Appointment") == 0 && ctx.isOrganizer(dir, mid);
}

/* Properties PidLidChangeHighlight looks at, in BIT_CH order */
static std::vector<proptag_t> upd_highlight_tags(const context &ctx,
    const std::string &dir)
{
	const PROPERTY_NAME pn[] = {
		NtAppointmentStartWhole, NtAppointmentEndWhole,
		NtAppointmentRecur, NtLocation,
	};
	auto ids = ctx.getNamedPropIds(dir, pn, true);
	if (ids.size() != std::size(pn) ||
	    std::find(ids.cbegin(), ids.cend(), 0) != ids.cend())
		throw mb_error::ItemSave(E3541);
	return {PROP_TAG(PT_SYSTIME, ids[0]), PROP_TAG(PT_SYSTIME, ids[1]),
	        PROP_TAG(PT_BINARY, ids[2]), PROP_TAG(PT_UNICODE, ids[3]),
	        PR_SUBJECT, PR_BODY};
}

static std::vector<std::string> upd_attendees(const context &ctx,
    const TARRAY_SET &rows, uint32_t type)
{
	std::vector<std::string> out;
	for (const auto &row : rows) {
		auto rtype = row.get<const uint32_t>(PR_RECIPIENT_TYPE);
		auto flags = row.get<const uint32_t>(PR_RECIPIENT_FLAGS);
		if (rtype == nullptr || (*rtype & 0xf) != type ||
		    (flags != nullptr && *flags & recipOrganizer))
			continue;
		auto a = ctx.rcptAddress(row);
		HX_strlower(a.data());
		out.emplace_back(std::move(a));
	}
	std::sort(out.begin(), out.end());
	return out;
}

/**
 * @brief      Work out what an update changed in the item properties
 *
 * MS-OXOCAL v22.1 §2.2.6.2
 *
 * @param      before    Values of @tags before the update
 *
 * @return     PidLidChangeHighlight bits
 */
static uint32_t upd_highlight(const context &ctx, const std::string &dir,
    uint64_t mid, const std::vector<proptag_t> &tags,
    const TPROPVAL_ARRAY &before)
{
	static constexpr uint32_t bits[] = {
		BIT_CH_START, BIT_CH_END, BIT_CH_RECUR, BIT_CH_LOCATION,
		BIT_CH_SUBJECT, BIT_CH_BODY,
	};
	if (tags.empty())
		return 0;
	if (tags.size() != std::size(bits))
		throw mb_error::ItemSave(E3541);
	auto after = ctx.getItemProps(dir, mid, tags);
	uint32_t ch = 0;
	for (size_t i = 0; i < tags.size(); ++i)
		if (!propval_compare_relop_nullok(RELOP_EQ, PROP_TYPE(tags[i]),
		    before.getval(tags[i]), after.getval(tags[i])))
			ch |= bits[i];
	return ch;
}

/**
 * @brief      Work out which attendee kinds an update added to
 *
 * MS-OXOCAL v22.1 §2.2.6.2: BIT_CH_REQATT and BIT_CH_OPTATT stand for
 * added attendees, removed ones set no bit.
 *
 * @param      oldRcpts  Recipients before the update
 *
 * @return     PidLidChangeHighlight bits
 */
static uint32_t upd_added_attendees(const context &ctx,
    const std::string &dir, uint64_t mid, const TARRAY_SET &oldRcpts)
{
	TARRAY_SET rcpts{};
	if (!ctx.be().exmdb.get_message_rcpts(dir.c_str(), mid, &rcpts))
		throw mb_error::ItemNotFound(E3494);
	uint32_t ch = 0;
	for (auto [type, bit] : {std::pair{MAPI_TO, BIT_CH_REQATT}, std::pair{MAPI_CC, BIT_CH_OPTATT}}) {
		auto o = upd_attendees(ctx, oldRcpts, type);
		auto n = upd_attendees(ctx, rcpts, type);
		if (!std::includes(o.cbegin(), o.cend(), n.cbegin(), n.cend()))
			ch |= bit;
	}
	return ch;
}

/**
 * Tell whether an update kept the HTML body and the attendees
 *
 * @htmlBefore: PR_HTML before the update
 * @oldRcpts:   Recipients before the update, if it wrote any
 *
 * Complements upd_highlight(), which compares the plain body only and
 * knows of added attendees only.
 */
static bool upd_same_html_rcpts(const context &ctx, const std::string &dir,
    uint64_t mid, const TPROPVAL_ARRAY &htmlBefore, const TARRAY_SET *oldRcpts)
{
	static constexpr proptag_t tags[] = {PR_HTML};
	auto after = ctx.getItemProps(dir, mid, tags);
	if (!propval_compare_relop_nullok(RELOP_EQ, PT_BINARY,
	    htmlBefore.getval(PR_HTML), after.getval(PR_HTML)))
		return false;
	if (oldRcpts == nullptr)
		return true;
	tarray_set rcpts{};
	if (!ctx.be().exmdb.get_message_rcpts(dir.c_str(), mid, &rcpts))
		throw mb_error::ItemNotFound(E3494);
	for (auto type : {MAPI_TO, MAPI_CC, MAPI_BCC})
		if (upd_attendees(ctx, *oldRcpts, type) !=
		    upd_attendees(ctx, rcpts, type))
			return false;
	return true;
}

static bool uoc_same(proptype_t type, const void *a, const void *b)
{
	switch (type) {
	case PT_BOOLEAN:
		a = a != nullptr ? a : &byte_value_zero;
		break;
	case PT_SHORT:
		a = a != nullptr ? a : &ushort_value_zero;
		break;
	case PT_LONG:
		a = a != nullptr ? a : &uint_value_zero;
		break;
	case PT_SYSTIME:
	case PT_BINARY:
		break;
	case PT_UNICODE:
	case PT_STRING8:
		return a != nullptr && strcmp(static_cast<const char *>(a),
		       static_cast<const char *>(b)) == 0;
	default:
		return false;
	}
	return propval_compare_relop_nullok(RELOP_EQ, type, a, b);
};

/**
 * Compare an update of one occurrence with what it has
 *
 * The attendee lists are not looked at. A value of a type that is not
 * compared here counts as new.
 *
 * Returns whether the update changes any value.
 */
static bool upd_occurrence_changes(const context &ctx, const std::string &dir,
    uint64_t fid, uint64_t mid, uint32_t basedate, const sShape &shape,
    bool &visible)
{
	const proptag_t starts[] = {PR_START_DATE, shape.tag(NtCommonStart),
		shape.tag(NtAppointmentStartWhole)};
	const proptag_t ends[] = {PR_END_DATE, shape.tag(NtCommonEnd),
		shape.tag(NtAppointmentEndWhole)};
	const proptag_t seen[] = {PR_SUBJECT, PR_BODY, PR_HTML,
		shape.tag(NtLocation), shape.tag(NtAppointmentSubType)};
	const TPROPVAL_ARRAY writes = shape.write();
	const auto &removes = shape.remove_vec();
	std::vector<proptag_t> tags(removes);

	for (const auto &w : writes)
		tags.emplace_back(w.proptag);

	auto cur = ctx.occurrenceProps(dir, fid, mid, basedate, tags);
	const TPROPVAL_ARRAY have = {static_cast<uint16_t>(cur.size()), cur.data()};
	auto times = ctx.occurrenceTimes(dir, mid, basedate);
	/* An absent number or flag is as good as zero */
	bool changed = false;
	visible = false;
	for (const auto &w : writes) {
		bool start = ct_contains(starts, w.proptag);
		bool end   = ct_contains(ends, w.proptag);
		const void *old = start ? &times.first : end ? &times.second :
		                  have.getval(w.proptag);
		if (uoc_same(PROP_TYPE(w.proptag), old, w.pvalue))
			continue;
		changed = true;
		visible = visible || start || end || ct_contains(seen, w.proptag);
	}
	for (auto tag : removes) {
		if (!have.has(tag))
			continue;
		changed = true;
		visible = visible || ct_contains(starts, tag) ||
		          ct_contains(ends, tag) || ct_contains(seen, tag);
	}
	return changed;
}

/**
 * Apply the attendee lists of an update of one occurrence. Only a front
 * end that asks for it gives an exception attendees of its own.
 */
static void upd_exception_attendees(const context &ctx, const std::string &dir,
    const sFolderSpec &parent, uint64_t mid, uint32_t basedate,
    const sShape &shape, bool orgCopy,
    const Enum::CalendarItemUpdateOperationType &mode)
{
	auto upd = shape.updates();
	if (!ctx.exceptionAttendees() || upd == nullptr || (!upd->attendees[0] &&
	    !upd->attendees[1] && !upd->attendees[2]))
		return;
	ctx.updateExceptionAttendees(dir, parent, mid, basedate, shape, orgCopy,
		mode == Enum::SendToAllAndSaveCopy ||
		mode == Enum::SendToChangedAndSaveCopy);
}

/* PidLidTaskDeadOccurrence: a past occurrence of a recurring task */
static const PROPERTY_NAME NtTaskDeadOccurrence = {MNID_ID, PSETID_Task, PidLidTaskDeadOccurrence};

/**
 * Continue the series of a recurring task that was completed
 *
 * @ctx:    Request context
 * @dir:    Store directory
 * @folder: Folder of the task
 * @mid:    Completed task
 * @made:   Receives the message id of the copy, or nullptr
 *
 * The completed task stays behind as a past occurrence. A copy of it,
 * open again, takes over the series from the next occurrence on. Its
 * dates move by the distance between the two occurrences. Nothing
 * happens when the task does not recur or no occurrence is left.
 */
static void task_regenerate(const context &ctx, const std::string &dir,
    const sFolderSpec &folder, const sMessageEntryId &mid, uint64_t *made)
{
	sShape next;
	next.add(NtTaskFRecurring, PT_BOOLEAN);
	next.add(NtTaskRecurrence, PT_BINARY);
	next.add(NtTaskDeadOccurrence, PT_BOOLEAN);
	next.add(NtTaskStartDate, PT_SYSTIME);
	next.add(NtTaskDueDate, PT_SYSTIME);
	next.add(NtReminderTime, PT_SYSTIME);
	next.add(NtReminderSignalTime, PT_SYSTIME);
	next.add(NtTaskStatus, PT_LONG);
	next.add(NtPercentComplete, PT_DOUBLE);
	next.add(NtTaskComplete, PT_BOOLEAN);
	next.add(NtTaskDateCompleted, PT_SYSTIME);
	ctx.getNamedTags(dir, next, true);

	const proptag_t recTag  = next.tag(NtTaskFRecurring);
	const proptag_t patTag  = next.tag(NtTaskRecurrence);
	const proptag_t deadTag = next.tag(NtTaskDeadOccurrence);
	const proptag_t times[] = {next.tag(NtTaskStartDate),
		next.tag(NtTaskDueDate), next.tag(NtReminderTime),
		next.tag(NtReminderSignalTime)};
	const proptag_t tags[] = {recTag, patTag, times[0], times[1],
		times[2], times[3]};
	if (ct_contains(tags, 0) || deadTag == 0)
		return;

	auto props = ctx.getItemProps(dir, mid.messageId(), tags);
	auto rec = props.get<const uint8_t>(recTag);
	auto pat = props.get<const BINARY>(patTag);
	if (rec == nullptr || *rec == 0 || pat == nullptr)
		return;

	uint32_t minutes = 0;
	auto blob = context::taskRecurrenceNext(*pat, minutes);
	if (blob == nullptr)
		return;
	uint64_t copy = ctx.moveCopyItem(dir, mid, folder.folderId, true);
	sTaskState().write(next);
	next.write(NtTaskRecurrence, TAGGED_PROPVAL{PT_BINARY, blob});

	for (auto tag : times)
		if (auto t = props.get<const mapitime_t>(tag))
			next.write(TAGGED_PROPVAL{tag, context::construct<mapitime_t>(
				*t + minutes * RTIME_FACTOR)});
	ctx.updated(dir, copy, next);

	const char *user = ctx.effectiveUser(folder);
	auto &exmdb = ctx.be().exmdb;
	if (!exmdb.remove_message_properties(dir.c_str(), CP_ACP, copy,
	    next.remove_vec()))
		throw mb_error::ItemSave(E3680);

	TPROPVAL_ARRAY writes = next.write();
	PROBLEM_ARRAY problems;
	if (!exmdb.set_message_properties(dir.c_str(), user, CP_ACP, copy,
	    &writes, &problems))
		throw mb_error::ItemSave(E3681);

	TAGGED_PROPVAL dead[] = {{recTag, deconst(&byte_value_zero)}, {deadTag, deconst(&byte_value_one)}};
	if (!exmdb.remove_message_properties(dir.c_str(), CP_ACP,
	    mid.messageId(), {&patTag, 1}) ||
	    !ctx.setItemProps(dir, user, mid.messageId(),
	    TPROPVAL_ARRAY{std::size(dead), dead}))
		throw mb_error::ItemSave(E3682);
	if (made != nullptr)
		*made = copy;
}

namespace {

/**
 * One run of update_item, with what its steps hand to each other
 *
 * @rights:     Rights of the caller on the folder
 * @orgCopy:    The attendees of the organizer's meeting get an update
 * @wasOpen:    The task was not completed before
 * @organizer:  The item was a meeting before its attendees were written
 * @occChanged: The occurrence gets a new value
 * @occVisible: An attendee sees the new value
 * @hlTags:     Properties compared for PidLidChangeHighlight
 * @hlBefore:   Their values before the update
 * @htmlBefore: PR_HTML before the update
 * @occBase:    Basedate if the update is for one occurrence
 * @goneExc:    Exceptions without a place in the new series, dropped once
 *              it is stored
 * @oldRcpts:   Recipients before the update, if it writes attendees
 */
struct item_update {
	item_update(const context &, const sBaseItemId &, const update_opts &);
	void check_access();
	void keep_old_values();
	void fill(const item_patch &);
	void resolve_occurrence();
	void convert_times();
	void check_recipients() const;
	void write_recurrence();
	void store(uint32_t *conflicts);
	void notify_attendees();
	sItem result();

	private:
	bool sends_item() const { return opts.disposition == Enum::SendOnly || opts.disposition == Enum::SendAndSaveCopy; }
	bool saves_copy() const { return opts.meeting == Enum::SendToAllAndSaveCopy || opts.meeting == Enum::SendToChangedAndSaveCopy; }
	bool has_attendees() const;
	void store_occurrence();
	void store_mime();
	void store_props(uint32_t *conflicts);
	void store_read_state(TPROPVAL_ARRAY &);
	void store_recipients();
	void send_series_update();

	const context &ctx;
	const sBaseItemId &id;
	const update_opts &opts;
	tItemId itemId;
	sMessageEntryId mid;
	sFolderSpec parent;
	std::string dir;
	uint32_t rights = 0;
	bool orgCopy = false, wasOpen = false, organizer = false;
	bool occChanged = true, occVisible = true;
	std::vector<proptag_t> hlTags;
	TPROPVAL_ARRAY hlBefore{}, htmlBefore{};
	sShape shape;
	patch_traits traits;
	std::optional<sTaskState> task;
	std::optional<uint32_t> occBase;
	std::vector<mapitime_t> goneExc;
	std::optional<tarray_set> oldRcpts;
};

item_update::item_update(const context &c, const sBaseItemId &i,
    const update_opts &o) :
	ctx(c), id(i), opts(o), itemId(i.itemId()),
	mid(itemId.Id.data(), itemId.Id.size()),
	parent(c.resolveFolder(mid)), dir(c.getDir(parent))
{}

/**
 * Refuse the update before anything is written
 */
void item_update::check_access()
{
	ctx.validate(dir, mid);
	rights = ctx.permissions(dir, parent.folderId);
	if (!(rights & frightsEditAny))
		throw mb_error::AccessDenied(E3445);
	ctx.assertCanReadPrivate(dir, parent, rights, mid.messageId());

	/* A deleted day is not brought back as an exception */
	if (itemId.type == tItemId::ID_OCCURRENCE)
		ctx.checkOccurrence(dir, mid.messageId(), sOccurrenceId(
			itemId.Id.data(), itemId.Id.size()).basedate);

	/* The update goes out in the owner's name */
	orgCopy = opts.meeting != Enum::SendToNone &&
	          upd_is_organizer_copy(ctx, dir, mid.messageId());
	if (orgCopy)
		ctx.validate_sendas_perms(ctx.storeOwner(dir));
	if (!ctx.be().lenient_change_keys && opts.change_key)
		upd_check_change_key(ctx, dir, mid.messageId(), *opts.change_key);
}

/**
 * Read what the update to the attendees is compared with later
 */
void item_update::keep_old_values()
{
	if (!orgCopy || id.isOccurrence())
		return;
	hlTags   = upd_highlight_tags(ctx, dir);
	hlBefore = ctx.getItemProps(dir, mid.messageId(), hlTags);
	if (!opts.skip_unchanged)
		return;
	static constexpr proptag_t htmlTags[] = {PR_HTML};
	htmlBefore = ctx.getItemProps(dir, mid.messageId(), htmlTags);
}

/**
 * Add the tags that update_item writes on its own
 *
 * They have to be known before the named properties are resolved.
 */
void upd_declare(sShape &shape)
{
	/* Written by setDatetimeFields */
	shape.add(NtAppointmentTimeZoneDefinitionStartDisplay, PT_BINARY);
	shape.add(NtAppointmentTimeZoneDefinitionEndDisplay, PT_BINARY);
	shape.add(NtAppointmentTimeZoneDefinitionRecur, PT_BINARY);
	shape.add(NtTimeZoneStruct, PT_BINARY);
	/* Written by upd_zone_times and setDatetimeFields */
	shape.add(NtCommonStart, PT_SYSTIME);
	shape.add(NtCommonEnd, PT_SYSTIME);
	shape.add(NtAppointmentStartWhole, PT_SYSTIME);
	shape.add(NtAppointmentEndWhole, PT_SYSTIME);
	shape.add(NtPrivate, PT_BOOLEAN);
	shape.add(NtReminderSet, PT_BOOLEAN);
	shape.add(NtReminderDelta, PT_LONG);
	shape.add(NtReminderTime, PT_SYSTIME);
	shape.add(NtReminderSignalTime, PT_SYSTIME);
	shape.add(NtRecurring, PT_BOOLEAN);
	/* Written by applyRecurrence and moveRecurrence */
	shape.add(NtAppointmentRecur, PT_BINARY);
	shape.add(NtRecurrenceType, PT_LONG);
	shape.add(NtClipStart, PT_SYSTIME);
	shape.add(NtClipEnd, PT_SYSTIME);
	/* Written by sTaskState::write and upd_flag */
	shape.add(NtTaskStatus, PT_LONG);
	shape.add(NtPercentComplete, PT_DOUBLE);
	shape.add(NtTaskComplete, PT_BOOLEAN);
	shape.add(NtTaskDateCompleted, PT_SYSTIME);
	/* Written by upd_flag */
	shape.add(NtFlagRequest, PT_UNICODE);
	shape.add(NtToDoTitle, PT_UNICODE);
	shape.add(NtTaskStartDate, PT_SYSTIME);
	shape.add(NtTaskDueDate, PT_SYSTIME);
	tContact::declareEmailBook(shape);
}

/**
 * Fill the shape from the patch, with the properties derived from it
 */
void item_update::fill(const item_patch &patch)
{
	patch.declare(patch.arg, shape, traits);
	upd_declare(shape);
	ctx.getNamedTags(dir, shape, true);
	/* Only the step to completed makes the next task of a series */
	if (opts.task_regenerate && !id.isOccurrence() &&
	    (rights & frightsCreate)) {
		const proptag_t st = shape.tag(NtTaskStatus);
		auto was = ctx.getItemProps(dir, mid.messageId(),
		           {&st, 1}).get<const uint32_t>(st);
		wasOpen = was == nullptr || *was != tsvComplete;
	}

	patch.apply(patch.arg, ctx, dir, mid.messageId(), shape, task);
	if (task)
		task->write(shape);
	tContact::genFields(shape);
	if (auto bookTags = tContact::emailBookTags(shape); !bookTags.empty())
		tContact::genEmailBook(shape, ctx.getItemProps(dir,
			mid.messageId(), bookTags));
}

void item_update::resolve_occurrence()
{
	if (id.holds_alternative<tOccurrenceItemId>()) {
		const auto &o = std::get<tOccurrenceItemId>(id.asVariant());
		occBase = ctx.resolveOccurrenceIndex(dir, mid.messageId(),
		          o.InstanceIndex);
	} else if (itemId.type == tItemId::ID_OCCURRENCE) {
		occBase = sOccurrenceId(itemId.Id.data(), itemId.Id.size()).basedate;
	}
}

/**
 * Convert the times of the update to UTC and check their order
 */
void item_update::convert_times()
{
	occ_info occ;
	if (occBase && (shape.tzWrite != 0 ||
	    shape.writes(shape.tag(NtCommonStart)) != nullptr ||
	    shape.writes(shape.tag(NtCommonEnd)) != nullptr)) {
		occ.times = ctx.occurrenceTimes(dir, mid.messageId(), *occBase);
		std::tie(occ.start_zone, occ.end_zone) = ctx.occurrenceZones(dir,
			parent.folderId, mid.messageId(), *occBase);
	}
	auto derived = upd_zone_times(ctx, dir, mid.messageId(), shape, occ);
	tCalendarItem::setDatetimeFields(shape);
	upd_check_order(ctx, dir, mid.messageId(), shape, occ, derived);
	if (occBase)
		upd_check_bounds(ctx, dir, mid.messageId(), shape, occ, *occBase);
}

void item_update::check_recipients() const
{
	if (!id.isOccurrence() && sends_item())
		upd_check_resolved(ctx, dir, mid.messageId(), shape);
}

/**
 * Bring the pattern of a series in line with the update
 */
void item_update::write_recurrence()
{
	const auto &upd = shape.upd();
	if (id.isOccurrence()) {
		if (upd.recurrence)
			throw mb_error::InvalidPropertySet(E3484);
		return;
	}
	upd_series_minutes(ctx, dir, mid.messageId(), shape);
	if (upd.recurrence) {
		upd.recurrence.raise();
		goneExc = ctx.applyRecurrence(dir, mid.messageId(),
		          *upd.recurrence.value, shape);
	} else if (upd_drops_pattern(shape)) {
		/* A single appointment is left, with no exception and no clip */
		goneExc = ctx.exceptionReplaceTimes(dir, mid.messageId());
		shape.remove(shape.tag(NtClipStart));
		shape.remove(shape.tag(NtClipEnd));
	} else {
		goneExc = ctx.moveRecurrence(dir, mid.messageId(), shape);
	}
}

bool item_update::has_attendees() const
{
	auto upd = shape.updates();
	return upd != nullptr && (upd->attendees[0] || upd->attendees[1] ||
	       upd->attendees[2]);
}

/**
 * Write the shape to the item, or to the exception of an occurrence
 *
 * @conflicts: Receives the number of properties not written
 */
void item_update::store(uint32_t *conflicts)
{
	if (shape.upd().flag)
		upd_flag(ctx, dir, mid.messageId(), shape);
	if (occBase)
		store_occurrence();
	else if (shape.mimeContent)
		store_mime();
	else
		store_props(conflicts);
}

void item_update::store_occurrence()
{
	/*
	 * An occurrence that is given the values it has stays what it is:
	 * no exception is made of it and its attendees get no mail.
	 */
	if (opts.skip_unchanged && !has_attendees())
		occChanged = upd_occurrence_changes(ctx, dir, parent.folderId,
		             mid.messageId(), *occBase, shape, occVisible);
	if (occChanged)
		ctx.updateOccurrence(dir, parent.folderId, mid.messageId(),
			*occBase, shape.write(), shape.remove_vec());
	upd_exception_attendees(ctx, dir, parent, mid.messageId(), *occBase,
		shape, orgCopy, opts.meeting);
}

/**
 * Replace the message by the MIME content of the update
 */
void item_update::store_mime()
{
	ctx.updated(dir, mid, shape);
	auto content = ctx.toContent(dir, *shape.mimeContent);
	for (auto tag : shape.remove())
		content->proplist.erase(tag);
	for (const auto &prop : shape.write())
		if (content->proplist.set(prop) == ecServerOOM)
			throw mb_error::ItemSave(E3035);
	auto error = content->proplist.set(PidTagMid,
	             context::construct<uint64_t>(rop_util_make_eid(1, mid.message_gc)));
	if (error == ecServerOOM)
		throw mb_error::ItemSave(E3449);
	if (!content->proplist.has(PidTagChangeNumber))
		throw mb_error::ItemSave(E3255);

	uint64_t outmid = 0, outcn = 0;
	if (!ctx.be().exmdb.write_message(dir.c_str(), CP_ACP, parent.folderId,
	    content.get(), {}, &outmid, &outcn, &error) || error != ecSuccess)
		throw mb_error::ItemSave(E3446);
}

static bool is_null_proptype(const TAGGED_PROPVAL &v)
{
	return PROP_TYPE(v.proptag) == PT_NULL;
}

/**
 * Write PR_READ, which is not a plain property, and take it out of the list
 */
void item_update::store_read_state(TPROPVAL_ARRAY &props)
{
	auto readprop = props.find(PR_READ);
	if (readprop != nullptr) {
		uint8_t mark_as_read = *static_cast<uint8_t *>(readprop->pvalue);
		uint64_t read_cn;
		if (!ctx.be().exmdb.set_message_read_state(dir.c_str(),
		    ctx.effectiveUser(parent), mid.messageId(), mark_as_read,
		    &read_cn))
			throw mb_error::ItemSave(E3417);
		/*
		 * props is a shallow view onto ndr_stack-alloc-backed data, so
		 * props.erase() must not be used.
		 */
		readprop->proptag = PR_NULL;
		if (mark_as_read != 0 && !opts.suppress_read_receipts)
			ctx.notifyReadReceipt(dir, mid.messageId());
	}
	/* Filter out e.g. neutralized PR_READ entries */
	props.count = std::remove_if(props.ppropval, props.ppropval + props.count,
	              is_null_proptype) - props.ppropval;
}

void item_update::store_props(uint32_t *conflicts)
{
	auto &exmdb = ctx.be().exmdb;
	ctx.updateReminder(dir, mid.messageId(), shape);
	if (!traits.read_flag_only)
		ctx.updated(dir, mid, shape);

	TPROPVAL_ARRAY props = shape.write();
	PROBLEM_ARRAY problems;
	if (!exmdb.remove_message_properties(dir.c_str(), CP_ACP,
	    mid.messageId(), shape.remove_vec()))
		throw mb_error::ItemSave(E3093);
	store_read_state(props);
	if (props.count > 0 && !exmdb.set_message_properties(dir.c_str(),
	    ctx.effectiveUser(parent), CP_ACP, mid.messageId(), &props, &problems))
		throw mb_error::ItemSave(E3418);
	if (conflicts != nullptr)
		*conflicts = problems.size();

	ctx.deleteExceptionAttachments(dir, parent.folderId, mid.messageId(),
		goneExc);
	ctx.be().unloadMessageInstance(dir, mid.messageId());
	if (wasOpen && task && task->status == tsvComplete)
		task_regenerate(ctx, dir, parent, mid, opts.next_task);
	store_recipients();
}

void item_update::store_recipients()
{
	if (has_attendees()) {
		oldRcpts.emplace();
		if (!ctx.be().exmdb.get_message_rcpts(dir.c_str(),
		    mid.messageId(), &*oldRcpts))
			throw mb_error::ItemNotFound(E3494);
		/* updateAttendees marks it as organized */
		organizer = ctx.isOrganizer(dir, mid.messageId());
		/*
		 * Responses stay unless the update is a significant change
		 * (MS-OXOCAL v22.1 §3.1.4.7.3.2).
		 */
		auto ch = upd_highlight(ctx, dir, mid.messageId(), hlTags, hlBefore);
		ctx.updateAttendees(dir, parent, mid.messageId(), shape,
			*oldRcpts, !(ch & (BIT_CH_START | BIT_CH_END | BIT_CH_RECUR)));
	}
	const auto &rcpts = shape.upd().recipients;
	if (rcpts[0] || rcpts[1] || rcpts[2])
		ctx.updateMessageRecipients(dir, parent, mid.messageId(), shape);
}

/**
 * Send the meeting mail of the update
 *
 * An attendee's copy sends nothing, like in Exchange.
 */
void item_update::notify_attendees()
{
	if (!orgCopy)
		return;
	if (!occBase)
		send_series_update();
	else if (occVisible)
		ctx.sendOccurrenceUpdate(dir, mid, parent, saves_copy(), *occBase);
	if (oldRcpts && organizer)
		/* MS-OXWSMTGS v14.0 §2.2.5.3 */
		ctx.cancelRemovedAttendees(dir, parent, mid.messageId(),
			*oldRcpts, saves_copy());
}

void item_update::send_series_update()
{
	/*
	 * A change other than to the attendee lists affects every attendee,
	 * so it goes to all of them.
	 */
	bool addedOnly = oldRcpts && traits.attendees_only &&
	                 (opts.meeting == Enum::SendOnlyToChanged ||
	                 opts.meeting == Enum::SendToChangedAndSaveCopy);
	/*
	 * For a new start, end or recurrence, or added attendees, make a full
	 * update. Everything else an informational one. (MS-OXOCAL v22.1
	 * §2.2.6.5, §3.1.4.7.3.1)
	 */
	auto hl = upd_highlight(ctx, dir, mid.messageId(), hlTags, hlBefore);
	if (oldRcpts)
		hl |= upd_added_attendees(ctx, dir, mid.messageId(), *oldRcpts);
	bool full = hl & (BIT_CH_START | BIT_CH_END | BIT_CH_RECUR |
	            BIT_CH_REQATT | BIT_CH_OPTATT);

	/* Nothing that an attendee sees is new */
	if (opts.skip_unchanged && hl == 0 &&
	    upd_same_html_rcpts(ctx, dir, mid.messageId(), htmlBefore,
	    oldRcpts ? &*oldRcpts : nullptr))
		return;
	ctx.sendMeetingUpdate(dir, parent, mid.messageId(),
		addedOnly ? &*oldRcpts : nullptr, saves_copy(), hl,
		full || addedOnly);
}

/**
 * Load the ids of the updated item and send a draft
 */
sItem item_update::result()
{
	sShape idOnly;
	idOnly.add(PR_ENTRYID, sShape::FL_FIELD).add(PR_CHANGE_KEY, sShape::FL_FIELD).add(PR_MESSAGE_CLASS);
	idOnly.add(PR_START_DATE, sShape::FL_FIELD);
	idOnly.add(NtAppointmentRecur, PT_BINARY, sShape::FL_FIELD);
	idOnly.add(NtRecurring, PT_BOOLEAN, sShape::FL_FIELD);
	idOnly.add(NtExceptionReplaceTime, PT_SYSTIME, sShape::FL_FIELD);
	idOnly.add(NtAppointmentTimeZoneDefinitionRecur, PT_BINARY);
	if (occBase)
		return ctx.loadOccurrence(dir, parent.folderId,
		       mid.messageId(), *occBase, idOnly);
	auto item = ctx.loadItem(dir, mid.folderId(), mid.messageId(), idOnly);
	if (sends_item())
		process_upditem_2(opts.disposition, ctx, dir,
			ctx.effectiveUser(parent), mid);
	return item;
}

}

/**
 * Update one item
 *
 * @ctx:       Request context
 * @id:        Item or occurrence to update
 * @patch:     Source of the changes
 * @opts:      Change key, disposition and meeting mail mode
 * @conflicts: Receives the number of properties not written
 *
 * Returns the item with its id and the new change key only. Callers read it
 * again for a body.
 */
sItem update_item(const context &ctx, const sBaseItemId &id,
    const item_patch &patch, const update_opts &opts, uint32_t *conflicts)
{
	item_update u(ctx, id, opts);
	u.check_access();
	u.keep_old_values();
	u.fill(patch);
	u.resolve_occurrence();
	u.convert_times();
	u.check_recipients();
	u.write_recurrence();
	u.store(conflicts);
	u.notify_attendees();
	/* The sends write to the meeting, so load it after them */
	return u.result();
}

namespace {

/**
 * Resolve the message of an attachment request
 *
 * @ctx:   Request context
 * @meid:  Message entry ID
 * @need:  Folder right the caller must hold
 * @dir:   Receives the store directory
 *
 * Returns the parent folder of the message.
 */
sFolderSpec attachment_parent(const context &ctx, const sMessageEntryId &meid,
    uint32_t need, std::string &dir)
{
	sFolderSpec folder = ctx.resolveFolder(meid);
	dir = ctx.getDir(folder);
	ctx.validate(dir, meid);
	auto rights = ctx.permissions(dir, folder.folderId);
	if (!(rights & need))
		throw mb_error::AccessDenied(need == frightsEditAny ? E3190 : E3135);
	ctx.assertCanReadPrivate(dir, folder, rights, meid.messageId());
	return folder;
}

/**
 * Add the recipients of an embedded message to its item
 */
void embedded_recipients(const message_content &content, uint64_t special,
    sItem &item)
{
	auto rcpts = content.children.prcpts;
	if (rcpts == nullptr || !(special & (sShape::ToRecipients |
	    sShape::CcRecipients | sShape::BccRecipients)))
		return;
	std::visit([&](auto &it) {
		if constexpr (std::is_base_of_v<tMessage, std::decay_t<decltype(it)>>) {
			for (const auto &rcpt : *rcpts) {
				auto type = rcpt.get<const uint32_t>(PR_RECIPIENT_TYPE);
				if (type == nullptr)
					continue;
				auto &list = *type == MAPI_TO ? it.ToRecipients :
				             *type == MAPI_CC ? it.CcRecipients :
				             it.BccRecipients;
				auto bit = *type == MAPI_TO ? sShape::ToRecipients :
				           *type == MAPI_CC ? sShape::CcRecipients :
				           *type == MAPI_BCC ? sShape::BccRecipients : 0;
				if (!(special & bit))
					continue;
				if (!list)
					list.emplace();
				list->emplace_back(rcpt);
			}
		}
	}, item);
}

/**
 * Export an embedded message in the format of its class
 *
 * @ctx:      Request context
 * @dir:      Store directory
 * @content:  Embedded message
 * @log_id:   Name of the message in log lines
 * @type:     Receives the media type of the result
 *
 * Returns the iCalendar, vCard or MIME text.
 */
std::string export_embedded(const context &ctx, const std::string &dir,
    const message_content &content, const std::string &log_id, std::string &type)
{
	auto cls = content.proplist.get<const char>(PR_MESSAGE_CLASS);
	auto get_propids = [&](std::span<const property_name> names, PROPID_ARRAY *ids) {
		*ids = ctx.getNamedPropIds(dir, names);
		return true;
	};
	std::string text;
	if (cls != nullptr && class_match_prefix(cls, "IPM.Appointment") == 0) {
		oxcical_converter cvt;
		cvt.log_id      = log_id.c_str();
		cvt.org_name    = ctx.be().x500_org_name.c_str();
		cvt.alloc       = context::alloc;
		cvt.get_propids = get_propids;
		cvt.id2user     = mysql_adaptor_userid_to_name;
		ical cal;
		if (cvt.mapi_to_ical(content, cal) &&
		    cal.serialize(text) == ecSuccess) {
			type = "text/calendar";
			return text;
		}
	} else if (cls != nullptr && class_match_prefix(cls, "IPM.Contact") == 0) {
		oxvcard_converter cvt;
		cvt.log_id      = log_id.c_str();
		cvt.get_propids = get_propids;
		vcard card;
		if (cvt.mapi_to_vcard(content, card) && card.serialize(text)) {
			type = "text/vcard";
			return text;
		}
	}
	type = "message/rfc822";
	return ctx.exportContent(dir, content, log_id);
}

}

/**
 * List the attachments of a message
 *
 * @ctx:   Request context
 * @meid:  Message entry ID
 *
 * The caller needs frightsReadAny. Private items are handled as in
 * GetAttachment. Of the hidden attachments, only inline ones are listed.
 * No content is read.
 *
 * Returns attachments in the order of the store.
 */
std::vector<sAttachment> list_attachments(const context &ctx,
    const sMessageEntryId &meid)
{
	static constexpr proptag_t tags[] = {
		PR_ATTACH_NUM, PR_ATTACH_METHOD, PR_DISPLAY_NAME,
		PR_ATTACH_MIME_TAG, PR_ATTACH_CONTENT_ID,
		PR_ATTACH_LONG_FILENAME, PR_ATTACH_FLAGS, PR_ATTACH_SIZE,
		PR_LAST_MODIFICATION_TIME, PR_ATTACHMENT_HIDDEN,
		PR_CREATION_TIME,
	};
	std::string dir;
	auto folder = attachment_parent(ctx, meid, frightsReadAny, dir);
	auto mInst = ctx.be().loadCurrentMessageInstance(dir, folder.folderId,
	             meid.messageId());
	tarray_set rows{};
	if (!ctx.be().exmdb.query_message_instance_attachment_table(dir.c_str(),
	    mInst->instanceId, proptag_cspan{tags}, 0, INT32_MAX, &rows))
		throw DispatchError(E3079);

	std::vector<sAttachment> out;
	out.reserve(rows.count);
	for (const auto &row : rows) {
		auto num    = row.get<const uint32_t>(PR_ATTACH_NUM);
		auto hidden = row.get<const uint8_t>(PR_ATTACHMENT_HIDDEN);
		auto flags  = row.get<const uint32_t>(PR_ATTACH_FLAGS);
		/* MAPI clients hide the images of an HTML body as well */
		bool shown = hidden == nullptr || !*hidden ||
		             (flags != nullptr && *flags & ATT_MHTML_REF);
		if (num == nullptr || !shown)
			continue;
		out.emplace_back(tAttachment::create(sAttachmentId(meid, *num),
			sShape(row)));
	}
	return out;
}

/**
 * Load one attachment
 *
 * @ctx:   Request context
 * @aid:   Attachment ID
 * @opts:  What to load besides the properties
 *
 * Rights and private items are checked as in GetAttachment.
 * Returns the attachment and the export of its embedded item.
 */
attachment_data get_attachment(const context &ctx, const sAttachmentId &aid,
    const attachment_opts &opts)
{
	static constexpr proptag_t tags[] = {
		PR_ATTACH_METHOD, PR_DISPLAY_NAME, PR_ATTACH_MIME_TAG,
		PR_ATTACH_CONTENT_ID, PR_ATTACH_LONG_FILENAME, PR_ATTACH_FLAGS,
		PR_ATTACH_SIZE, PR_LAST_MODIFICATION_TIME, PR_CREATION_TIME,
		PR_ATTACH_DATA_BIN,
	};
	std::string dir;
	attachment_parent(ctx, aid, frightsReadAny, dir);
	auto &exmdb = ctx.be().exmdb;
	ctx.be().loadCurrentMessageInstance(dir, aid.folderId(),
		aid.messageId(), true);
	auto aInst = ctx.be().loadAttachmentInstance(dir, aid.folderId(),
	             aid.messageId(), aid.attachment_num);
	TPROPVAL_ARRAY props;
	if (!exmdb.get_instance_properties(dir.c_str(), 0, aInst->instanceId,
	    proptag_cspan{tags, std::size(tags) - (opts.content ? 0 : 1)}, &props))
		throw DispatchError(E3083);
	attachment_data out;
	out.att = tAttachment::create(aid, sShape(props));
	auto ia = std::get_if<tItemAttachment>(&out.att);
	if (ia == nullptr || (!opts.exported && opts.item_shape == nullptr))
		return out;

	auto eInst = ctx.be().loadEmbeddedInstance(dir, aInst);
	message_content content{};
	if (!exmdb.read_message_instance(dir.c_str(), eInst->instanceId, &content))
		throw DispatchError(E3208);
	auto cls   = content.proplist.get<const char>(PR_MESSAGE_CLASS);
	auto shape = opts.item_shape == nullptr ? nullptr :
	             opts.item_shape(opts.arg, znul(cls));
	if (shape != nullptr) {
		shape->clean();
		shape->x500Org = ctx.be().x500_org_name.c_str();
		ctx.getNamedTags(dir, *shape);
		TPROPVAL_ARRAY iprops;
		if (!exmdb.get_instance_properties(dir.c_str(), 0,
		    eInst->instanceId, shape->proptags(), &iprops))
			throw DispatchError(E3083);
		shape->properties(iprops);
		auto &item = ia->Item.emplace(tItem::create(*shape));
		embedded_recipients(content, shape->specials(), item);
	}
	if (opts.exported)
		out.exported = export_embedded(ctx, dir, content, dir + ":a" +
		               std::to_string(aid.attachment_num), out.exported_type);
	return out;
}

/**
 * Add an attachment to a message
 *
 * @ctx:       Request context
 * @meid:      Message entry ID
 * @props:     Properties as made by tFileAttachment::props()
 *
 * Rights are checked as in CreateAttachment.
 * Returns the ID of the new attachment.
 */
sAttachmentId create_attachment(const context &ctx, const sMessageEntryId &meid,
    const TPROPVAL_ARRAY &props)
{
	std::string dir;
	auto folder = attachment_parent(ctx, meid, frightsEditAny, dir);
	auto num = append_attachment(ctx, dir, folder.folderId,
	           meid.messageId(), props);
	return sAttachmentId(ctx.getItemEntryId(dir, meid.messageId()), num);
}

/**
 * Replace the photo of a contact
 *
 * @ctx:       Request context
 * @meid:      Message entry ID of the contact
 * @image:     Bytes of the image
 * @mime:      Content type of the image
 * @filename:  File name of the attachment
 *
 * Every attachment marked as contact photo is dropped, the image becomes
 * the only one, and PidLidHasPicture is set. All of it is saved with one
 * change. Rights are checked as in CreateAttachment.
 */
void set_contact_photo(const context &ctx, const sMessageEntryId &meid,
    std::string_view image, const char *mime, const char *filename)
{
	static constexpr proptag_t tags[] = {PR_ATTACH_NUM, PR_ATTACHMENT_CONTACTPHOTO};
	static const PROPERTY_NAME hasPicture = {MNID_ID, PSETID_Address,
		PidLidHasPicture};
	std::string dir;
	auto folder = attachment_parent(ctx, meid, frightsEditAny, dir);
	auto mid    = meid.messageId();
	auto &exmdb = ctx.be().exmdb;
	auto mInst  = ctx.be().loadCurrentMessageInstance(dir, folder.folderId, mid);
	tarray_set rows{};
	if (!exmdb.query_message_instance_attachment_table(dir.c_str(),
	    mInst->instanceId, proptag_cspan{tags}, 0, INT32_MAX, &rows))
		throw DispatchError(E3079);

	for (const auto &row : rows) {
		auto num   = row.get<const uint32_t>(PR_ATTACH_NUM);
		auto photo = row.get<const uint8_t>(PR_ATTACHMENT_CONTACTPHOTO);
		if (num == nullptr || photo == nullptr || !*photo)
			continue;
		if (!exmdb.delete_message_instance_attachment(dir.c_str(),
		    mInst->instanceId, *num))
			throw mb_error::ItemSave(E3432);
		ctx.be().unloadAttachmentInstance(dir, mid, *num);
	}

	TAGGED_PROPVAL flag{PROP_TAG(PT_BOOLEAN, ctx.getNamedPropId(dir,
		hasPicture, true)), deconst(&byte_value_one)};
	const TPROPVAL_ARRAY flags{1, &flag};
	PROBLEM_ARRAY problems;
	if (PROP_ID(flag.proptag) == 0 ||
	    !exmdb.set_instance_properties(dir.c_str(), mInst->instanceId,
	    &flags, &problems))
		throw mb_error::ItemSave(E3652);

	tFileAttachment att;
	att.Name           = filename;
	att.ContentType    = mime;
	att.IsContactPhoto = true;
	att.Content.emplace(std::string(image));
	auto props = att.props();
	/* This saves the message instance, with the changes made above */
	append_attachment(ctx, dir, folder.folderId, mid,
		{static_cast<uint16_t>(props.size()), props.data()});
}

}
