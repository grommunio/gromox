// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <limits>
#include <unordered_set>
#include <variant>
#include <vector>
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
#include <gromox/json.hpp>
#include <gromox/mapitags.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/namedtags.hpp>
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include "exceptions.hpp"
#include "ops.hpp"

namespace gromox::EWS::Requests {

using namespace gromox;
using namespace gromox::EWS::Exceptions;
using namespace gromox::EWS::Structures;

/**
 * @brief      Returns whether a folder is a calendar folder
 */
bool isCalendar(const EWSContext &ctx, const std::string &dir,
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
uint32_t itemRights(const EWSContext &ctx, const std::string &dir,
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
		c.cont = EWSContext::construct<RESTRICTION_CONTENT>(*r.cont);
		break;
	case mapi_rtype::property:
		c.prop = EWSContext::construct<RESTRICTION_PROPERTY>(*r.prop);
		break;
	case mapi_rtype::propcmp:
		c.pcmp = EWSContext::construct<RESTRICTION_PROPCOMPARE>(*r.pcmp);
		break;
	case mapi_rtype::bitmask:
		c.bm = EWSContext::construct<RESTRICTION_BITMASK>(*r.bm);
		break;
	default:
		c.exist = EWSContext::construct<RESTRICTION_EXIST>(*r.exist);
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
RESTRICTION *matchPrivate(bool priv)
{
	auto eq = EWSContext::construct<RESTRICTION_PROPERTY>();
	eq->relop = priv ? relop::eq : relop::ne;
	eq->proptag = eq->propval.proptag = PR_SENSITIVITY;
	eq->propval.pvalue = EWSContext::construct<uint32_t>(SENSITIVITY_PRIVATE);
	auto res = EWSContext::construct<RESTRICTION>();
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
 *   every property of every item. EWS builds no such nodes.
 */
void limitRestriction(const sShape &shape, RESTRICTION &r)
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
			r.exist = EWSContext::construct<RESTRICTION_EXIST>();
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
	auto node0 = EWSContext::construct<RESTRICTION>(copyLeaf(r));
	n = leafTags(*node0, tags);
	for (size_t i = 0; i < n; ++i)
		if (shape.queryable(*tags[i]) == sShape::Query::publicOnly)
			*tags[i] = PROP_TAG(PROP_TYPE(*tags[i]), 0);
	auto node = EWSContext::construct<RESTRICTION>(r);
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
bool limitQuery(const sShape &shape, RESTRICTION *&res,
    SORTORDER_SET *&sort, SORTORDER_SET *&privSort)
{
	privSort = nullptr;
	if (res != nullptr)
		limitRestriction(shape, *res);
	if (sort == nullptr)
		return false;
	auto keep = EWSContext::construct<SORTORDER_SET>();
	keep->psort = EWSContext::alloc<SORT_ORDER>(sort->count);
	auto priv = EWSContext::construct<SORTORDER_SET>();
	priv->psort = EWSContext::alloc<SORT_ORDER>(sort->count);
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
void findpeople_search_recipient_history(const EWSContext &ctx,
    const std::string &query, std::vector<tPersona> &out) try
{
	const char *user = znul(ctx.auth_info().username);
	std::string dir = ctx.get_maildir(user);
	PROPERTY_NAME pn = {MNID_STRING, PSETID_Gromox, 0, deconst("websettings_recipienthistory")};
	PROPNAME_ARRAY propNames{1, &pn};
	PROPID_ARRAY propIds = ctx.getNamedPropIds(dir, propNames);
	if (propIds.size() != 1)
		return;
	const proptag_t tag = PROP_TAG(PT_UNICODE, propIds[0]);
	TPROPVAL_ARRAY props;
	if (!ctx.plugin().exmdb.get_store_properties(dir.c_str(), CP_ACP, {&tag, 1}, &props))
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
void findpeople_search_contacts(const EWSContext &ctx,
    const std::string &query, std::vector<tPersona> &out) try
{
	if (query.empty())
		return;
	const char *user = znul(ctx.auth_info().username);
	std::string dir = ctx.get_maildir(user);

	std::array<PROPERTY_NAME, 3> names = {NtEmailAddress1, NtEmailAddress2, NtEmailAddress3};
	PROPNAME_ARRAY propNames = {static_cast<uint16_t>(names.size()), names.data()};
	PROPID_ARRAY propIds = ctx.getNamedPropIds(dir, propNames);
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
	if (!ctx.plugin().exmdb.load_content_table(dir.c_str(), CP_ACP,
	    contactsFid, nullptr, TABLE_FLAG_NONOTIFICATIONS, &restriction,
	    nullptr, &tableId, &rowCount))
		return;
	auto cl_tbl = HX::make_scope_exit([&]() {
		ctx.plugin().exmdb.unload_table(dir.c_str(), tableId);
	});
	if (rowCount == 0)
		return;

	static constexpr uint32_t maxResults = 50;
	std::array<proptag_t, 4> cols = {PR_DISPLAY_NAME, emailTags[0], emailTags[1], emailTags[2]};
	TARRAY_SET rows{};
	if (!ctx.plugin().exmdb.query_table(dir.c_str(), nullptr, CP_ACP,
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
mFindPeopleResponse execute(mFindPeopleRequest &&request, const EWSContext &ctx)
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
	} catch (const EWSError &err) {
		mFindPeopleResponse errdata(err);
		return errdata;
	}

	msg.success();
	return data;
}

}
