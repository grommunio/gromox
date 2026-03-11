// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <limits>
#include <tinyxml2.h>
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
#include "requests.hpp"

DECLARE_HPM_API(gromox::EWS, extern);

namespace {

struct finditem_arg {
	const gromox::EWS::Structures::mFindItemRequest &request;
	const gromox::EWS::Structures::tBasePagingType *paging = nullptr;
};

}

namespace gromox::EWS::Requests {

using namespace gromox;
using namespace gromox::EWS::Exceptions;
using namespace gromox::EWS::Structures;
using namespace tinyxml2;

///////////////////////////////////////////////////////////////////////////////
//Helper functions

namespace {

/**
 * @brief      Encode hex string
 *
 * @param      bin         Binary data
 *
 * @return     String containing hex encoded data
 */
std::string hexEncode(const std::string& bin)
{
	static constexpr char digits[] = "0123456789abcdef";
	std::string hex(bin.size()*2, 0);
	auto it = hex.begin();
	for (char in : bin) {
		*it++ = digits[static_cast<uint8_t>(in) >> 4];
		*it++ = digits[static_cast<uint8_t>(in) & 0xf];
	}
	return hex;
}

/**
 * @brief      Convert string to lower case
 *
 * @param      str     String to convert
 *
 * @return     Reference to the string
 */
static inline std::string &tolower_inplace(std::string &str)
{
	transform(str.begin(), str.end(), str.begin(), HX_tolower);
	return str;
}

} // anonymous namespace

/**
 * @brief      Derive timezone information from request headers
 *
 * Attempts to construct a SerializableTimeZone from the SOAP TimeZoneContext
 * header. The header layout is simplified to a single Period definition by
 * Exchange clients and the Bias is expressed as an ISO-8601 duration string.
 *
 * @param      req   Request envelope
 *
 * @return     Populated timezone on success, empty optional otherwise
 */
std::optional<tSerializableTimeZone> timezone_from_context(const SOAP::Envelope &req)
{
	const tinyxml2::XMLElement *tag = req.header;
	if (tag == nullptr)
		return std::nullopt;
	/* SOAP::Envelope::clean() strips namespace prefixes from element names */
	tag = tag->FirstChildElement("TimeZoneContext");
	if (tag == nullptr)
		return std::nullopt;
	tag = tag->FirstChildElement("TimeZoneDefinition");
	if (tag == nullptr)
		return std::nullopt;
	tag = tag->FirstChildElement("Periods");
	if (tag == nullptr)
		return std::nullopt;
	tag = tag->FirstChildElement("Period");
	if (tag == nullptr)
		return std::nullopt;
	const char* bias = tag->Attribute("Bias");
	if (bias == nullptr || *bias == '\0')
		return std::nullopt;

	bool negative = false;
	const char* cursor = bias;
	if (*cursor == '-' || *cursor == '+') {
		negative = *cursor == '-';
		++cursor;
	}

	char* end = nullptr;
	auto seconds = HX_strtoull8601p_sec(cursor, &end);
	if (end == nullptr || end == cursor)
		return std::nullopt;

	auto minutes = static_cast<int32_t>(seconds / 60);
	if (negative)
		minutes = -minutes;
	return tSerializableTimeZone(minutes);
}

namespace {

static std::string extract_domain(const char *address)
{
	if (address == nullptr)
		return {};
	const char *at = strchr(address, '@');
	if (at == nullptr || at[1] == '\0')
		return {};
	std::string domain(at + 1);
	return tolower_inplace(domain);
}

static void resolve_domain_ids(const std::string& domain, unsigned int& domain_id, unsigned int& org_id)
{
	if (!mysql_adaptor_get_domain_ids(domain.c_str(), &domain_id, &org_id))
		throw DispatchError(E3027);
}

static bool is_visible_room(const sql_user& user)
{
	return user.dtypx == DT_ROOM && !(user.cloak_bits & AB_HIDE_FROM_GAL) && !user.username.empty();
}

static tRoomType make_room(const sql_user& user)
{
	tRoomType room;
	auto &id = room.Id.emplace();
	auto it = user.propvals.find(PR_DISPLAY_NAME);
	if (it != user.propvals.end() && !it->second.empty())
		id.Name = it->second;
	else
		id.Name = user.username;
	id.EmailAddress = user.username;
	id.RoutingType = "SMTP";
	id.MailboxType = Enum::MailboxTypeType(Enum::Mailbox);
	return room;
}

static bool collect_rooms(unsigned int domain_id, std::vector<tRoomType>* rooms=nullptr)
{
	std::vector<sql_user> users;
	if (!mysql_adaptor_get_domain_users(domain_id, users))
		throw DispatchError(E3386);
	bool found = false;
	if (rooms) {
		rooms->clear();
		rooms->reserve(users.size());
	}
	for (const auto &user : users) {
		if (!is_visible_room(user))
			continue;
		found = true;
		if (rooms)
			rooms->emplace_back(make_room(user));
		else
			break;
	}
	return found;
}

static tRoomListEntry make_room_list_entry(const sql_domain& domain)
{
	tRoomListEntry entry;
	entry.EmailAddress = std::string("rooms@") + domain.name;
	entry.RoutingType = "SMTP";
	entry.MailboxType = Enum::MailboxTypeType(Enum::PublicDL);
	entry.Name = domain.title.empty() ? domain.name : domain.title;
	return entry;
}

} //anonymous namespace
///////////////////////////////////////////////////////////////////////
//Request implementations

/**
 * @brief      Determine the mailbox an entry ID belongs to
 *
 * @param      ctx    Request context
 * @param      id     Decoded identifier
 *
 * @return     Primary address of the owning mailbox, if it is a private store
 */
static std::optional<std::string> convertid_owner(const EWSContext &ctx,
    const tBaseItemId &id) try
{
	sFolderSpec folder;
	if (id.type == tBaseItemId::ID_FOLDER)
		folder = ctx.resolveFolder(tFolderId(id.Id, tBaseItemId::ID_FOLDER));
	else if (id.type == tBaseItemId::ID_ITEM ||
	    id.type == tBaseItemId::ID_ATTACHMENT ||
	    id.type == tBaseItemId::ID_OCCURRENCE)
		folder = ctx.resolveFolder(sMessageEntryId(id.Id.data(), id.Id.size()));
	else
		return std::nullopt;
	if (folder.location != sFolderSpec::PRIVATE || !folder.target)
		return std::nullopt;
	return folder.target;
} catch (const EWSError &) {
	return std::nullopt;
}

/**
 * @brief      Process ConvertId
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mConvertIdRequest &&request, XMLElement *response, EWSContext &ctx)
{
	response->SetName("m:ConvertIdResponse");
	ctx.response().body->SetAttribute("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");

	mConvertIdResponse data;
	data.ResponseMessages.reserve(request.SourceIds.size());

	for (auto &sourceId : request.SourceIds) try {
		if (!std::holds_alternative<tAlternateId>(sourceId))
			throw EWSError::InternalServerError(E3251);
		tAlternateId& aid = std::get<tAlternateId>(sourceId);
		if (aid.Format == request.DestinationFormat) {
			data.ResponseMessages.emplace_back().AlternateId = std::move(aid);
		} else {
			tBaseItemId id(sBase64Binary(aid.Format == Enum::HexEntryId ?
			               hex2bin(aid.Id) : base64_decode(aid.Id)),
			               tBaseItemId::ID_GUESS);
			if (id.type == tBaseItemId::ID_UNKNOWN)
				throw EWSError::CorruptData(E3252);
			mConvertIdResponseMessage msg;
			auto mailbox = convertid_owner(ctx, id).value_or(aid.Mailbox);
			if (request.DestinationFormat == Enum::EwsId ||
			    request.DestinationFormat == Enum::EwsLegacyId)
				msg.AlternateId = tAlternateId(request.DestinationFormat,
				                  base64_encode(id.serializeId()),
				                  std::move(mailbox));
			else if (request.DestinationFormat == Enum::HexEntryId)
				msg.AlternateId = tAlternateId(request.DestinationFormat,
				                  hexEncode(id.Id), std::move(mailbox));
			else
				throw EWSError::InternalServerError(E3253);
			data.ResponseMessages.emplace_back(std::move(msg));
		}
		data.ResponseMessages.back().success();
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

/**
 * @brief      Process AddEntityFeedback
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mAddEntityFeedbackRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:AddEntityFeedbackResponse");
	mlog(LV_DEBUG, "[ews#%d] AddEntityFeedback: discarding %zu entries",
	     ctx.context_id(), request.entries);
	mAddEntityFeedbackResponse data;
	data.success();
	data.serialize(response);
}

void process(mFindPeopleRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:FindPeopleResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mGetPersonaRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetPersonaResponseMessage");

	mGetPersonaResponseMessage data;

	if (!request.EmailAddress || !request.EmailAddress->EmailAddress) {
		data.error("ErrorInvalidArgument", "EmailAddress is required");
		data.serialize(response);
		return;
	}
	const auto &target = *request.EmailAddress->EmailAddress;
	const char *user = znul(ctx.auth_info().username);
	const char *at = strchr(user, '@');
	std::string domain = at ? at + 1 : user;

	try {
		uint32_t domId = ctx.getAccountId(domain, true);
		auto base = ab_tree::AB.get(-static_cast<int32_t>(domId));
		if (base) {
			for (auto it = base->ubegin(); it != base->uend(); ++it) {
				ab_tree::ab_node node(it);
				if (node.hidden() & AB_HIDE_RESOLVE)
					continue;
				std::string email;
				if (node.fetch_prop(PR_SMTP_ADDRESS, email) != ecSuccess ||
				    strcasecmp(email.c_str(), target.c_str()) != 0)
					continue;
				std::string val;
				tPersona persona;
				if (node.fetch_prop(PR_DISPLAY_NAME, val) == ecSuccess)
					persona.DisplayName = std::move(val);

				tEmailAddressType addr;
				addr.Name = persona.DisplayName;
				addr.EmailAddress = email;
				addr.RoutingType  = "SMTP";
				addr.MailboxType  = Enum::Mailbox;
				persona.EmailAddress = std::move(addr);

				tPersonaId pid;
				pid.Id = base64_encode(std::move(email));
				persona.PersonaId   = std::move(pid);
				persona.PersonaType = "Person";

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
				data.Persona = std::move(persona);
				break;
			}
		}
	} catch (const EWSError &err) {
		mGetPersonaResponseMessage errdata(err);
		errdata.serialize(response);
		return;
	}

	if (!data.Persona) {
		data.error("ErrorPersonNotFound", "No persona found for the specified email address");
		data.serialize(response);
		return;
	}

	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetDelegate
 *
 * Reads the delegate configuration of a mailbox and returns the delegates
 * stored in the delegates.txt file.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetDelegateRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetDelegateResponse");

	ctx.normalize(request.Mailbox);
	std::string dir = request.Mailbox.EmailAddress? ctx.get_maildir(*request.Mailbox.EmailAddress) : ctx.auth_info().maildir;
	if (dir != ctx.auth_info().maildir)
		throw EWSError::AccessDenied(E3312);

	mGetDelegateResponse data;

	std::vector<std::string> delegate_list;
	if (!ctx.plugin().exmdb.read_delegates(dir.c_str(),
	    0, &delegate_list)) {
		data.success();
		data.serialize(response);
		return;
	}
	std::unordered_set<std::string> requested;
	if (request.UserIds) {
		for (auto &&uid : *request.UserIds)
			if (uid.PrimarySmtpAddress)
				requested.insert(std::move(*uid.PrimarySmtpAddress));
	}

	std::unordered_set<std::string> found;
	for (const auto &deleg : delegate_list) {
		if (!requested.empty() && !requested.contains(deleg))
			continue;
		auto &msg = data.ResponseMessages.emplace_back();
		msg.success();
		msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(deleg);
		std::string dispname;
		if (mysql_adaptor_get_user_displayname(deleg.c_str(),
		    dispname) && !dispname.empty())
			msg.DelegateUser.UserId.DisplayName.emplace(
			    std::move(dispname));
		if (request.IncludePermissions && *request.IncludePermissions) {
			msg.DelegateUser.DelegatePermissions.emplace(ctx.readDelegatePermissions(dir, deleg));
			msg.DelegateUser.ViewPrivateItems = sees_private_items(dir.c_str(),
				ctx.plugin().x500_org_name.c_str(), deleg.c_str());
		}
		found.insert(deleg);
	}

	if (!requested.empty()) {
		for (const auto &req : requested) {
			if (!found.contains(req)) {
				auto &msg = data.ResponseMessages.emplace_back();
				msg.error("ErrorDelegateNotFound", "Delegate not found");
				msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(req);
			}
		}
	}

	data.success();
	data.serialize(response);
}

/**
 * @brief      Process AddDelegate
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mAddDelegateRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:AddDelegateResponse");

	ctx.normalize(request.Mailbox);
	std::string dir = request.Mailbox.EmailAddress? ctx.get_maildir(*request.Mailbox.EmailAddress) : ctx.auth_info().maildir;
	if (dir != ctx.auth_info().maildir)
		throw EWSError::AccessDenied(E3313);

	std::vector<std::string> delegate_list;
	if (!ctx.plugin().exmdb.read_delegates(dir.c_str(), 0, &delegate_list))
		throw EWSError::InternalServerError(E3316);
	std::unordered_set<std::string> existing(delegate_list.begin(), delegate_list.end());

	auto actor = ctx.actor();
	auto mailbox = ctx.auth_info().username;
	bool changed = false;

	mGetDelegateResponse data;
	for (const auto &du : request.DelegateUsers) {
		auto &msg = data.ResponseMessages.emplace_back();
		if (!du.UserId.PrimarySmtpAddress ||
		    du.UserId.PrimarySmtpAddress->empty()) {
			msg.error("ErrorDelegateNoUser", "No user specified");
			continue;
		}
		const auto &addr = *du.UserId.PrimarySmtpAddress;
		if (existing.contains(addr)) {
			msg.error("ErrorDelegateAlreadyExists", "Delegate already exists");
			msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(addr);
			continue;
		}
		ctx.writeDelegateFlags(dir, addr, du.ViewPrivateItems, false);
		delegate_list.emplace_back(addr);
		existing.emplace(addr);
		changed = true;
		if (du.DelegatePermissions)
			ctx.writeDelegatePermissions(dir, addr, *du.DelegatePermissions);
		msg.success();
		msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(addr);
	}

	if (!ctx.plugin().exmdb.write_delegates(dir.c_str(), 0, delegate_list))
		throw EWSError::InternalServerError(E3317);

	if (changed) {
		mlog(LV_INFO, "ews-audit: %s added delegates to mailbox %s",
			znul(actor), znul(mailbox));
	}

	data.success();
	data.serialize(response);
}

/**
 * @brief      Process RemoveDelegate
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mRemoveDelegateRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:RemoveDelegateResponse");

	ctx.normalize(request.Mailbox);
	std::string dir = request.Mailbox.EmailAddress? ctx.get_maildir(*request.Mailbox.EmailAddress) : ctx.auth_info().maildir;
	if (dir != ctx.auth_info().maildir)
		throw EWSError::AccessDenied(E3314);

	std::vector<std::string> delegate_list;
	if (!ctx.plugin().exmdb.read_delegates(dir.c_str(), 0, &delegate_list))
		throw EWSError::InternalServerError(E3318);

	auto actor = ctx.actor();
	auto mailbox = ctx.auth_info().username;
	bool changed = false;

	mGetDelegateResponse data;
	for (const auto &uid : request.UserIds) {
		auto &msg = data.ResponseMessages.emplace_back();
		if (!uid.PrimarySmtpAddress ||
		    uid.PrimarySmtpAddress->empty()) {
			msg.error("ErrorDelegateNoUser", "No user specified");
			continue;
		}
		const auto &addr = *uid.PrimarySmtpAddress;
		auto it = ct_find(delegate_list, addr);
		if (it == delegate_list.end()) {
			msg.error("ErrorDelegateNotFound", "Delegate not found");
			msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(addr);
			continue;
		}
		ctx.writeDelegateFlags(dir, addr, {}, true);
		delegate_list.erase(it);
		changed = true;
		msg.success();
		msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(addr);
	}

	if (!ctx.plugin().exmdb.write_delegates(dir.c_str(), 0, delegate_list))
		throw EWSError::InternalServerError(E3319);

	if (changed) {
		mlog(LV_INFO, "ews-audit: %s removed delegates from mailbox %s",
			znul(actor), znul(mailbox));
	}

	data.success();
	data.serialize(response);
}

/**
 * @brief      Process UpdateDelegate
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mUpdateDelegateRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:UpdateDelegateResponse");

	ctx.normalize(request.Mailbox);
	std::string dir = request.Mailbox.EmailAddress? ctx.get_maildir(*request.Mailbox.EmailAddress) : ctx.auth_info().maildir;
	if (dir != ctx.auth_info().maildir)
		throw EWSError::AccessDenied(E3315);

	std::vector<std::string> delegate_list;
	if (!ctx.plugin().exmdb.read_delegates(dir.c_str(), 0, &delegate_list))
		throw EWSError::InternalServerError(E3320);
	std::unordered_set<std::string> existing(delegate_list.begin(), delegate_list.end());

	auto actor = ctx.actor();
	auto mailbox = ctx.auth_info().username;
	bool changed = false;

	mGetDelegateResponse data;
	for (const auto &du : request.DelegateUsers) {
		auto &msg = data.ResponseMessages.emplace_back();
		if (!du.UserId.PrimarySmtpAddress ||
		    du.UserId.PrimarySmtpAddress->empty()) {
			msg.error("ErrorDelegateNoUser", "No user specified");
			continue;
		}
		const auto &addr = *du.UserId.PrimarySmtpAddress;
		if (!existing.contains(addr)) {
			msg.error("ErrorDelegateNotFound", "Delegate not found");
			msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(addr);
			continue;
		}
		if (du.DelegatePermissions)
			changed |= ctx.writeDelegatePermissions(dir, addr, *du.DelegatePermissions);
		if (du.ViewPrivateItems) {
			ctx.writeDelegateFlags(dir, addr, du.ViewPrivateItems, false);
			changed = true;
		}
		msg.success();
		msg.DelegateUser.UserId.PrimarySmtpAddress.emplace(addr);
	}

	if (changed) {
		mlog(LV_INFO, "ews-audit: %s updated delegates in mailbox %s",
			znul(actor), znul(mailbox));
	}
	data.success();
	data.serialize(response);
}

void process(mCreateFolderRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:CreateFolderResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mCreateItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:CreateItemResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mCreateAttachmentRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:CreateAttachmentResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mDeleteAttachmentRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:DeleteAttachmentResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mDeleteFolderRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:DeleteFolderResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mDeleteItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:DeleteItemResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mEmptyFolderRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:EmptyFolderResponse");
	execute(std::move(request), ctx).serialize(response);
}

static RESTRICTION *findfolder_res(void *arg, const sGetNameId &getId,
    const sGetEssdn &)
{
	auto &rq = *static_cast<const mFindFolderRequest *>(arg);
	return rq.Restriction ? rq.Restriction->build(getId) : nullptr;
}

/**
 * @brief      Process FindFolder
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mFindFolderRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:FindFolderResponse");

	sShape shape(request.FolderShape);
	uint8_t tableFlags = request.Traversal == Enum::Deep ? TABLE_FLAG_DEPTH :
	                     request.Traversal == Enum::SoftDeleted ? TABLE_FLAG_SOFTDELETES : 0;

	mFindFolderResponse data;
	data.ResponseMessages.reserve(request.ParentFolderIds.size());
	auto paging = request.IndexedPageFolderView ? &*request.IndexedPageFolderView :
	              request.FractionalPageFolderView ? &*request.FractionalPageFolderView :
	              static_cast<tBasePagingType *>(nullptr);
	folder_query q;
	q.restriction = findfolder_res;
	q.arg = &request;
	q.limit = paging && paging->MaxEntriesReturned ? *paging->MaxEntriesReturned : 0;

	for (const sFolderId &folderId : request.ParentFolderIds) try {
		q.parent = ctx.resolveFolder(folderId);
		mFindFolderResponseMessage msg;
		auto &root = msg.RootFolder.emplace();
		auto found = find_folders(ctx, q, shape, tableFlags, paging, &root);
		root.Folders = std::move(found.folders);
		root.IncludesLastItemInRange = found.last;
		root.TotalItemsInView = found.total;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

static RESTRICTION *finditem_res(void *arg, const sGetNameId &getId,
    const sGetEssdn &getEssdn)
{
	auto &a   = *static_cast<const finditem_arg *>(arg);
	auto res1 = a.request.Restriction ? a.request.Restriction->build(getId, getEssdn) : nullptr;
	auto res2 = a.paging ? a.paging->restriction(getId) : nullptr;
	return tRestriction::all(res1, res2);
}

static SORTORDER_SET *finditem_sort(void *arg, const sGetNameId &getId)
{
	auto &a = *static_cast<const finditem_arg *>(arg);
	if (a.request.SortOrder)
		return tFieldOrder::build(*a.request.SortOrder, getId);
	return nullptr;
}

/**
 * @brief      Process FindItem
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mFindItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:FindItemResponse");

	sShape shape(request.ItemShape);
	mFindItemResponse data;
	data.ResponseMessages.reserve(request.ParentFolderIds.size());
	// Specified as variant, so as long as at most one is given everything works as expected
	auto paging = request.IndexedPageItemView ? &*request.IndexedPageItemView :
	              request.FractionalPageItemView ? &*request.FractionalPageItemView :
	              request.CalendarView ? &*request.CalendarView :
	              request.ContactsView ? &*request.ContactsView :
	              static_cast<tBasePagingType *>(nullptr);
	finditem_arg arg{request, paging};
	find_query q;
	q.table_flags = request.Traversal == Enum::SoftDeleted ? TABLE_FLAG_SOFTDELETES :
	                request.Traversal == Enum::Associated ? TABLE_FLAG_ASSOCIATED :
	                request.Traversal == Enum::Shallow ? 0 : TABLE_FLAG_DEPTH;
	q.restriction = finditem_res;
	q.sort  = finditem_sort;
	q.arg   = &arg;
	q.limit = paging && paging->MaxEntriesReturned ? *paging->MaxEntriesReturned : 0;

	if (request.CalendarView) {
		auto &view = *request.CalendarView;
		q.calendar_view.emplace(0, std::numeric_limits<time_t>::max());
		if (view.StartDate)
			q.calendar_view->first = rop_util_nttime_to_unix(view.StartDate->toNT());
		if (view.EndDate)
			q.calendar_view->second = rop_util_nttime_to_unix(view.EndDate->toNT());
	}

	for (const sFolderId &folderId : request.ParentFolderIds) try {
		q.folder = ctx.resolveFolder(folderId);
		mFindItemResponseMessage msg;
		auto &root = msg.RootFolder.emplace();
		auto found = find_items(ctx, q, shape, paging, &root);
		root.Items = std::move(found.items);
		root.IncludesLastItemInRange = found.last;
		root.TotalItemsInView = found.total;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

/**
 * @brief      Process GetAppManifests
 *
 * Provides a stub that returns an empty Manifests node.
 *
 * @todo       This function lacks most of its functionality and is practically worthless.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetAppManifestsRequest&&, XMLElement *response, const EWSContext&)
{
	response->SetName("m:GetAppManifestsResponse");

	mGetAppManifestsResponse data;
	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetUnifiedGroupsSettings
 *
 * Outlook asks for this at startup and prompts for credentials again when
 * the request fails. Answer like Exchange SE, which reports all groups
 * features off.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetUnifiedGroupsSettingsRequest &&, XMLElement *response,
    const EWSContext &)
{
	response->SetName("m:GetUnifiedGroupsSettingsResponseMessage");
	mGetUnifiedGroupsSettingsResponse data;
	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetAppMarketplaceUrl
 *
 * Stub reporting the marketplace as unavailable, like Exchange does
 * when no marketplace is configured.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetAppMarketplaceUrlRequest &&, XMLElement *response, const EWSContext &)
{
	response->SetName("m:GetAppMarketplaceUrlResponse");

	mGetAppMarketplaceUrlResponse data;
	data.error("ErrorMarketplaceWebServicesUrlNotAvailable",
		"The app marketplace is not available.");
	data.serialize(response);
}

void process(mGetAttachmentRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetAttachmentResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * @brief      Process GetEvents
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetEventsRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetEventsResponse");

	mGetEventsResponse data;
	try {
		auto [events, more] = ctx.getEvents(request.SubscriptionId);
		mGetEventsResponseMessage& msg = data.ResponseMessages.emplace_back();
		tNotification& notification = msg.Notification.emplace();
		notification.SubscriptionId = std::move(request.SubscriptionId);
		notification.events = std::move(events);
		notification.MoreEvents = more;
		if (notification.events.empty())
			notification.events.emplace_back(aStatusEvent());
		msg.success();
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

void process(mGetFolderRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetFolderResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mGetInboxRulesRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetInboxRulesResponse");
	execute(std::move(request), ctx).serialize(response);
}

void process(mUpdateInboxRulesRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:UpdateInboxRulesResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * @brief      Process GetMailTipsRequest
 *
 * Provides the functionality of GetMailTips
 *
 * In its current state it does nothing more than echoing back the recipient list.
 *
 * @todo       This function lacks most of its functionality and is practically worthless.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetMailTipsRequest &&request, XMLElement *response, const EWSContext&)
{
	response->SetName("m:GetMailTipsResponse");

	mGetMailTipsResponse data;
	data.ResponseMessages.reserve(request.Recipients.size());

	for (auto &recipient : request.Recipients) {
		mMailTipsResponseMessageType& mailTipsResponseMessage = data.ResponseMessages.emplace_back();
		tMailTips& mailTips = mailTipsResponseMessage.MailTips.emplace();
		mailTips.RecipientAddress = std::move(recipient);
		mailTips.RecipientAddress.Name.emplace("");
		auto &oof = mailTips.OutOfOffice.emplace();
		oof.OofState = "Disabled";
		oof.OofReply.emplace(std::string{});
		mailTipsResponseMessage.success();
	}

	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetServerTimeZones
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetServerTimeZonesResponse execute(mGetServerTimeZonesRequest &&request, const EWSContext &)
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

void process(mGetServerTimeZonesRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetServerTimeZonesResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * @brief      Process GetRoomListsRequest
 */
void process(mGetRoomListsRequest&&, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetRoomListsResponse");

	auto user_domain = extract_domain(ctx.auth_info().username);
	if (user_domain.empty())
		throw DispatchError(E3090(ctx.auth_info().username));

	unsigned int user_domain_id = 0, org_id = 0;
	resolve_domain_ids(user_domain, user_domain_id, org_id);
	(void)user_domain_id;

	std::vector<unsigned int> domain_ids;
	if (!mysql_adaptor_get_org_domains(org_id, domain_ids))
		throw DispatchError(E3387);

	mGetRoomListsResponse data;
	std::vector<tRoomListEntry> lists;
	lists.reserve(domain_ids.size());

	for (unsigned int domain_id : domain_ids) {
		sql_domain info;
		if (!mysql_adaptor_get_domain_info(domain_id, info))
			throw DispatchError(E3388);
		if (!collect_rooms(domain_id))
			continue;
		lists.emplace_back(make_room_list_entry(info));
	}

	if (!lists.empty())
		data.RoomLists = std::move(lists);
	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetRoomsRequest
 */
void process(mGetRoomsRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetRoomsResponse");

	ctx.normalize(request.RoomList);
	if (!request.RoomList.EmailAddress)
		throw DispatchError(E3441("RoomList"));

	auto user_domain = extract_domain(ctx.auth_info().username);
	if (user_domain.empty())
		throw DispatchError(E3442(ctx.auth_info().username));
	unsigned int user_domain_id = 0, user_org_id = 0;
	resolve_domain_ids(user_domain, user_domain_id, user_org_id);

	auto target_domain = extract_domain(request.RoomList.EmailAddress->c_str());
	if (target_domain.empty())
		throw DispatchError(E3443(*request.RoomList.EmailAddress));
	unsigned int target_domain_id = 0, target_org_id = 0;
	resolve_domain_ids(target_domain, target_domain_id, target_org_id);

	if (user_org_id != target_org_id)
		throw EWSError::AccessDenied(E3018);

	std::vector<tRoomType> rooms;
	collect_rooms(target_domain_id, &rooms);

	mGetRoomsResponse data;
	data.Rooms = std::move(rooms);
	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetServiceConfigurationRequest
 *
 * Provides the functionality of GetServiceConfiguration
 *
 * Current implementation is basically a stub and only delivers static data;
 *
 * @todo       This function lacks most of its functionality.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetServiceConfigurationRequest&&, XMLElement *response, const EWSContext&)
{
	response->SetName("m:GetServiceConfigurationResponse");

	mGetServiceConfigurationResponse data;
	mGetServiceConfigurationResponseMessageType& msg = data.ResponseMessages.emplace_back();
	msg.MailTipsConfiguration.emplace();
	msg.success();

	data.success();
	data.serialize(response);
}

/**
 * @brief      Process GetUserAvailabilityRequest
 *
 * Resolves the request timezone and returns free/busy data for the selected
 * mailboxes. Any per-mailbox failures are reported through the response
 * messages instead of aborting the whole SOAP request.
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetUserAvailabilityResponse execute(mGetUserAvailabilityRequest &&request, const EWSContext &ctx)
{
	if (!request.FreeBusyViewOptions && !request.SuggestionsViewOptions)
		throw EWSError::InvalidFreeBusyViewType(E3013);
	if (!request.TimeZone && ctx.tz_context())
		request.TimeZone.emplace(*ctx.tz_context());

	mGetUserAvailabilityResponse data;
	data.FreeBusyResponseArray.emplace().reserve(request.MailboxDataArray.size());

	if (!request.TimeZone) {
		const auto err = EWSError::TimeZone(E3014);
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
		throw EWSError::InvalidMergedFreeBusyInterval(E3614);
	if (view_options.merged() && end - start > 62 * 86400)
		throw EWSError::TimeIntervalTooBig(E3615);

	for (const tMailboxData &MailboxData : request.MailboxDataArray) try {
		std::string maildir;
		try {
			maildir = ctx.get_maildir(MailboxData.Email);
		} catch (const EWSError &) {
			/* Not a local mailbox: report an empty view like Exchange */
			auto &fbr = data.FreeBusyResponseArray->emplace_back();
			fbr.FreeBusyView.emplace();
			fbr.ResponseMessage.emplace(EWSError::MailRecipientNotFound(E3499));
			continue;
		}
		/* No user means the owner, see get_freebusy() */
		tFreeBusyView fbv(maildir == ctx.auth_info().maildir ? nullptr :
			ctx.auth_info().username, maildir.c_str(),
			ctx.plugin().x500_org_name.c_str(), start, end,
			view_options);
		mFreeBusyResponse& fbr = data.FreeBusyResponseArray->emplace_back(std::move(fbv));
		if (fbr.FreeBusyView && fbr.FreeBusyView->CalendarEventArray) {
			for (auto &event : *fbr.FreeBusyView->CalendarEventArray) {
				event.StartTime.offset = timezone.offset(event.StartTime.time);
				event.EndTime.offset = timezone.offset(event.EndTime.time);
			}
		}
		fbr.ResponseMessage.emplace().success();
	} catch (const EWSError &err) {
		mFreeBusyResponse& fbr = data.FreeBusyResponseArray->emplace_back();
		if (err.type == "ErrorNoFreeBusyAccess")
			fbr.FreeBusyView.emplace();
		fbr.ResponseMessage.emplace(err);
	} catch (const std::exception &err) {
		mlog(LV_ERR, "[ews#%d] failed to resolve availability for %s: %s",
		    ctx.context_id(), MailboxData.Email.Address.c_str(), err.what());
		mFreeBusyResponse& fbr = data.FreeBusyResponseArray->emplace_back();
		fbr.ResponseMessage.emplace(EWSError::InternalServerError(err.what()));
	}

	return data;
}

void process(mGetUserAvailabilityRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetUserAvailabilityResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * @brief      Process GetDtreamingEventsRequest
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetStreamingEventsRequest &&request, XMLElement *response, EWSContext &ctx)
{
	response->SetName("m:GetStreamingEventsResponse");

	mGetStreamingEventsResponse data;
	mGetStreamingEventsResponseMessage& msg = data.ResponseMessages.emplace_back();

	ctx.enableEventStream(request.ConnectionTimeout);
	for (const tSubscriptionId &subscription : request.SubscriptionIds)
		if (!ctx.streamEvents(subscription))
			msg.ErrorSubscriptionIds.emplace_back(subscription);
	if (msg.ErrorSubscriptionIds.empty()) {
		msg.success();
		msg.ConnectionStatus = Enum::OK;
	} else {
		/*
		 * A faulted subscription (e.g. event backlog overflow, see
		 * EWSPlugin::event()) never becomes valid again on its own.
		 * The client must Subscribe anew and resync.
		 */
		msg.error("ErrorInvalidSubscription", "Subscription is invalid.");
		msg.ConnectionStatus = Enum::Closed;
	}

	data.serialize(response);
}

/**
 * @brief      Process CreateUserConfiguration
 *
 * Create a new FAI message to hold user configuration data.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mCreateUserConfigurationRequest &&request, XMLElement *response,
    const EWSContext &ctx)
{
	response->SetName("m:CreateUserConfigurationResponse");

	mCreateUserConfigurationResponse data;
	try {
		auto &exmdb = ctx.plugin().exmdb;
		const auto &reqName  = request.UserConfiguration.UserConfigurationName;
		const auto &folderId = reqName.FolderId;
		sFolderSpec folder;

		if (auto raw = std::get_if<tFolderId>(&folderId))
			folder = ctx.resolveFolder(*raw);
		else if (auto dist = std::get_if<tDistinguishedFolderId>(&folderId))
			folder = ctx.resolveFolder(*dist);
		else
			throw EWSError::InvalidFolderId(E3420);

		if (!folder.target)
			folder.target = ctx.auth_info().username;
		std::string dir = ctx.getDir(folder);
		if (!(ctx.permissions(dir, folder.folderId) & frightsCreate))
			throw EWSError::AccessDenied(E3434);

		uint64_t messageId, changeNumber;
		if (!exmdb.allocate_message_id(dir.c_str(),
		    folder.folderId, &messageId))
			throw EWSError::ItemSave(E3413);
		if (!exmdb.allocate_cn(dir.c_str(), &changeNumber))
			throw EWSError::ItemSave(E3414);

		bool isPublic = folder.location == folder.PUBLIC;
		uint32_t accountId = ctx.getAccountId(*folder.target, isPublic);
		XID xid{isPublic ?
			rop_util_make_domain_guid(accountId) :
			rop_util_make_user_guid(accountId),
			changeNumber};
		BINARY ckeyBin = ctx.serialize(xid);
		auto pclBin = ctx.mkPCL(xid);

		std::string configClass = "IPM.Configuration." + reqName.Name;
		std::vector<TAGGED_PROPVAL> props;
		props.emplace_back(PidTagMid, &messageId);
		props.emplace_back(PidTagChangeNumber, &changeNumber);
		props.emplace_back(PR_CHANGE_KEY, &ckeyBin);
		props.emplace_back(PR_PREDECESSOR_CHANGE_LIST, pclBin.get());
		props.emplace_back(PR_ASSOCIATED, deconst(&byte_value_one));
		props.emplace_back(PR_MESSAGE_CLASS, deconst(configClass.c_str()));
		props.emplace_back(PR_READ, deconst(&byte_value_one));
		auto modtime = rop_util_current_nttime();
		props.emplace_back(PR_LAST_MODIFICATION_TIME, &modtime);

		auto& userConfiguration = request.UserConfiguration;
		if (userConfiguration.XmlData) {
			auto bin = EWSContext::construct<BINARY>(BINARY{
			           static_cast<uint32_t>(userConfiguration.XmlData->size()),
			           {EWSContext::alloc<char>(userConfiguration.XmlData->size())}});
			memcpy(bin->pc, userConfiguration.XmlData->data(), bin->cb);
			props.emplace_back(PR_ROAMING_XMLSTREAM, bin);
		}
		if (userConfiguration.BinaryData) {
			auto bin = EWSContext::construct<BINARY>(BINARY{
			           static_cast<uint32_t>(userConfiguration.BinaryData->size()),
			           {EWSContext::alloc<char>(userConfiguration.BinaryData->size())}});
			memcpy(bin->pc, userConfiguration.BinaryData->data(), bin->cb);
			props.emplace_back(PR_ROAMING_BINARYSTREAM, bin);
		}

		MESSAGE_CONTENT content{};
		content.proplist.count = props.size();
		content.proplist.ppropval = props.data();

		ec_error_t err;
		uint64_t outmid = 0, outcn = 0;
		if (!exmdb.write_message(dir.c_str(), CP_ACP,
		    folder.folderId, &content, {}, &outmid,
		    &outcn, &err) || err != ecSuccess)
			throw EWSError::ItemSave(E3415);

		mCreateUserConfigurationResponseMessage msg;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.clear();
		data.ResponseMessages.emplace_back(err);
	}
	data.serialize(response);
}

/**
 * @brief      Process GetUserConfigurationRequest
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetUserConfigurationRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetUserConfigurationResponse");

	mGetUserConfigurationResponse data;
	try {
		auto &exmdb = ctx.plugin().exmdb;
		const auto &reqName = request.UserConfigurationName;
		const auto &folderId = reqName.FolderId;
		sFolderSpec folder;

		if (auto raw = std::get_if<tFolderId>(&folderId))
			folder = ctx.resolveFolder(*raw);
		else if (auto dist = std::get_if<tDistinguishedFolderId>(&folderId))
			folder = ctx.resolveFolder(*dist);
		else
			throw EWSError::InvalidFolderId(E3421);

		std::string dir = ctx.getDir(folder);
		if (!(ctx.permissions(dir, folder.folderId) & frightsVisible))
			throw EWSError::AccessDenied(E3435);

		std::string configClass = "IPM.Configuration." + reqName.Name;
		RESTRICTION_PROPERTY resProp{RELOP_EQ, PR_MESSAGE_CLASS,
			{PR_MESSAGE_CLASS, const_cast<char *>(configClass.c_str())}};
		RESTRICTION res{RES_PROPERTY, {&resProp}};

		uint32_t tableId = 0, rowCount = 0;
		const char *username = ctx.effectiveUser(folder);
		if (!exmdb.load_content_table(dir.c_str(), CP_UTF8, folder.folderId, username,
		    TABLE_FLAG_ASSOCIATED, &res, nullptr, &tableId, &rowCount))
			throw EWSError::ItemPropertyRequestFailed(E3438);
		auto unloadTable = HX::make_scope_exit([&, tableId]{exmdb.unload_table(dir.c_str(), tableId);});
		if (rowCount == 0)
			throw EWSError::ItemNotFound(E3392);

		static constexpr proptag_t midTag = PidTagMid;
		TARRAY_SET rows;
		if (!exmdb.query_table(dir.c_str(), username, CP_UTF8, tableId,
		    {&midTag, 1}, 0, 1, &rows))
			throw EWSError::InternalServerError(E3608);
		if (rows.count == 0 || rows.pparray[0] == nullptr)
			throw EWSError::ItemNotFound(E3393);
		auto mid = rows.pparray[0]->get<const uint64_t>(PidTagMid);
		if (mid == nullptr)
			throw EWSError::ItemNotFound(E3394);

		static constexpr proptag_t propTags[] = {
			PR_ENTRYID, PR_CHANGE_KEY, PR_ROAMING_XMLSTREAM, PR_ROAMING_BINARYSTREAM,
		};
		const PROPTAG_ARRAY props = {std::size(propTags), deconst(propTags)};
		TPROPVAL_ARRAY propvals = ctx.getItemProps(dir, *mid, props);

		mGetUserConfigurationResponseMessage& msg = data.ResponseMessages.emplace_back();
		msg.UserConfiguration.emplace(reqName);
		auto &config = *msg.UserConfiguration;

		auto propType = request.UserConfigurationProperties;
		bool includeAll = propType == Enum::All;

		if (includeAll || propType == Enum::Id) {
			if (const auto *entryId = propvals.get<const BINARY>(PR_ENTRYID))
				config.ItemId.emplace(sBase64Binary(entryId), tBaseItemId::ID_ITEM);
			else
				throw EWSError::ItemPropertyRequestFailed(E3024);
			if (const auto *changeKey = propvals.get<const BINARY>(PR_CHANGE_KEY))
				config.ItemId->ChangeKey.emplace(sBase64Binary(changeKey));
		}

		// Dictionary support (PR_ROAMING_DICTIONARY) is not implemented yet
		if (includeAll || propType == Enum::XmlData) {
			if (const auto *xmlData = propvals.get<const BINARY>(PR_ROAMING_XMLSTREAM))
				config.XmlData.emplace(xmlData);
		}
		if (includeAll || propType == Enum::BinaryData) {
			if (const auto *binData = propvals.get<const BINARY>(PR_ROAMING_BINARYSTREAM))
				config.BinaryData.emplace(binData);
		}

		msg.success();
	} catch (const EWSError &err) {
		data.ResponseMessages.clear();
		data.ResponseMessages.emplace_back(err);
	}
	data.serialize(response);
}

/**
 * @brief      Process UpdateUserConfiguration
 *
 * Update XmlData and/or BinaryData properties on an existing
 * user configuration object (FAI message).
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mUpdateUserConfigurationRequest &&request, XMLElement *response,
    const EWSContext &ctx)
{
	response->SetName("m:UpdateUserConfigurationResponse");

	mUpdateUserConfigurationResponse data;
	try {
		auto &exmdb = ctx.plugin().exmdb;
		const auto &reqName  = request.UserConfiguration.UserConfigurationName;
		const auto &folderId = reqName.FolderId;
		sFolderSpec folder;

		if (auto raw = std::get_if<tFolderId>(&folderId))
			folder = ctx.resolveFolder(*raw);
		else if (auto dist = std::get_if<tDistinguishedFolderId>(&folderId))
			folder = ctx.resolveFolder(*dist);
		else
			throw EWSError::InvalidFolderId(E3422);

		std::string dir = ctx.getDir(folder);
		if (!(ctx.permissions(dir, folder.folderId) & frightsEditAny))
			throw EWSError::AccessDenied(E3436);

		std::string configClass = "IPM.Configuration." + reqName.Name;
		const RESTRICTION_PROPERTY resProp =
			{RELOP_EQ, PR_MESSAGE_CLASS,
			 {PR_MESSAGE_CLASS, deconst(configClass.c_str())}};
		const RESTRICTION res = {RES_PROPERTY, {deconst(&resProp)}};

		uint32_t tableId = 0, rowCount = 0;
		const char *username = ctx.effectiveUser(folder);
		if (!exmdb.load_content_table(dir.c_str(), CP_UTF8,
		    folder.folderId, username, TABLE_FLAG_ASSOCIATED,
		    &res, nullptr, &tableId, &rowCount))
			throw EWSError::ItemPropertyRequestFailed(E3439);
		auto unloadTable = HX::make_scope_exit([&] { exmdb.unload_table(dir.c_str(), tableId); });
		if (rowCount == 0)
			throw EWSError::ItemNotFound(E3395);

		static constexpr proptag_t rowTags[] = {PidTagMid, PR_ENTRYID};
		TARRAY_SET rows;
		if (!exmdb.query_table(dir.c_str(), username, CP_UTF8,
		    tableId, {rowTags, std::size(rowTags)}, 0, 1, &rows))
			throw EWSError::ItemNotFound(E3396);
		if (rows.count == 0 || rows.pparray[0] == nullptr)
			throw EWSError::ItemNotFound(E3397);
		auto mid = rows.pparray[0]->get<const uint64_t>(PidTagMid);
		if (mid == nullptr)
			throw EWSError::ItemNotFound(E3398);
		auto entryId = rows.pparray[0]->find(PR_ENTRYID);
		if (entryId == nullptr)
			throw EWSError::ItemNotFound(E3613);

		sShape shape;
		auto& userConfiguration = request.UserConfiguration;
		if (userConfiguration.XmlData) {
			auto bin = EWSContext::construct<BINARY>(BINARY{
			           static_cast<uint32_t>(userConfiguration.XmlData->size()),
			           {EWSContext::alloc<char>(userConfiguration.XmlData->size())}});
			memcpy(bin->pc, userConfiguration.XmlData->data(), bin->cb);
			shape.write(TAGGED_PROPVAL{PR_ROAMING_XMLSTREAM, bin});
		}
		if (userConfiguration.BinaryData) {
			auto bin = EWSContext::construct<BINARY>(BINARY{
			           static_cast<uint32_t>(userConfiguration.BinaryData->size()),
			           {EWSContext::alloc<char>(userConfiguration.BinaryData->size())}});
			memcpy(bin->pc, userConfiguration.BinaryData->data(), bin->cb);
			shape.write(TAGGED_PROPVAL{PR_ROAMING_BINARYSTREAM, bin});
		}

		if (userConfiguration.XmlData || userConfiguration.BinaryData) {
			ctx.updated(dir, sMessageEntryId(*entryId), shape);
			const TPROPVAL_ARRAY propArray = shape.write();
			PROBLEM_ARRAY problems;
			if (!exmdb.set_message_properties(dir.c_str(),
			    username, CP_ACP, *mid, &propArray, &problems))
				throw EWSError::ItemSave(E3416);
		}

		mUpdateUserConfigurationResponseMessage msg;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.clear();
		data.ResponseMessages.emplace_back(err);
	}
	data.serialize(response);
}

/**
 * @brief      Process DeleteUserConfigurationRequest
 *
 * Delete a user configuration object (FAI message) from a folder.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mDeleteUserConfigurationRequest &&request,
    XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:DeleteUserConfigurationResponse");

	mDeleteUserConfigurationResponse data;
	try {
		auto &exmdb = ctx.plugin().exmdb;
		const auto &reqName  = request.UserConfigurationName;
		const auto &folderId = reqName.FolderId;
		sFolderSpec folder;

		if (auto raw = std::get_if<tFolderId>(&folderId))
			folder = ctx.resolveFolder(*raw);
		else if (auto dist = std::get_if<tDistinguishedFolderId>(&folderId))
			folder = ctx.resolveFolder(*dist);
		else
			throw EWSError::InvalidFolderId(E3423);

		std::string dir = ctx.getDir(folder);
		if (!(ctx.permissions(dir, folder.folderId) & frightsDeleteAny))
			throw EWSError::AccessDenied(E3437);

		std::string configClass = "IPM.Configuration." + reqName.Name;
		const RESTRICTION_PROPERTY resProp =
			{RELOP_EQ, PR_MESSAGE_CLASS,
			 {PR_MESSAGE_CLASS, deconst(configClass.c_str())}};
		const RESTRICTION res = {RES_PROPERTY, {deconst(&resProp)}};

		uint32_t tableId = 0, rowCount = 0;
		const char *username = ctx.effectiveUser(folder);
		if (!exmdb.load_content_table(dir.c_str(), CP_UTF8,
		    folder.folderId, username, TABLE_FLAG_ASSOCIATED,
		    &res, nullptr, &tableId, &rowCount))
			throw EWSError::ItemPropertyRequestFailed(E3440);
		auto unloadTable = HX::make_scope_exit([&] { exmdb.unload_table(dir.c_str(), tableId); });
		if (rowCount == 0)
			throw EWSError::ItemNotFound(E3399);

		static constexpr proptag_t midTag = PidTagMid;
		TARRAY_SET rows;
		if (!exmdb.query_table(dir.c_str(), username, CP_UTF8,
		    tableId, {&midTag, 1}, 0, 1, &rows))
			throw EWSError::ItemNotFound(E3400);
		if (rows.count == 0 || rows.pparray[0] == nullptr)
			throw EWSError::ItemNotFound(E3401);
		auto mid = rows.pparray[0]->get<const uint64_t>(PidTagMid);
		if (mid == nullptr)
			throw EWSError::ItemNotFound(E3402);

		eid_t eid = *mid;
		BOOL partial;
		if (!exmdb.delete_messages(dir.c_str(), CP_ACP,
		    username, folder.folderId, {&eid, 1}, TRUE,
		    &partial) || partial)
			throw EWSError::CannotDeleteObject(E3447);

		mDeleteUserConfigurationResponseMessage msg;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.clear();
		data.ResponseMessages.emplace_back(err);
	}
	data.serialize(response);
}

/**
 * @brief      Process GetUserOofSettingsRequest
 *
 * Provides the functionality of GetUserOofSettingsRequest
 *
 * @todo       Check if error handling can be improved
 *             (using the response message instead of SOAP faults)
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mGetUserOofSettingsResponse execute(mGetUserOofSettingsRequest &&request, const EWSContext &ctx)
{
	ctx.normalize(request.Mailbox);
	if (strcasecmp(request.Mailbox.Address.c_str(), ctx.auth_info().username)) {
		mGetUserOofSettingsResponse data;
		data.ResponseMessage = mResponseMessageType(EWSError::AccessDenied(E3011));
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
	if (!ctx.plugin().exmdb.autoreply_getprop(maildir.c_str(), CP_UTF8,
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

void process(mGetUserOofSettingsRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetUserOofSettingsResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * Load the organizational photo of a mailbox
 *
 * @ctx: Request context
 * @dir: Store directory
 *
 * Returns the photo data, or nullopt if the store has none.
 */
std::optional<std::string> load_user_photo(const EWSContext &ctx, const std::string &dir)
{
	PROPERTY_NAME photo = {MNID_STRING, PSETID_Gromox, 0, deconst("photo")};
	PROPNAME_ARRAY propNames{1, &photo};
	PROPID_ARRAY propIds = ctx.getNamedPropIds(dir, propNames);
	if (propIds.size() != 1)
		throw std::runtime_error("failed to get photo property id");
	const proptag_t tag = PROP_TAG(PT_BINARY, propIds[0]);
	TPROPVAL_ARRAY props;
	if (!ctx.plugin().exmdb.get_store_properties(dir.c_str(),
	    CP_ACP, {&tag, 1}, &props))
		throw std::runtime_error("failed to get some store property");
	auto photodata = props.get<const BINARY>(tag);
	if (photodata == nullptr || photodata->cb == 0)
		return std::nullopt;
	return std::string(*photodata);
}

/**
 * @brief      Process GetUserAvailabilityRequest
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mGetUserPhotoRequest &&request, XMLElement *response, EWSContext &ctx)
{
	response->SetName("m:GetUserPhotoResponse");

	mGetUserPhotoResponse data;
	std::optional<std::string> orgphoto;
	const BINARY *photodata = nullptr;

	try {
		std::string dir = ctx.get_maildir(request.Email);
		orgphoto = load_user_photo(ctx, dir);
	} catch (const std::exception &err) {
		mlog(LV_WARN, "[ews#%d] Failed to load organizational user photo: %s", ctx.context_id(), err.what());
	}

	if (!orgphoto) {
		/*
		 * Not a local mailbox user (or one without an org photo set) -
		 * fall back to the requesting user's own saved contact for this
		 * address, if any (see EWSContext::findContactPhoto).
		 */
		try {
			std::string ownDir = ctx.get_maildir(ctx.auth_info().username);
			photodata = ctx.findContactPhoto(ownDir, request.Email);
		} catch (const std::exception &err) {
			mlog(LV_WARN, "[ews#%d] Failed to load contact photo: %s", ctx.context_id(), err.what());
		}
	}

	if (orgphoto)
		data.PictureData = sBase64Binary(std::move(*orgphoto));
	else if (photodata && photodata->cb)
		data.PictureData = photodata;
	else
		ctx.code(http_status::not_found);
	data.success();
	data.serialize(response);
}

/**
 * @brief      Process CopyFolder or MoveFolder
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
sMoveCopyFolderResponse execute(const mBaseMoveCopyFolder &request, const EWSContext &ctx)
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
			throw EWSError::AccessDenied(E3167);
		sFolderSpec folder = ctx.resolveFolder(folderId);
		if (folder.location != dstFolder.location)
			/* Attempt to move to a different store */
			throw EWSError::CrossMailboxMoveCopy(E3168);
		folder.folderId = ctx.moveCopyFolder(dir, folder, dstFolder.folderId, accountId, request.copy);
		auto& msg = std::visit([&](auto& d) -> mFolderInfoResponseMessage&
			                    {return static_cast<mFolderInfoResponseMessage&>(d.ResponseMessages.emplace_back());}, data);
		msg.Folders.emplace_back(ctx.loadFolder(dir, folder.folderId, shape));
		msg.success();
	} catch (const EWSError &err) {
		std::visit([&](auto& d){d.ResponseMessages.emplace_back(err);}, data);
	}

	return data;
}

void process(const mBaseMoveCopyFolder &request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName(request.copy ? "m:CopyFolderResponse" : "m:MoveFolderResponse");
	std::visit([&](auto &&d) { d.serialize(response); }, execute(request, ctx));
}

/**
 * @brief      Process CopyItem or MoveItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
sMoveCopyItemResponse execute(const mBaseMoveCopyItem &request, const EWSContext &ctx)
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
			throw EWSError::AccessDenied(E3184);
		if (id.isOccurrence())
			throw EWSError::CalendarCannotMoveOrCopyOccurrence(E3480);
		ctx.assertIdType(itemId.type, tItemId::ID_ITEM);
		sMessageEntryId meid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec sourceFolder = ctx.resolveFolder(meid);
		if (sourceFolder.target != dstFolder.target)
			throw EWSError::CrossMailboxMoveCopy(E3186);
		ctx.validate(dir, meid);
		auto rights = ctx.permissions(dir, sourceFolder.folderId);
		if (!(rights & frightsReadAny))
			throw EWSError::AccessDenied(E3185);
		ctx.assertCanReadPrivate(dir, sourceFolder, rights, meid.messageId());
		uint64_t newItemId = ctx.moveCopyItem(dir, meid, dstFolder.folderId, request.copy);
		auto& msg = std::visit([&](auto& d) -> mItemInfoResponseMessage&
			                   {return static_cast<mItemInfoResponseMessage&>(d.ResponseMessages.emplace_back());}, data);
		if (request.ReturnNewItemIds.value_or(true))
			msg.Items.emplace_back(ctx.loadItem(dir, dstFolder.folderId, newItemId, shape));
		msg.success();
	} catch (const EWSError &err) {
		std::visit([&](auto& d){d.ResponseMessages.emplace_back(err);}, data);
	}

	return data;
}

void process(const mBaseMoveCopyItem &request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName(request.copy ? "m:CopyItemResponse" : "m:MoveItemResponse");
	std::visit([&](auto &&d) { d.serialize(response); }, execute(request, ctx));
}

/**
 * @brief      Process MarkAsJunk
 *
 * Moves item(s) to or from the Junk Email folder (IsJunk selects the
 * direction, MoveItem gates whether anything is actually moved).
 *
 * The blocked/safe sender list update that real Exchange performs as
 * part of this operation is not implemented - gromox currently has no
 * data model for such a list, so this only covers the move semantics.
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mMarkAsJunkRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:MarkAsJunkResponse");

	mMarkAsJunkResponse data;
	data.ResponseMessages.reserve(request.ItemIds.size());

	for (const auto &id : request.ItemIds) try {
		tItemId itemId = id.itemId();
		if (id.isOccurrence())
			throw EWSError::InvalidId(E3481);
		ctx.assertIdType(itemId.type, tItemId::ID_ITEM);
		sMessageEntryId meid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec sourceFolder = ctx.resolveFolder(meid);
		std::string dir = ctx.getDir(sourceFolder);
		ctx.validate(dir, meid);
		auto rights = ctx.permissions(dir, sourceFolder.folderId);
		if (!(rights & frightsReadAny))
			throw EWSError::AccessDenied(E3472);
		ctx.assertCanReadPrivate(dir, sourceFolder, rights, meid.messageId());

		auto &msg = data.ResponseMessages.emplace_back();
		if (request.MoveItem) {
			sFolderSpec dstFolder = ctx.resolveFolder(tDistinguishedFolderId(
				request.IsJunk ? Enum::junkemail : Enum::inbox));
			dstFolder.target = sourceFolder.target;
			dstFolder.normalize();
			std::string dstDir = ctx.getDir(dstFolder);
			if (!(ctx.permissions(dstDir, dstFolder.folderId) & frightsCreate))
				throw EWSError::AccessDenied(E3473);
			uint64_t newItemId = ctx.moveCopyItem(dir, meid, dstFolder.folderId, false);
			sShape idShape{tItemResponseShape()};
			sItem movedItem = ctx.loadItem(dstDir, dstFolder.folderId, newItemId, idShape);
			msg.MovedItemId = std::visit([](auto &&i) STATIC_IN_CXX23 -> std::optional<tItemId> { return i.ItemId; }, movedItem);
		}
		msg.success();
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

/**
 * @brief      Process SetUserOofSettingsRequest
 *
 * Provides functionality of SetUserOofSettingsRequest
 *
 * @todo       Check if error handling can be improved
 *             (using the response message instead of SOAP faults)
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mSetUserOofSettingsResponse execute(mSetUserOofSettingsRequest &&request, const EWSContext &ctx)
{
	ctx.normalize(request.Mailbox);
	if (strcasecmp(request.Mailbox.Address.c_str(), ctx.auth_info().username)) {
		mSetUserOofSettingsResponse data;
		data.ResponseMessage = mResponseMessageType(EWSError::AccessDenied(E3012));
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
	 * "Automatic reply: <subject>". Drop one a non-EWS client stored.
	 */
	pvs.emplace_back(PR_EC_OUTOFOFFICE_SUBJECT, deconst(""));
	pvs.emplace_back(PR_EC_EXTERNAL_SUBJECT, deconst(""));
	TPROPVAL_ARRAY vals = {static_cast<uint16_t>(pvs.size()), pvs.data()};
	PROBLEM_ARRAY problems{};
	if (!ctx.plugin().exmdb.autoreply_setprop(maildir.c_str(), CP_UTF8,
	    &vals, &problems))
		throw DispatchError(E3012);

	mSetUserOofSettingsResponse data;
	data.ResponseMessage.success();
	return data;
}

void process(mSetUserOofSettingsRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:SetUserOofSettingsResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * @brief      Process SyncFolderHierachy
 *
 * Return folder updates and hierarchy sync information
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mSyncFolderHierarchyRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:SyncFolderHierarchyResponse");

	auto& exmdb = ctx.plugin().exmdb;
	if (!request.SyncFolderId)
		request.SyncFolderId.emplace(tDistinguishedFolderId(Enum::msgfolderroot));

	sSyncState syncState;
	if (request.SyncState && !request.SyncState->empty())
		syncState.init(*request.SyncState);
	syncState.convert();

	sFolderSpec folder = ctx.resolveFolder(request.SyncFolderId->FolderId);
	if (!folder.target)
		folder.target = ctx.auth_info().username;
	std::string dir = ctx.getDir(folder.normalize());

	mSyncFolderHierarchyResponse data;
	if (!(ctx.permissions(dir, folder.folderId) & frightsVisible)) {
		data.ResponseMessages.emplace_back(EWSError::AccessDenied(E3137));
		data.serialize(response);
		return;
	}

	FOLDER_CHANGES changes;
	uint64_t lastCn;
	EID_ARRAY given_fids, deleted_fids;
	if (!exmdb.get_hierarchy_sync(dir.c_str(), folder.folderId, ctx.effectiveUser(folder),
	                             &syncState.given, &syncState.seen, &changes, &lastCn, &given_fids, &deleted_fids))
		throw DispatchError(E3030);

	sShape shape(request.FolderShape);

	mSyncFolderHierarchyResponseMessage& msg = data.ResponseMessages.emplace_back();
	auto& msgChanges = msg.Changes.emplace();
	msgChanges.reserve(changes.size() + deleted_fids.size());
	for (const auto &folderProps : changes) {
		auto folderId = folderProps.get<uint64_t>(PidTagFolderId);
		if (!folderId)
			continue;
		folder.folderId = *folderId;
		if (!(ctx.permissions(dir, folder.folderId) & frightsVisible))
			continue;
		auto folderData = ctx.loadFolder(dir, folder.folderId, shape);
		if (syncState.given.contains(*folderId))
			msgChanges.emplace_back(tSyncFolderHierarchyUpdate(std::move(folderData)));
		else
			msgChanges.emplace_back(tSyncFolderHierarchyCreate(std::move(folderData)));
	}
	for (auto fid : deleted_fids)
		msgChanges.emplace_back(tSyncFolderHierarchyDelete(ctx.getFolderEntryId(dir, fid)));

	syncState.update(given_fids, deleted_fids, lastCn);
	msg.SyncState = syncState.serialize();
	msg.IncludesLastFolderInRange = true;
	msg.success();

	data.serialize(response);
}

/**
 * Process SyncFolderItems
 *
 * @request:   Request data
 * @response:  XMLElement to store response in
 * @ctx:       Request context
 */
void process(mSyncFolderItemsRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:SyncFolderItemsResponse");

	sFolderSpec folder = ctx.resolveFolder(request.SyncFolderId.FolderId);

	sSyncState syncState;
	if (request.SyncState && !request.SyncState->empty())
		syncState.init(*request.SyncState);
	syncState.convert();

	mSyncFolderItemsResponse data;
	sShape shape(request.ItemShape);
	sync_extra soap;
	soap.fai = request.SyncScope && *request.SyncScope == Enum::NormalAndAssociatedItems;
	try {
		auto page = sync_items(ctx, folder, syncState, nullptr, nullptr,
		            request.MaxChangesReturned, shape, &soap);
		mSyncFolderItemsResponseMessage msg;
		msg.Changes.reserve(page.deleted.size() + page.changed.size() + page.read.size());
		for (const auto &eid : page.deleted)
			msg.Changes.emplace_back(tSyncFolderItemsDelete(eid.serialize()));
		for (size_t i = 0; i < page.changed.size(); ++i)
			if (soap.updated[i])
				msg.Changes.emplace_back(tSyncFolderItemsUpdate{{{}, std::move(page.changed[i])}});
			else
				msg.Changes.emplace_back(tSyncFolderItemsCreate{{{}, std::move(page.changed[i])}});
		for (const auto &[eid, read] : page.read)
			msg.Changes.emplace_back(tSyncFolderItemsReadFlag{{}, tItemId(eid.serialize()), read});
		msg.SyncState = syncState.serialize();
		msg.IncludesLastItemInRange = page.last;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		/* Other errors of the preparation make a SOAP fault */
		if (!soap.reported)
			throw;
		data.ResponseMessages.emplace_back(err);
	}
	data.serialize(response);
}

void process(mGetItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetItemResponse");
	execute(std::move(request), ctx).serialize(response);
}

/**
 * @brief      Process ResolveNames
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 *
 * @todo consider attributes
 * @todo support contacts
 */
void process(mResolveNamesRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:ResolveNamesResponse");

	mResolveNamesResponse data;

	const char *unres = strchr(request.UnresolvedEntry.c_str(), ':'); /* CONST-STRCHR-MARKER */
	unres = unres ? unres + 1 : request.UnresolvedEntry.c_str();
	request.UnresolvedEntry = gx_utf8_to_punycode(unres);

	/* Try partial matching via address book tree first */
	const char *user = znul(ctx.auth_info().username);
	const char *at = strchr(user, '@');
	std::string domain = at ? at + 1 : user;

	std::vector<ab_tree::minid> results;
	uint32_t domId = ctx.getAccountId(domain, true);
	auto base = ab_tree::AB.get(-static_cast<int32_t>(domId));
	if (base)
		ab_tree::resolvename(*base, request.UnresolvedEntry.c_str(), results);
	if (base && results.size() > 0) {
		auto &msg = data.ResponseMessages.emplace_back();
		auto &resolutionSet = msg.ResolutionSet.emplace();
		for (auto mid : results) {
			ab_tree::ab_node node(base.get(), mid);
			auto email = node.user_info(ab_tree::userinfo::mail_address);
			if (email == nullptr || *email == '\0')
				continue;
			auto &resol = resolutionSet.Resolution.emplace_back();
			resol.Mailbox.EmailAddress = email;
			resol.Mailbox.Name = node.displayname();
			resol.Mailbox.RoutingType = "SMTP";
			resol.Mailbox.MailboxType = Enum::Mailbox;
			TPROPVAL_ARRAY userProps{};
			if (mysql_adaptor_get_user_properties(email, userProps) &&
			    userProps.count != 0) {
				resol.Contact.emplace(sShape(userProps));
				tpropval_array_free_internal(&userProps);
			}
		}
		if (resolutionSet.Resolution.empty()) {
			/*
			 * All ab_tree results lacked SMTP addresses, fall
			 * through to exact match.
			 */
			data.ResponseMessages.pop_back();
		} else {
			resolutionSet.TotalItemsInView = resolutionSet.Resolution.size();
			resolutionSet.IncludesLastItemInRange = true;
			if (resolutionSet.Resolution.size() > 1)
				msg.warning("ErrorNameResolutionMultipleResults",
					"Multiple results were found.");
			else
				msg.success();
			data.serialize(response);
			return;
		}
	}

	/* Fall back to exact match */
	TPROPVAL_ARRAY userProps{};
	if (!mysql_adaptor_get_user_properties(request.UnresolvedEntry.c_str(), userProps))
		throw DispatchError(E3067);
	if (!userProps.count) {
		data.ResponseMessages.emplace_back(EWSError::NameResolutionNoResults(E3259));
		data.serialize(response);
		return;
	}
	TAGGED_PROPVAL* displayName = userProps.find(PR_DISPLAY_NAME);

	mResolveNamesResponseMessage& msg = data.ResponseMessages.emplace_back();
	auto& resolutionSet = msg.ResolutionSet.emplace();
	tResolution& resol = resolutionSet.Resolution.emplace_back();
	resol.Mailbox.Name = displayName ? static_cast<const char *>(displayName->pvalue) : request.UnresolvedEntry;
	resol.Mailbox.EmailAddress = request.UnresolvedEntry;
	resol.Mailbox.RoutingType = "SMTP";
	resol.Mailbox.MailboxType = Enum::Mailbox;

	tContact& cnt = resol.Contact.emplace(sShape(userProps));
	tpropval_array_free_internal(&userProps);

	resolutionSet.TotalItemsInView = resolutionSet.Resolution.size();
	resolutionSet.IncludesLastItemInRange = true;

	std::vector<std::string> aliases;
	if (!mysql_adaptor_get_user_aliases(request.UnresolvedEntry.c_str(), aliases))
		throw DispatchError(E3068);
	if (aliases.size() > 0) {
		aliases.resize(std::min(aliases.size(), static_cast<size_t>(3)));
		cnt.EmailAddresses.emplace().reserve(aliases.size());
		uint8_t index = 0;
		for (auto &alias : aliases)
			cnt.EmailAddresses->emplace_back(tEmailAddressDictionaryEntry(std::move(alias),
			                                                              Enum::EmailAddressKeyType(index++)));
	}

	msg.success();

	data.serialize(response);
}

/**
 * @brief      Process ExpandDL
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mExpandDLRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:ExpandDLResponse");

	mExpandDLResponse data;
	mExpandDLResponseMessage &msg = data.ResponseMessages.emplace_back();

	ctx.normalize(request.Mailbox);
	if (!request.Mailbox.EmailAddress.has_value() ||
	    request.Mailbox.EmailAddress->empty()) {
		msg = mExpandDLResponseMessage(EWSError::NameResolutionNoResults(E3310));
		data.serialize(response);
		return;
	}

	const auto &address = *request.Mailbox.EmailAddress;
	std::vector<std::string> member_list;
	int result = 0;
	if (!mysql_adaptor_get_mlist_memb(address.c_str(), address.c_str(),
	    &result, member_list) || result != 0) {
		msg = mExpandDLResponseMessage(EWSError::NameResolutionNoResults(E3311));
		data.serialize(response);
		return;
	}

	auto &dlexp = msg.DLExpansion.emplace();
	auto domain = extract_domain(ctx.auth_info().username);
	uint32_t domId = 0;
	ab_tree::ab::const_base_ref base;
	if (!domain.empty()) {
		domId = ctx.getAccountId(domain, true);
		base  = ab_tree::AB.get(-static_cast<int32_t>(domId));
	}

	for (const auto &member : member_list) {
		auto &mbx = dlexp.Mailbox.emplace_back();
		mbx.EmailAddress = member;
		mbx.RoutingType  = "SMTP";

		unsigned int user_id = 0, domain_id = 0;
		enum display_type dt = DT_MAILUSER;
		if (base && mysql_adaptor_get_user_ids(member.c_str(),
		    &user_id, &domain_id, &dt)) {
			ab_tree::minid mid(ab_tree::minid::address, user_id);
			ab_tree::ab_node node(base, mid);
			if (node.valid()) {
				mbx.Name = node.displayname();
				mbx.MailboxType = node.type() == ab_tree::abnode_type::mlist ?
				                  Enum::MailboxTypeType(Enum::PublicDL) :
				                  Enum::MailboxTypeType(Enum::Mailbox);
				continue;
			}
		}
		mbx.Name = member;
		mbx.MailboxType = dt == DT_DISTLIST ?
		                  Enum::MailboxTypeType(Enum::PublicDL) :
		                  Enum::MailboxTypeType(Enum::Mailbox);
	}

	dlexp.TotalItemsInView = dlexp.Mailbox.size();
	dlexp.IncludesLastItemInRange = true;
	msg.success();
	data.serialize(response);
}

/**
 * @brief      Process SendItem
 *
 * @param      request   Request data
 * @param      ctx       Request context
 *
 * @return     Response data
 */
mSendItemResponse execute(mSendItemRequest &&request, const EWSContext &ctx)
{
	mSendItemResponse data;

	// Specified as explicit error in the documentation
	if (!request.SaveItemToFolder && request.SavedItemFolderId) {
		data.ResponseMessages.emplace_back(EWSError::InvalidSendItemSaveSettings(E3140));
		return data;
	}
	sFolderSpec saveFolder = request.SavedItemFolderId ?
		ctx.resolveFolder(request.SavedItemFolderId->FolderId) :
		sFolderSpec(tDistinguishedFolderId(Enum::sentitems));
	if (request.SavedItemFolderId && !(ctx.permissions(ctx.getDir(saveFolder), saveFolder.folderId) & frightsCreate)) {
		data.ResponseMessages.emplace_back(EWSError::AccessDenied(E3141));
		return data;
	}

	data.ResponseMessages.reserve(request.ItemIds.size());
	for (const auto &id: request.ItemIds) try {
		tItemId itemId = id.itemId();
		if (id.isOccurrence())
			throw EWSError::InvalidId(E3482);
		ctx.assertIdType(itemId.type, tItemId::ID_ITEM);
		sMessageEntryId meid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec folder = ctx.resolveFolder(meid);
		std::string dir = ctx.getDir(folder);
		auto rights = ctx.permissions(dir, folder.folderId);
		if (!(rights & frightsReadAny))
			throw EWSError::AccessDenied(E3142);
		ctx.assertCanReadPrivate(dir, folder, rights, meid.messageId());

		MESSAGE_CONTENT *rdcontent = nullptr;
		if (!ctx.plugin().exmdb.read_message(dir.c_str(),
		    ctx.effectiveUser(folder), CP_ACP, meid.messageId(),
		    &rdcontent) || rdcontent == nullptr)
			throw EWSError::ItemNotFound(E3403);
		/* read_message memory is ndr_stack backed, so dup() before editing */
		message_content_ptr content(rdcontent->dup());
		if (content == nullptr)
			throw EWSError::NotEnoughMemory(E3532);
		ctx.stampSubmitIdentity(dir, *content);
		ctx.validate_sendas_perms(*content);
		uint64_t saveFid = 0;
		if (request.SavedItemFolderId) {
			if (saveFolder.target != folder.target)
				throw EWSError::CrossMailboxMoveCopy(E3496);
			saveFid = saveFolder.folderId;
		} else if (folder.location == sFolderSpec::PRIVATE) {
			saveFid = eid_t(1, PRIVATE_FID_SENT_ITEMS);
		}
		ctx.send(dir, meid.messageId().gcv(), *content);

		/* Exchange moves the sent item to the save folder or drops it */
		auto username = ctx.effectiveUser(folder);
		if (!request.SaveItemToFolder) {
			auto eid = meid.messageId();
			BOOL partial = false;
			if (!ctx.plugin().exmdb.delete_messages(dir.c_str(),
			    CP_ACP, username, folder.folderId, {&eid, 1}, false,
			    &partial) || partial)
				throw EWSError::CannotDeleteObject(E3497);
		} else {
			auto flags = content->proplist.get<const uint32_t>(PR_MESSAGE_FLAGS);
			uint32_t newFlags = (flags != nullptr ? *flags : 0) &
			                    ~(MSGFLAG_SUBMITTED | MSGFLAG_UNSENT);
			const TAGGED_PROPVAL sprops[] = {
				{PR_MESSAGE_FLAGS, &newFlags},
				{PR_READ, deconst(&byte_value_one)},
			};
			const TPROPVAL_ARRAY proplist = {std::size(sprops), deconst(sprops)};
			/* The copy made by the move gets a change number of its own */
			bool move = saveFid != 0 && saveFid != folder.folderId;
			PROBLEM_ARRAY problems;
			bool ok = move ?
			          ctx.plugin().exmdb.set_message_properties(dir.c_str(),
			          username, CP_ACP, meid.messageId(), &proplist, &problems) :
			          ctx.setItemProps(dir, username, meid.messageId(), proplist);
			if (!ok)
				throw EWSError::ItemSave(E3498);
			if (move)
				ctx.moveCopyItem(dir, meid, saveFid, false);
		}

		data.ResponseMessages.emplace_back().success();
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	return data;
}

void process(mSendItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:SendItemResponse");
	execute(std::move(request), ctx).serialize(response);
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
sFolder update_folder(const EWSContext &ctx, const sFolderSpec &folder,
    const folder_patch &patch)
{
	auto actor = ctx.actor();
	std::string dir = ctx.getDir(folder);
	if (!(ctx.permissions(dir, folder.folderId) & frightsEditAny))
		throw EWSError::AccessDenied(E3174);
	sShape shape;
	patch.declare(patch.arg, shape);
	ctx.getNamedTags(dir, shape, true);
	patch.apply(patch.arg, shape);
	const auto &upd = shape.upd();
	bool permission_change = upd.permissionSet || upd.calendarPermissionSet;
	TPROPVAL_ARRAY props = shape.write();
	PROPTAG_ARRAY tagsRm = shape.remove();
	PROBLEM_ARRAY problems;
	if (!ctx.plugin().exmdb.set_folder_properties(dir.c_str(), CP_ACP,
	    folder.folderId, &props, &problems))
		throw EWSError::FolderSave(E3175);
	if (!ctx.plugin().exmdb.remove_folder_properties(dir.c_str(),
	    folder.folderId, tagsRm))
		throw EWSError::FolderSave(E3176);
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

		mlog(LV_INFO, "ews-audit: %s changed permissions on folder \"%s\" in %s",
			znul(actor), txt2cstr(folder_name).c_str(),
			mailbox.c_str());
	}
	return result;
}

static void updfolder_declare(void *arg, sShape &shape)
{
	shape.add(*static_cast<const tFolderChange *>(arg));
}

static void updfolder_apply(void *arg, sShape &shape)
{
	for (const auto &update : static_cast<const tFolderChange *>(arg)->Updates)
		if (std::holds_alternative<tSetFolderField>(update))
			std::get<tSetFolderField>(update).put(shape);
}

void process(mUpdateFolderRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:UpdateFolderResponse");

	mUpdateFolderResponse data;
	data.ResponseMessages.reserve(request.FolderChanges.size());

	for (const auto &change : request.FolderChanges) try {
		sFolderSpec folder = ctx.resolveFolder(change.folderId);
		folder_patch patch{updfolder_declare, updfolder_apply, deconst(&change)};
		mUpdateFolderResponseMessage msg;
		msg.Folders.emplace_back(update_folder(ctx, folder, patch));
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

/**
 * @brief      Process Subscribe
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mSubscribeRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:SubscribeResponse");

	mSubscribeResponse data;
	mSubscribeResponseMessage& msg = data.ResponseMessages.emplace_back();
	msg.SubscriptionId = std::visit([&](const auto& sub){return ctx.subscribe(sub);}, request.subscription);
	msg.success();

	data.serialize(response);
}

/**
 * @brief      Process Unsubscribe
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 */
void process(mUnsubscribeRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:UnsubscribeResponse");

	mUnsubscribeResponse data;
	if (ctx.unsubscribe(request.SubscriptionId))
		data.ResponseMessages.emplace_back().success();
	else
		data.ResponseMessages.emplace_back("Error", "ErrorSubscriptionNotFound", "Subscription not found");

	data.serialize(response);
}

/**
 * @brief      Keep task status, percentage and completion in step
 *
 * Like Exchange, each change of one of them adjusts the others, in the
 * order of the updates. The state starts from the stored item.
 *
 * @param      ctx    Request context
 * @param      dir    Store directory
 * @param      mid    Message ID of the task
 * @param      set    Field just written to the shape
 * @param      shape  Shape holding the written value
 * @param      task   Task state, loaded on first use
 */
static void upd_task_state(const EWSContext &ctx, const std::string &dir,
    uint64_t mid, const tSetItemField &set, const sShape &shape,
    std::optional<sTaskState> &task)
{
	auto uri = std::get_if<tFieldURI>(&set.fieldURI.asVariant());
	if (uri == nullptr)
		return;
	const auto &f = uri->FieldURI;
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
static void upd_flag(const EWSContext &ctx, const std::string &dir,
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
		throw EWSError::InternalServerError(E3626);
	auto flags = props.get<const uint32_t>(PR_MESSAGE_FLAGS);
	auto subject = props.get<const char>(PR_SUBJECT);
	if (auto w = shape.writes(PR_SUBJECT))
		subject = static_cast<const char *>(w->pvalue);
	const auto &flag = shape.upd().flag;
	flag.raise();
	EWSContext::writeFlag(*flag.value, shape, subject,
		flags != nullptr && *flags & MSGFLAG_UNSENT,
		reqTag != 0 && props.has(reqTag));
}

/**
 * @brief      Apply DeleteItemField to a meeting attendee list
 *
 * An attendee list without Attendee children clears that kind, so
 * updateAttendees drops the rows and cancels the meeting for them.
 */
static void delete_attendees(const sItemChangeDescription &update,
    sShape &shape)
{
	auto del = std::get_if<tDeleteItemField>(&update);
	if (del == nullptr)
		return;
	auto uri = std::get_if<tFieldURI>(&del->fieldURI.asVariant());
	if (uri == nullptr)
		return;
	int kind;
	if (uri->FieldURI == "calendar:RequiredAttendees")
		kind = 0;
	else if (uri->FieldURI == "calendar:OptionalAttendees")
		kind = 1;
	else if (uri->FieldURI == "calendar:Resources")
		kind = 2;
	else
		return;
	auto &list = shape.upd().attendees[kind];
	list.value.emplace();
	list.bad = nullptr;
}

/**
 * @brief      Check whether an ItemChange only edits attendee lists
 *
 * MS-OXOCAL v22.1 §3.1.4.7.3.4: only such an update can go to the added
 * attendees alone. Any other change concerns all attendees.
 */
static bool attendees_only(const tItemChange &change)
{
	for (const auto &update : change.Updates) {
		auto &path = std::visit([](const auto &u) -> const tPath & {
		             	return u.fieldURI;
		             }, update);
		auto uri = std::get_if<tFieldURI>(&path.asVariant());
		if (uri == nullptr ||
		    (uri->FieldURI != "calendar:RequiredAttendees" &&
		    uri->FieldURI != "calendar:OptionalAttendees" &&
		    uri->FieldURI != "calendar:Resources"))
			return false;
	}
	return true;
}

/**
 * @brief      Check whether an ItemChange only sets the read flag
 */
static bool read_flag_only(const tItemChange &change)
{
	for (const auto &update : change.Updates) {
		auto set = std::get_if<tSetItemField>(&update);
		if (set == nullptr)
			return false;
		auto uri = std::get_if<tFieldURI>(&set->fieldURI.asVariant());
		if (uri == nullptr || uri->FieldURI != "message:IsRead")
			return false;
	}
	return !change.Updates.empty();
}

/* What an update of one occurrence needs to know about it */
struct occ_info {
	std::optional<std::pair<uint64_t, uint64_t>> times;
	std::optional<TZDEF> start_zone, end_zone;
};

/* Local time of @utc, rechecked with the bias at that local time */
static bool utc_to_local(const TZDEF &zone, time_t utc, time_t &local)
{
	int32_t bias = 0;
	if (!tz_to_offset(zone, utc, bias))
		return false;
	local = utc - bias * 60;
	if (!tz_to_offset(zone, local, bias))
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
static uint8_t upd_zone_times(const EWSContext &ctx, const std::string &dir,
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
			throw EWSError::TimeZone(E3623);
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
			shape.write(TAGGED_PROPVAL{ttag, EWSContext::construct<uint64_t>(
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
		shape.write(TAGGED_PROPVAL{ttag, EWSContext::construct<uint64_t>(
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
static void upd_check_order(const EWSContext &ctx, const std::string &dir,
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
		throw EWSError::ItemSavePropertyError(E3621);
	throw EWSError::CalendarEndDateIsEarlierThanStartDate(E3622);
}

/**
 * @brief      Refuse a write without the current change key
 *
 * Like Exchange, only AlwaysOverwrite writes without it. A key that
 * cannot be an XID is not compared, as in Exchange.
 */
static void upd_check_change_key(const EWSContext &ctx, const std::string &dir,
    uint64_t mid, const std::optional<sBase64Binary> &key)
{
	if (!key || key->empty())
		throw EWSError::ChangeKeyRequiredForWriteOperations(E3619);
	/* A GUID and a counter of 1 to 8 bytes */
	if (key->size() < 17 || key->size() > 24)
		return;
	static constexpr proptag_t tags[] = {PR_CHANGE_KEY};
	auto props = ctx.getItemProps(dir, mid, proptag_cspan{tags});
	auto cur = props.get<const BINARY>(PR_CHANGE_KEY);
	if (cur != nullptr && (cur->cb != key->size() ||
	    memcmp(cur->pb, key->data(), cur->cb) != 0))
		throw EWSError::IrresolvableConflict(E3620);
}

/**
 * @brief      Refuse an UpdateItem whose send would fail
 *
 * Exchange rejects the whole request, the update included, when a
 * recipient of the message to send is not resolved.
 */
static void upd_check_resolved(const EWSContext &ctx, const std::string &dir,
    uint64_t mid, const sShape &shape)
{
	void *cls = nullptr;
	if (!ctx.plugin().exmdb.get_message_property(dir.c_str(), nullptr,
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
				throw EWSError::InvalidRecipients(E3618(*addr.Name));
		/* A malformed entry ends the list */
		list.raise();
	}
	TARRAY_SET rows{};
	if (!ctx.plugin().exmdb.get_message_rcpts(dir.c_str(), mid, &rows))
		throw EWSError::ItemNotFound(E3494);
	for (const auto &row : rows) {
		auto type = row.get<const uint32_t>(PR_RECIPIENT_TYPE);
		auto flags = row.get<const uint32_t>(PR_RECIPIENT_FLAGS);
		/* Same rows as EWSContext::send() checks */
		if ((type != nullptr && *type >= MAPI_TO && *type <= MAPI_BCC &&
		    given[*type - MAPI_TO]) ||
		    (flags != nullptr && (*flags & recipOrganizer ||
		    !(*flags & recipSendable))) || ctx.addressable(row))
			continue;
		auto name = row.get<const char>(PR_DISPLAY_NAME);
		throw EWSError::InvalidRecipients(E3618(name != nullptr ? name : ""));
	}
}

static void process_upditem_2(mUpdateItemRequest &request, const EWSContext &ctx,
    const std::string &dir, const char *username, sMessageEntryId &mid)
{
	MESSAGE_CONTENT *sendcontent = nullptr;
	if (!ctx.plugin().exmdb.read_message(dir.c_str(),
	    username, CP_ACP, mid.messageId(), &sendcontent) ||
	    sendcontent == nullptr)
		throw EWSError::ItemNotFound(E3464);
	auto cls = sendcontent->proplist.get<const char>(PR_MESSAGE_CLASS);
	if (cls == nullptr || class_match_prefix(cls, "IPM.Note") != 0)
		return;

	std::vector<TAGGED_PROPVAL> sprops;
	auto now = EWSContext::construct<uint64_t>(rop_util_current_nttime());
	sprops.emplace_back(PR_CLIENT_SUBMIT_TIME, now);
	sprops.emplace_back(PR_MESSAGE_DELIVERY_TIME, now);
	auto flags = sendcontent->proplist.get<const uint32_t>(PR_MESSAGE_FLAGS);
	if (flags != nullptr && *flags & MSGFLAG_UNSENT)
		sprops.emplace_back(PR_MESSAGE_FLAGS,
			EWSContext::construct<uint32_t>(*flags & ~MSGFLAG_UNSENT));

	std::vector<proptag_t> drop;
	auto ident = ctx.submitIdentity(dir, sendcontent->proplist, drop);
	sprops.insert(sprops.end(), ident.begin(), ident.end());

	/* Stamp the draft only after it was sent */
	message_content_ptr content(sendcontent->dup());
	if (content == nullptr)
		throw EWSError::NotEnoughMemory(E3532);
	for (const auto &prop : sprops)
		if (content->proplist.set(prop) != ecSuccess)
			throw EWSError::NotEnoughMemory(E3530);
	for (auto tag : drop)
		content->proplist.erase(tag);
	ctx.validate_sendas_perms(*content);
	ctx.send(dir, mid.messageId().gcv(), *content);

	const TPROPVAL_ARRAY proplist = {static_cast<uint16_t>(sprops.size()), sprops.data()};
	PROBLEM_ARRAY problems;
	if (!ctx.plugin().exmdb.set_message_properties(dir.c_str(),
	    username, CP_ACP, mid.messageId(), &proplist, &problems))
		throw EWSError::ItemSave(E3465);
	if (!drop.empty() && !ctx.plugin().exmdb.remove_message_properties(
	    dir.c_str(), CP_ACP, mid.messageId(), drop))
		throw EWSError::ItemSave(E3531);

	if (*request.MessageDisposition == Enum::SendAndSaveCopy) {
		sFolderSpec sentitems = ctx.resolveFolder(tDistinguishedFolderId(Enum::sentitems));
		uint64_t newMid = 0;
		if (!ctx.plugin().exmdb.allocate_message_id(dir.c_str(),
		    sentitems.folderId, &newMid))
			throw EWSError::MoveCopyFailed(E3467);
		BOOL result = false;
		if (!ctx.plugin().exmdb.movecopy_message(dir.c_str(),
		    CP_ACP, mid.messageId(), sentitems.folderId,
		    newMid, TRUE, &result) || !result)
			throw EWSError::MoveCopyFailed(E3468);
	} else {
		auto eid = mid.messageId();
		auto fid = mid.folderId();
		BOOL partial = false;
		if (!ctx.plugin().exmdb.delete_messages(dir.c_str(),
		    CP_ACP, username, fid, {&eid, 1}, false, &partial) ||
		    partial)
			throw EWSError::CannotDeleteObject(E3469);
	}
}

/**
 * @brief      Process UpdateItem
 *
 * @param      request   Request data
 * @param      response  XMLElement to store response in
 * @param      ctx       Request context
 *
 * @todo check whether instances should rathe be used
 */
/**
 * @brief      Whether the item is the organizer's copy of a meeting
 */
static bool upd_is_organizer_copy(const EWSContext &ctx,
    const std::string &dir, uint64_t mid)
{
	void *cls = nullptr;
	if (!ctx.plugin().exmdb.get_message_property(dir.c_str(), nullptr,
	    CP_ACP, mid, PR_MESSAGE_CLASS, &cls) || cls == nullptr)
		return false;
	return class_match_prefix(static_cast<const char *>(cls),
	       "IPM.Appointment") == 0 && ctx.isOrganizer(dir, mid);
}

/* Properties PidLidChangeHighlight looks at, in BIT_CH order */
static std::vector<proptag_t> upd_highlight_tags(const EWSContext &ctx,
    const std::string &dir)
{
	const PROPERTY_NAME pn[] = {
		NtAppointmentStartWhole, NtAppointmentEndWhole,
		NtAppointmentRecur, NtLocation,
	};
	const PROPNAME_ARRAY pna = {std::size(pn), deconst(pn)};
	auto ids = ctx.getNamedPropIds(dir, pna, true);
	if (ids.size() != std::size(pn) ||
	    std::find(ids.cbegin(), ids.cend(), 0) != ids.cend())
		throw EWSError::ItemSave(E3541);
	return {PROP_TAG(PT_SYSTIME, ids[0]), PROP_TAG(PT_SYSTIME, ids[1]),
	        PROP_TAG(PT_BINARY, ids[2]), PROP_TAG(PT_UNICODE, ids[3]),
	        PR_SUBJECT, PR_BODY};
}

static std::vector<std::string> upd_attendees(const EWSContext &ctx,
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
static uint32_t upd_highlight(const EWSContext &ctx, const std::string &dir,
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
		throw EWSError::ItemSave(E3541);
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
static uint32_t upd_added_attendees(const EWSContext &ctx,
    const std::string &dir, uint64_t mid, const TARRAY_SET &oldRcpts)
{
	TARRAY_SET rcpts{};
	if (!ctx.plugin().exmdb.get_message_rcpts(dir.c_str(), mid, &rcpts))
		throw EWSError::ItemNotFound(E3494);
	uint32_t ch = 0;
	for (auto [type, bit] : {std::pair{MAPI_TO, BIT_CH_REQATT}, std::pair{MAPI_CC, BIT_CH_OPTATT}}) {
		auto o = upd_attendees(ctx, oldRcpts, type);
		auto n = upd_attendees(ctx, rcpts, type);
		if (!std::includes(o.cbegin(), o.cend(), n.cbegin(), n.cend()))
			ch |= bit;
	}
	return ch;
}

void process(mUpdateItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:UpdateItemResponse");

	mUpdateItemResponse data;
	data.ResponseMessages.reserve(request.ItemChanges.size());

	sShape idOnly;
	idOnly.add(PR_ENTRYID, sShape::FL_FIELD).add(PR_CHANGE_KEY, sShape::FL_FIELD).add(PR_MESSAGE_CLASS);
	idOnly.add(PR_START_DATE, sShape::FL_FIELD);
	idOnly.add(NtAppointmentRecur, PT_BINARY, sShape::FL_FIELD);
	idOnly.add(NtRecurring, PT_BOOLEAN, sShape::FL_FIELD);
	idOnly.add(NtExceptionReplaceTime, PT_SYSTIME, sShape::FL_FIELD);
	idOnly.add(NtAppointmentTimeZoneDefinitionRecur, PT_BINARY);
	for (const auto &change : request.ItemChanges) try {
		tItemId itemId = change.ItemId.itemId();
		sMessageEntryId mid(itemId.Id.data(), itemId.Id.size());
		sFolderSpec parentFolder = ctx.resolveFolder(mid);
		std::string dir = ctx.getDir(parentFolder);
		ctx.validate(dir, mid);
		auto rights = ctx.permissions(dir, parentFolder.folderId);
		if (!(rights & frightsEditAny))
			throw EWSError::AccessDenied(E3445);
		ctx.assertCanReadPrivate(dir, parentFolder, rights, mid.messageId());
		/* The update goes out in the owner's name, check before writing */
		bool orgCopy = request.SendMeetingInvitationsOrCancellations &&
		    *request.SendMeetingInvitationsOrCancellations != Enum::SendToNone &&
		    upd_is_organizer_copy(ctx, dir, mid.messageId());
		if (orgCopy)
			ctx.validate_sendas_perms(ctx.storeOwner(dir));
		if (!ctx.plugin().lenient_change_keys &&
		    request.ConflictResolution.value_or("") != "AlwaysOverwrite")
			upd_check_change_key(ctx, dir, mid.messageId(), itemId.ChangeKey);
		std::vector<proptag_t> hlTags;
		TPROPVAL_ARRAY hlBefore{};
		if (orgCopy && !change.ItemId.isOccurrence()) {
			hlTags = upd_highlight_tags(ctx, dir);
			hlBefore = ctx.getItemProps(dir, mid.messageId(), hlTags);
		}
		sShape shape(change);
		/*
		 * Pre-register timezone properties that setDatetimeFields may
		 * write, so they are included in the named property
		 * resolution.
		 */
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
		ctx.getNamedTags(dir, shape, true);
		std::optional<sTaskState> task;
		for (const auto &update : change.Updates) {
			if (auto set = std::get_if<tSetItemField>(&update)) {
				set->put(shape);
				upd_task_state(ctx, dir, mid.messageId(),
					*set, shape, task);
			}
			delete_attendees(update, shape);
		}
		if (task)
			task->write(shape);
		tContact::genFields(shape);
		std::optional<uint32_t> occBase;
		if (change.ItemId.holds_alternative<tOccurrenceItemId>()) {
			const auto &o = std::get<tOccurrenceItemId>(change.ItemId.asVariant());
			occBase = ctx.resolveOccurrenceIndex(dir, mid.messageId(),
			          o.InstanceIndex);
		} else if (itemId.type == tItemId::ID_OCCURRENCE) {
			occBase = sOccurrenceId(itemId.Id.data(), itemId.Id.size()).basedate;
		}
		occ_info occ;
		if (occBase && (shape.tzWrite != 0 ||
		    shape.writes(shape.tag(NtCommonStart)) != nullptr ||
		    shape.writes(shape.tag(NtCommonEnd)) != nullptr)) {
			occ.times = ctx.occurrenceTimes(dir, mid.messageId(), *occBase);
			std::tie(occ.start_zone, occ.end_zone) = ctx.occurrenceZones(dir,
				parentFolder.folderId, mid.messageId(), *occBase);
		}
		auto derived = upd_zone_times(ctx, dir, mid.messageId(), shape, occ);
		tCalendarItem::setDatetimeFields(shape);
		upd_check_order(ctx, dir, mid.messageId(), shape, occ, derived);
		if (!change.ItemId.isOccurrence() && request.MessageDisposition &&
		    (*request.MessageDisposition == Enum::SendOnly ||
		    *request.MessageDisposition == Enum::SendAndSaveCopy))
			upd_check_resolved(ctx, dir, mid.messageId(), shape);
		const auto &upd = shape.upd();
		if (upd.recurrence && change.ItemId.isOccurrence())
			throw EWSError::InvalidPropertySet(E3484);
		if (upd.recurrence) {
			upd.recurrence.raise();
			ctx.applyRecurrence(dir, mid.messageId(), *upd.recurrence.value, shape);
		} else if (!change.ItemId.isOccurrence()) {
			ctx.moveRecurrence(dir, mid.messageId(), shape);
		}
		if (upd.flag)
			upd_flag(ctx, dir, mid.messageId(), shape);
		const char* username = ctx.effectiveUser(parentFolder);
		mUpdateItemResponseMessage msg;
		uint32_t occ_basedate = 0;
		Enum::CalendarItemUpdateOperationType mode =
			request.SendMeetingInvitationsOrCancellations.value_or(
			Enum::SendToNone);
		std::optional<TARRAY_SET> oldRcpts;
		bool organizer = false;
		if (change.ItemId.holds_alternative<tOccurrenceItemId>()) {
			const auto& occurrence  = std::get<tOccurrenceItemId>(change.ItemId.asVariant());
			occ_basedate = ctx.resolveOccurrenceIndex(dir,
			               mid.messageId(), occurrence.InstanceIndex);
			TPROPVAL_ARRAY props = shape.write();
			const auto &tagsRm = shape.remove_vec();
			ctx.updateOccurrence(dir, parentFolder.folderId,
				mid.messageId(), occ_basedate, props, tagsRm);
		} else if (itemId.type == tItemId::ID_OCCURRENCE) {
			sOccurrenceId oid(itemId.Id.data(), itemId.Id.size());
			occ_basedate = oid.basedate;
			TPROPVAL_ARRAY props = shape.write();
			const auto &tagsRm = shape.remove_vec();
			ctx.updateOccurrence(dir, parentFolder.folderId,
				mid.messageId(), occ_basedate, props, tagsRm);
		} else if (shape.mimeContent) {
			ctx.updated(dir, mid, shape);
			auto content = ctx.toContent(dir, *shape.mimeContent);
			for (auto tag : shape.remove())
				content->proplist.erase(tag);
			for (const auto &prop : shape.write()) {
				auto ret = content->proplist.set(prop);
				if (ret == ecServerOOM)
					throw EWSError::ItemSave(E3035);
			}
			auto error = content->proplist.set(PidTagMid, EWSContext::construct<uint64_t>(rop_util_make_eid(1, mid.message_gc)));
			if (error == ecServerOOM)
				throw EWSError::ItemSave(E3449);
			if (!content->proplist.has(PidTagChangeNumber))
				throw EWSError::ItemSave(E3255);
			uint64_t outmid = 0, outcn = 0;
			if (!ctx.plugin().exmdb.write_message(dir.c_str(),
			    CP_ACP, parentFolder.folderId, content.get(), {},
			    &outmid, &outcn, &error) || error != ecSuccess)
				throw EWSError::ItemSave(E3446);
		} else {
			ctx.updateReminder(dir, mid.messageId(), shape);
			if (!read_flag_only(change))
				ctx.updated(dir, mid, shape);
			TPROPVAL_ARRAY props = shape.write();
			const auto &tagsRm = shape.remove_vec();
			PROBLEM_ARRAY problems;
			if (!ctx.plugin().exmdb.remove_message_properties(dir.c_str(),
			    CP_ACP, mid.messageId(), tagsRm))
				throw EWSError::ItemSave(E3093);
			auto readprop = props.find(PR_READ);
			if (readprop != nullptr) {
				uint8_t mark_as_read = *static_cast<uint8_t *>(readprop->pvalue);
				uint64_t read_cn;
				if (!ctx.plugin().exmdb.set_message_read_state(dir.c_str(),
				    username, mid.messageId(), mark_as_read, &read_cn))
					throw EWSError::ItemSave(E3417);
				/*
				 * props is a shallow view onto ndr_stack-alloc-backed data, so
				 * props.erase() must not be used.
				 */
				readprop->proptag = PR_NULL;
				if (mark_as_read != 0 &&
				    !request.SuppressReadReceipts.value_or(false))
					ctx.notifyReadReceipt(dir, mid.messageId());
			}
			/* Filter out e.g. neutralized PR_READ entries */
			props.count = std::remove_if(props.ppropval, props.ppropval + props.count,
			              [](const TAGGED_PROPVAL &v) STATIC_IN_CXX23 {
			              	return PROP_TYPE(v.proptag) == PT_NULL;
			              }) - props.ppropval;
			if (props.count > 0 &&
			    !ctx.plugin().exmdb.set_message_properties(dir.c_str(),
			    username, CP_ACP, mid.messageId(), &props, &problems))
				throw EWSError::ItemSave(E3418);
			msg.ConflictResults.Count = problems.count;
			ctx.plugin().unloadMessageInstance(dir, mid.messageId());
			if (upd.attendees[0] || upd.attendees[1] ||
			    upd.attendees[2]) {
				oldRcpts.emplace();
				if (!ctx.plugin().exmdb.get_message_rcpts(
				    dir.c_str(), mid.messageId(), &*oldRcpts))
					throw EWSError::ItemNotFound(E3494);
				/* updateAttendees marks it as organized */
				organizer = ctx.isOrganizer(dir,
				            mid.messageId());
				/*
				 * MS-OXOCAL v22.1 §3.1.4.7.3.2: responses stay
				 * unless the update is a significant change
				 */
				auto ch = upd_highlight(ctx, dir,
				          mid.messageId(), hlTags, hlBefore);
				ctx.updateAttendees(dir, parentFolder,
				    mid.messageId(), shape, *oldRcpts,
				    !(ch & (BIT_CH_START | BIT_CH_END | BIT_CH_RECUR)));
			}
			if (upd.recipients[0] || upd.recipients[1] ||
			    upd.recipients[2])
				ctx.updateMessageRecipients(dir, parentFolder,
				    mid.messageId(), shape);
		}
		/* An attendee's copy sends nothing, like in Exchange */
		if (orgCopy && occ_basedate != 0) {
			ctx.sendOccurrenceUpdate(dir, mid, parentFolder,
				mode == Enum::SendToAllAndSaveCopy ||
				mode == Enum::SendToChangedAndSaveCopy, occ_basedate);
		} else if (orgCopy) {
			/*
			 * A change other than to the attendee lists affects
			 * every attendee, so it goes to all of them.
			 */
			bool addedOnly = oldRcpts && attendees_only(change) &&
			                 (mode == Enum::SendOnlyToChanged ||
			                 mode == Enum::SendToChangedAndSaveCopy);
			/*
			 * MS-OXOCAL v22.1 §2.2.6.5, §3.1.4.7.3.1: a new start,
			 * end or recurrence, or added attendees, make a full
			 * update, everything else an informational one.
			 */
			auto hl = upd_highlight(ctx, dir, mid.messageId(),
			          hlTags, hlBefore);
			if (oldRcpts)
				hl |= upd_added_attendees(ctx, dir,
				      mid.messageId(), *oldRcpts);
			bool full = hl & (BIT_CH_START | BIT_CH_END |
			            BIT_CH_RECUR | BIT_CH_REQATT | BIT_CH_OPTATT);
			ctx.sendMeetingUpdate(dir, parentFolder,
			    mid.messageId(), addedOnly ? &*oldRcpts : nullptr,
			    mode == Enum::SendToAllAndSaveCopy ||
			    mode == Enum::SendToChangedAndSaveCopy, hl,
			    full || addedOnly);
		}
		if (orgCopy && oldRcpts && organizer)
			/* MS-OXWSMTGS v14.0 §2.2.5.3 */
			ctx.cancelRemovedAttendees(dir, parentFolder,
			    mid.messageId(), *oldRcpts,
			    mode == Enum::SendToAllAndSaveCopy ||
			    mode == Enum::SendToChangedAndSaveCopy);
		/* The sends write to the meeting, so load it after them */
		if (occ_basedate != 0)
			msg.Items.emplace_back(ctx.loadOccurrence(dir, parentFolder.folderId, mid.messageId(), occ_basedate, idOnly));
		else
			msg.Items.emplace_back(ctx.loadItem(dir, mid.folderId(), mid.messageId(), idOnly));
		if (occ_basedate == 0 && request.MessageDisposition &&
		    (*request.MessageDisposition == Enum::SendOnly ||
		    *request.MessageDisposition == Enum::SendAndSaveCopy))
			process_upditem_2(request, ctx, dir, username, mid);
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

}
