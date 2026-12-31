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
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include "../wsbase/exceptions.hpp"
#include "../wsbase/ops.hpp"
#include "aqs.hpp"
#include "requests.hpp"
#include "soaperror.hpp"

DECLARE_HPM_API(gromox::EWS, extern);

namespace {

struct finditem_arg {
	const gromox::EWS::Structures::mFindItemRequest &request;
	const gromox::EWS::Structures::tBasePagingType *paging = nullptr;
	const char *locale = nullptr;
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
				                  bin2hex(id.Id), std::move(mailbox));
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

///////////////////////////////////////////////////////////////////////////////
//
// Instant search

namespace {

/*
 * Exchange answers a search request that it cannot parse with a SOAP fault,
 * and any other error with an error response.
 */
static mResponseMessageType searchError(const EWSError &err)
{
	if (err.type == "ErrorInvalidRequest")
		throw err;
	return mResponseMessageType(err);
}

/*
 * Move each element into the default namespace. It is declared wherever it
 * differs from the namespace of the parent.
 */
static void searchUnprefix(XMLElement *xml, const char *parentNs)
{
	std::string name = xml->Name();
	const char *ns = name.starts_with("m:") ? NS_Messages::NS_URL :
	                 name.starts_with("t:") ? NS_Types::NS_URL : parentNs;
	if (ns != parentNs) {
		xml->SetName(name.c_str() + 2);
		xml->SetAttribute("xmlns", ns);
	} else if (name.starts_with("m:") || name.starts_with("t:")) {
		xml->SetName(name.c_str() + 2);
	}
	for (auto child = xml->FirstChildElement(); child != nullptr;
	     child = child->NextSiblingElement())
		searchUnprefix(child, ns);
}

static void searchNaming(EWSContext &ctx, XMLElement *response)
{
	auto &envelope = ctx.response();
	auto root = envelope.doc.RootElement();
	root->SetName("s:Envelope");
	root->DeleteAttribute("xmlns:SOAP");
	root->SetAttribute("xmlns:s", SOAP::NS_SOAP);
	envelope.header->SetName("s:Header");
	envelope.body->SetName("s:Body");
	response->DeleteAttribute("xmlns:m");
	response->DeleteAttribute("xmlns:t");
	searchUnprefix(response, nullptr);
}

}

void process(mStartSearchSessionRequest &&request, XMLElement *response,
    EWSContext &ctx)
{
	response->SetName("m:StartSearchSessionResponse");

	mResponseMessageType data;
	try {
		data = execute(std::move(request), ctx);
	} catch (const EWSError &err) {
		data = searchError(err);
	}
	data.serialize(response);
	searchNaming(ctx, response);
}

void process(mEndSearchSessionRequest &&request, XMLElement *response,
    EWSContext &ctx)
{
	response->SetName("m:EndSearchSessionResponse");

	auto data = execute(std::move(request), ctx);
	data.serialize(response);
	searchNaming(ctx, response);
}

void process(mGetSearchSuggestionsRequest &&request, XMLElement *response,
    EWSContext &ctx)
{
	response->SetName("m:GetSearchSuggestionsResponse");

	mGetSearchSuggestionsResponse data;
	try {
		data = execute(std::move(request), ctx);
	} catch (const EWSError &err) {
		static_cast<mResponseMessageType &>(data) = searchError(err);
	}
	data.serialize(response);
	searchNaming(ctx, response);
}

static SRestriction *executesearch_res(void *arg, const sGetNameId &getId,
    const sGetEssdn &getEssdn)
{
	auto &request = *static_cast<const mExecuteSearchRequest *>(arg);
	return request.SearchRestrictions->build(getId, getEssdn);
}

void process(mExecuteSearchRequest &&request, XMLElement *response, EWSContext &ctx)
{
	response->SetName("m:ExecuteSearchResponse");

	mExecuteSearchResponse data;
	try {
		data = execute(request, ctx, request.SearchRestrictions ?
		       executesearch_res : nullptr, &request);
	} catch (const EWSError &err) {
		static_cast<mResponseMessageType &>(data) = searchError(err);
	}
	data.serialize(response);
	searchNaming(ctx, response);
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
	auto res  = tRestriction::all(res1, res2);
	if (!a.request.QueryString)
		return res;
	AQS::Env env;
	env.alloc = [](size_t z) -> void * { return EWSContext::alloc<char>(z); };
	env.getId = getId;
	env.locale = a.locale;
	try {
		return tRestriction::all(res, AQS::build(*a.request.QueryString, env));
	} catch (const AQS::parse_error &e) {
		throw EWSError::InvalidRestriction(E3651(e.what()));
	}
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

	request.ItemShape.pre2010 = ctx.pre2010();
	sShape shape(request.ItemShape);
	mFindItemResponse data;
	data.ResponseMessages.reserve(request.ParentFolderIds.size());
	// Specified as variant, so as long as at most one is given everything works as expected
	auto paging = request.IndexedPageItemView ? &*request.IndexedPageItemView :
	              request.FractionalPageItemView ? &*request.FractionalPageItemView :
	              request.CalendarView ? &*request.CalendarView :
	              request.ContactsView ? &*request.ContactsView :
	              static_cast<tBasePagingType *>(nullptr);
	finditem_arg arg{request, paging, ctx.culture()};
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

/*
 * The position in the event stream is kept with the subscription, so the
 * watermark carries no information. Clients like the EWS Managed API require
 * the element for pull and push subscriptions though, and send the value back.
 */
static constexpr char pull_watermark[] = "Z3JvbW94";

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
		notification.PreviousWatermark = pull_watermark;
		for (auto &event : notification.events)
			std::visit([](auto &e) { e.Watermark = pull_watermark; }, event);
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

void process(mGetUserOofSettingsRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:GetUserOofSettingsResponse");
	execute(std::move(request), ctx).serialize(response);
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

void process(const mBaseMoveCopyFolder &request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName(request.copy ? "m:CopyFolderResponse" : "m:MoveFolderResponse");
	std::visit([&](auto &&d) { d.serialize(response); }, execute(request, ctx));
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
	request.ItemShape.pre2010 = ctx.pre2010();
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

void process(mSendItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:SendItemResponse");
	execute(std::move(request), ctx).serialize(response);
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
	if (!std::holds_alternative<tStreamingSubscriptionRequest>(request.subscription))
		msg.Watermark = pull_watermark;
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

/* Update the task state for a field of a SetItemField that may change it */
static void upd_task_state(const wsbase::context &ctx, const std::string &dir,
    uint64_t mid, const tSetItemField &set, const sShape &shape,
    std::optional<sTaskState> &task)
{
	auto uri = std::get_if<tFieldURI>(&set.fieldURI.asVariant());
	if (uri != nullptr)
		task_state_touch(ctx, dir, mid, uri->FieldURI, shape, task);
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

/*
 * Declare and apply the tItemChange in arg, as the item_patch callbacks
 * of UpdateItem.
 */
static void upditem_declare(void *arg, sShape &shape, patch_traits &traits)
{
	auto &change = *static_cast<const tItemChange *>(arg);
	shape.add(change);
	traits.read_flag_only = read_flag_only(change);
	traits.attendees_only = attendees_only(change);
}

static void upditem_apply(void *arg, const wsbase::context &ctx,
    const std::string &dir, uint64_t mid, sShape &shape,
    std::optional<sTaskState> &task)
{
	auto &change = *static_cast<const tItemChange *>(arg);
	for (const auto &update : change.Updates) {
		if (auto set = std::get_if<tSetItemField>(&update)) {
			set->put(shape);
			upd_task_state(ctx, dir, mid, *set, shape, task);
		}
		delete_attendees(update, shape);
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
void process(mUpdateItemRequest &&request, XMLElement *response, const EWSContext &ctx)
{
	response->SetName("m:UpdateItemResponse");

	mUpdateItemResponse data;
	data.ResponseMessages.reserve(request.ItemChanges.size());

	update_opts opts;
	if (request.MessageDisposition)
		opts.disposition = *request.MessageDisposition;
	if (request.SendMeetingInvitationsOrCancellations)
		opts.meeting = *request.SendMeetingInvitationsOrCancellations;
	opts.suppress_read_receipts = request.SuppressReadReceipts.value_or(false);
	bool overwrite = request.ConflictResolution.value_or("") == "AlwaysOverwrite";
	for (const auto &change : request.ItemChanges) try {
		opts.change_key.reset();
		if (!overwrite)
			opts.change_key = change.ItemId.itemId().ChangeKey.value_or(sBase64Binary());
		const item_patch patch{upditem_declare, upditem_apply, deconst(&change)};
		mUpdateItemResponseMessage msg;
		uint32_t conflicts = 0;
		msg.Items.emplace_back(update_item(ctx, change.ItemId, patch, opts, &conflicts));
		msg.ConflictResults.Count = conflicts;
		msg.success();
		data.ResponseMessages.emplace_back(std::move(msg));
	} catch (const EWSError &err) {
		data.ResponseMessages.emplace_back(err);
	}

	data.serialize(response);
}

}
