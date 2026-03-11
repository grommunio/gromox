// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022-2024 grommunio GmbH
// This file is part of Gromox.

#pragma once

#include "structures.hpp"
#include "ews.hpp"

namespace tinyxml2 {
class XMLElement;
}

namespace gromox::EWS::Requests {

using sMoveCopyFolderResponse = std::variant<Structures::mCopyFolderResponse, Structures::mMoveFolderResponse>;
using sMoveCopyItemResponse = std::variant<Structures::mCopyItemResponse, Structures::mMoveItemResponse>;

/*
 * Built per store because named property ids differ. Results are
 * allocated with EWSContext::construct (alloc_context or NDR stack).
 */
using res_builder  = RESTRICTION *(*)(void *arg, const Structures::sGetNameId &, const Structures::sGetEssdn &);
using sort_builder = SORTORDER_SET *(*)(void *arg, const Structures::sGetNameId &);

struct find_query {
	Structures::sFolderSpec folder;
	/* 0, TABLE_FLAG_ASSOCIATED or TABLE_FLAG_CONVERSATIONMEMBERS */
	uint8_t table_flags = 0;
	res_builder restriction = nullptr;
	sort_builder sort = nullptr;
	void *arg = nullptr;
	/* Start 0 or the maximum end leave that side open */
	std::optional<std::pair<time_t, time_t>> calendar_view;
	/*
	 * With calendar_view, both members count occurrences. Otherwise, they
	 * count table rows.
	 */
	uint32_t offset = 0, limit = 0;
};

struct find_result {
	std::vector<Structures::sItem> items;
	uint32_t total = 0;
	bool last = true;
};

struct folder_query {
	Structures::sFolderSpec parent;
	bool deep = false;
	res_builder restriction = nullptr;
	void *arg = nullptr;
	uint32_t offset = 0, limit = 0;
};

/**
 * @declare: Add the tags the patch writes, before named ids are resolved
 * @apply:   Fill writes, removes and upd().permissionSet
 */
struct folder_patch {
	void (*declare)(void *arg, Structures::sShape &) = nullptr;
	void (*apply)(void *arg, Structures::sShape &) = nullptr;
	void *arg = nullptr;
};

struct folder_result {
	std::vector<Structures::sFolder> folders;
	uint32_t total = 0;
	bool last = true;
};

struct sync_page {
	std::vector<Structures::sItem> changed;
	std::vector<Structures::sMessageEntryId> deleted;
	std::vector<std::pair<Structures::sMessageEntryId, bool>> read;
	bool last = true;
};

/**
 * What a caller [SyncFolderItems] may want beyond a sync page
 *
 * @fai:      Sync the associated items as well
 * @reported: A thrown EWSError belongs into the response message
 * @updated:  Per changed item: the client knew an older version
 */
struct sync_extra {
	bool fai = false, reported = false;
	std::vector<bool> updated;
};

#define EWSFUNC(in) void process(gromox::EWS::Structures::in &&, tinyxml2::XMLElement *, const gromox::EWS::EWSContext &)
#define EWSFUNC_NC(in) void process(gromox::EWS::Structures::in &&, tinyxml2::XMLElement *, gromox::EWS::EWSContext &)

EWSFUNC_NC(mConvertIdRequest);
EWSFUNC(mCreateAttachmentRequest);
EWSFUNC(mCreateFolderRequest);
EWSFUNC(mCreateItemRequest);
EWSFUNC(mCreateUserConfigurationRequest);
EWSFUNC(mDeleteAttachmentRequest);
EWSFUNC(mDeleteFolderRequest);
EWSFUNC(mDeleteItemRequest);
EWSFUNC(mDeleteUserConfigurationRequest);
EWSFUNC(mEmptyFolderRequest);
EWSFUNC(mFindFolderRequest);
EWSFUNC(mFindItemRequest);
EWSFUNC(mFindPeopleRequest);
EWSFUNC(mAddDelegateRequest);
EWSFUNC(mAddEntityFeedbackRequest);
EWSFUNC(mGetAppManifestsRequest);
EWSFUNC(mGetAppMarketplaceUrlRequest);
EWSFUNC(mGetUnifiedGroupsSettingsRequest);
EWSFUNC(mGetAttachmentRequest);
EWSFUNC(mGetDelegateRequest);
EWSFUNC(mGetEventsRequest);
EWSFUNC(mGetFolderRequest);
EWSFUNC(mGetInboxRulesRequest);
EWSFUNC(mGetItemRequest);
EWSFUNC(mGetMailTipsRequest);
EWSFUNC(mGetPersonaRequest);
EWSFUNC(mGetRoomListsRequest);
EWSFUNC(mGetRoomsRequest);
EWSFUNC(mGetServerTimeZonesRequest);
EWSFUNC(mGetServiceConfigurationRequest);
EWSFUNC_NC(mGetStreamingEventsRequest);
EWSFUNC(mGetUserAvailabilityRequest);
EWSFUNC(mGetUserConfigurationRequest);
EWSFUNC(mGetUserOofSettingsRequest);
EWSFUNC_NC(mGetUserPhotoRequest);
EWSFUNC(mMarkAsJunkRequest);
void process(const Structures::mBaseMoveCopyFolder &, tinyxml2::XMLElement *, const gromox::EWS::EWSContext &);
void process(const Structures::mBaseMoveCopyItem &, tinyxml2::XMLElement *, const gromox::EWS::EWSContext &);
EWSFUNC(mRemoveDelegateRequest);
EWSFUNC(mUpdateDelegateRequest);
EWSFUNC(mExpandDLRequest);
EWSFUNC(mResolveNamesRequest);
EWSFUNC(mSendItemRequest);
EWSFUNC(mSetUserOofSettingsRequest);
EWSFUNC(mSubscribeRequest);
EWSFUNC(mSyncFolderHierarchyRequest);
EWSFUNC(mSyncFolderItemsRequest);
EWSFUNC(mUnsubscribeRequest);
EWSFUNC(mUpdateFolderRequest);
EWSFUNC(mUpdateInboxRulesRequest);
EWSFUNC(mUpdateItemRequest);
EWSFUNC(mUpdateUserConfigurationRequest);

#undef EWSFUNC

/* Read the TimeZoneContext header of a request */
extern std::optional<Structures::tSerializableTimeZone> timezone_from_context(const SOAP::Envelope &);

/*
 * Request core functions. Failures before the per-item loop are thrown as
 * EWSError, later ones are reported in the response messages.
 */
#define E(name) extern Structures::m ## name ## Response execute(Structures::m ## name ## Request &&, const EWSContext &)
E(CreateAttachment);
E(CreateFolder);
E(CreateItem);
E(DeleteAttachment);
E(DeleteFolder);
E(DeleteItem);
E(EmptyFolder);
E(FindPeople);
E(GetAttachment);
E(GetFolder);
E(GetInboxRules);
E(GetItem);
E(GetServerTimeZones);
E(GetUserAvailability);
E(GetUserOofSettings);
E(SendItem);
E(SetUserOofSettings);
E(UpdateInboxRules);
#undef E
extern sMoveCopyFolderResponse execute(const Structures::mBaseMoveCopyFolder &, const EWSContext &);
extern sMoveCopyItemResponse execute(const Structures::mBaseMoveCopyItem &, const EWSContext &);
extern Structures::sFolder update_folder(const EWSContext &, const Structures::sFolderSpec &, const folder_patch &);
extern std::optional<std::string> load_user_photo(const EWSContext &, const std::string &dir);
extern find_result find_items(const EWSContext &, const find_query &, Structures::sShape &);
extern find_result find_items(const EWSContext &, const find_query &, Structures::sShape &, const Structures::tBasePagingType *, Structures::tFindResponsePagingAttributes *);
extern folder_result find_folders(const EWSContext &, const folder_query &, Structures::sShape &);
extern folder_result find_folders(const EWSContext &, const folder_query &, Structures::sShape &, uint8_t table_flags, const Structures::tBasePagingType *, Structures::tFindResponsePagingAttributes *);
extern sync_page sync_items(const EWSContext &, const Structures::sFolderSpec &, Structures::sSyncState &, res_builder filter, void *arg, uint32_t max, Structures::sShape &, sync_extra * = nullptr);
extern void widen_addr(RESTRICTION &, const char *field_uri, const Structures::sGetEssdn &);

static constexpr uint32_t fbRights = frightsFreeBusySimple | frightsFreeBusyDetailed;
/* Rights that let a reader read some properties of the items in a folder */
static constexpr uint32_t itemReadRights = frightsReadAny | fbRights;

extern bool isCalendar(const EWSContext &, const std::string &dir, uint64_t fid);
extern uint32_t itemRights(const EWSContext &, const std::string &dir, uint64_t fid);
extern RESTRICTION *matchPrivate(bool priv);
extern void limitRestriction(const Structures::sShape &, RESTRICTION &);
extern bool limitQuery(const Structures::sShape &, RESTRICTION *&res, SORTORDER_SET *&sort, SORTORDER_SET *&priv_sort);

extern void findpeople_search_recipient_history(const EWSContext &, const std::string &query, std::vector<Structures::tPersona> &out);
extern void findpeople_search_contacts(const EWSContext &, const std::string &query, std::vector<Structures::tPersona> &out);

/**
 * Rows of the Inbox rules table that EWS manages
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
	RulesEnv(const EWSContext &c, const std::string &d, const std::string &u) :
		ctx(c), exmdb(c.plugin().exmdb), dir(d), user(u)
	{}

	void *alloc(size_t z) override { return EWSContext::alloc(z); }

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

	const EWSContext &ctx;
	const EWSPlugin::_exmdb &exmdb;
	std::string dir, user;
};

extern std::pair<std::string, std::string> rules_mailbox(const EWSContext &, const std::optional<std::string> &smtp);
extern std::vector<eid_t> find_rule_blobs(const EWSContext &, const std::string &dir);
extern std::vector<rule_row> load_rules(const EWSContext &, const std::string &dir, bool all = false);

}
