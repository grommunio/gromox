#pragma once
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>
#include "backend.hpp"
#include "context.hpp"
#include "structures.hpp"

namespace gromox::wsbase::Requests {

using sMoveCopyFolderResponse = std::variant<Structures::mCopyFolderResponse, Structures::mMoveFolderResponse>;
using sMoveCopyItemResponse = std::variant<Structures::mCopyItemResponse, Structures::mMoveItemResponse>;

/*
 * Built per store because named property ids differ. Results are
 * allocated with context::construct (alloc_context or NDR stack).
 */
using res_builder  = RESTRICTION *(*)(void *arg, const Structures::sGetNameId &, const Structures::sGetEssdn &);
using sort_builder = SORTORDER_SET *(*)(void *arg, const Structures::sGetNameId &);

struct GX_EXPORT find_query {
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

struct GX_EXPORT find_result {
	std::vector<Structures::sItem> items;
	uint32_t total = 0;
	bool last = true;
};

struct GX_EXPORT folder_query {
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
struct GX_EXPORT folder_patch {
	void (*declare)(void *arg, Structures::sShape &) = nullptr;
	void (*apply)(void *arg, Structures::sShape &) = nullptr;
	void *arg = nullptr;
};

struct GX_EXPORT folder_result {
	std::vector<Structures::sFolder> folders;
	uint32_t total = 0;
	bool last = true;
};

struct GX_EXPORT sync_page {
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
struct GX_EXPORT sync_extra {
	bool fai = false, reported = false;
	std::vector<bool> updated;
};

/*
 * Request core functions. Failures before the per-item loop are thrown as
 * mb_error, later ones are reported in the response messages.
 */
#define E(name) extern GX_EXPORT Structures::m ## name ## Response execute(Structures::m ## name ## Request &&, const context &)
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
extern GX_EXPORT sMoveCopyFolderResponse execute(const Structures::mBaseMoveCopyFolder &, const context &);
extern GX_EXPORT sMoveCopyItemResponse execute(const Structures::mBaseMoveCopyItem &, const context &);
extern GX_EXPORT Structures::sFolder update_folder(const context &, const Structures::sFolderSpec &, const folder_patch &);
extern GX_EXPORT std::optional<std::string> load_user_photo(const context &, const std::string &dir);
extern GX_EXPORT find_result find_items(const context &, const find_query &, Structures::sShape &);
extern GX_EXPORT find_result find_items(const context &, const find_query &, Structures::sShape &, const Structures::tBasePagingType *, Structures::tFindResponsePagingAttributes *);
extern GX_EXPORT folder_result find_folders(const context &, const folder_query &, Structures::sShape &);
extern GX_EXPORT folder_result find_folders(const context &, const folder_query &, Structures::sShape &, uint8_t table_flags, const Structures::tBasePagingType *, Structures::tFindResponsePagingAttributes *);
extern GX_EXPORT sync_page sync_items(const context &, const Structures::sFolderSpec &, Structures::sSyncState &, res_builder filter, void *arg, uint32_t max, Structures::sShape &, sync_extra * = nullptr);
extern GX_EXPORT void widen_addr(RESTRICTION &, const char *field_uri, const Structures::sGetEssdn &);

static constexpr uint32_t fbRights = frightsFreeBusySimple | frightsFreeBusyDetailed;
/* Rights that let a reader read some properties of the items in a folder */
static constexpr uint32_t itemReadRights = frightsReadAny | fbRights;

extern GX_EXPORT bool isCalendar(const context &, const std::string &dir, uint64_t fid);
extern GX_EXPORT uint32_t itemRights(const context &, const std::string &dir, uint64_t fid);
extern GX_EXPORT RESTRICTION *matchPrivate(bool priv);
extern GX_EXPORT void limitRestriction(const Structures::sShape &, RESTRICTION &);
extern GX_EXPORT bool limitQuery(const Structures::sShape &, RESTRICTION *&res, SORTORDER_SET *&sort, SORTORDER_SET *&priv_sort);

extern GX_EXPORT void findpeople_search_recipient_history(const context &, const std::string &query, std::vector<Structures::tPersona> &out);
extern GX_EXPORT void findpeople_search_contacts(const context &, const std::string &query, std::vector<Structures::tPersona> &out);

/**
 * Rows of the Inbox rules table that EWS manages
 *
 * Same selection as grommunio-web: PR_RULE_PROVIDER starting with
 * "RuleOrganizer". Delegate, out-of-office and import rules are left out.
 */
struct GX_EXPORT rule_row {
	uint64_t id = 0;
	uint32_t seq = 0, state = 0;
	TPROPVAL_ARRAY *props = nullptr;
};

/**
 * Mailbox services for the rule mapper
 */
class GX_EXPORT RulesEnv final : public Rules::Env {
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

extern GX_EXPORT std::pair<std::string, std::string> rules_mailbox(const context &, const std::optional<std::string> &smtp);
extern GX_EXPORT std::vector<eid_t> find_rule_blobs(const context &, const std::string &dir);
extern GX_EXPORT std::vector<rule_row> load_rules(const context &, const std::string &dir, bool all = false);

}
