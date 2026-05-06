#pragma once
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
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

/**
 * What get_attachment loads besides the properties of the attachment
 * @content:    Bytes of a file attachment
 * @exported:   Embedded item as text: iCalendar for an appointment, vCard for
 *              a contact, MIME for anything else
 * @item_shape: Shape to load the embedded item with, by its message class.
 *              Unset or a null result: the item is not loaded.
 */
struct GX_EXPORT attachment_opts {
	bool content = false, exported = false;
	Structures::sShape *(*item_shape)(void *arg, const char *msgclass) = nullptr;
	void *arg = nullptr;
};

struct GX_EXPORT attachment_data {
	Structures::sAttachment att;
	std::string exported, exported_type;
};

struct GX_EXPORT find_query {
	Structures::sFolderSpec folder;
	/* Flags of load_content_table, 0 for the normal items of the folder */
	uint8_t table_flags = 0;
	res_builder restriction = nullptr;
	sort_builder sort = nullptr;
	void *arg = nullptr;
	/* Start 0 or the maximum end leave that side open */
	std::optional<std::pair<time_t, time_t>> calendar_view;
	/*
	 * Also leave out what ends at the start of the window, see
	 * tCalendarView::window. With a paging view, only the expansion of
	 * a series follows it.
	 */
	bool view_strict = false;
	/*
	 * With calendar_view, both members count occurrences. Otherwise, they
	 * count table rows.
	 */
	uint32_t offset = 0, limit = 0;
	/*
	 * Budget for the body texts of a page, 0 for none. The page ends
	 * with the item that passes it, so it holds one item at least.
	 */
	uint64_t max_bytes = 0;
};

struct GX_EXPORT find_result {
	std::vector<Structures::sItem> items;
	uint32_t total = 0;
	/* What the page used up of the list, in the unit of the offset */
	uint32_t rows = 0;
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
 * @read_flag_only: No last-modified stamp
 * @attendees_only: A meeting update may go to the added attendees only
 */
struct GX_EXPORT patch_traits {
	bool read_flag_only = false, attendees_only = false;
};

/**
 * @declare: Add the tags the patch writes, before named ids are resolved,
 *           and describe the patch.
 * @apply:   Fill writes, removes and upd(). May touch the task state.
 */
struct GX_EXPORT item_patch {
	void (*declare)(void *arg, Structures::sShape &, patch_traits &) = nullptr;
	void (*apply)(void *arg, const context &, const std::string &dir, uint64_t mid, Structures::sShape &, std::optional<Structures::sTaskState> &) = nullptr;
	void *arg = nullptr;
};

/**
 * @change_key: Change key the caller holds, as stored in PR_CHANGE_KEY. An
 *              empty one is refused. nullopt overwrites.
 * @skip_unchanged: No update to the attendees of a meeting unless its time,
 *                  recurrence, location, subject, body or attendees changed.
 *                  One occurrence that is given the values it has is not
 *                  written either, so it does not become an exception.
 * @task_regenerate: Completing a recurring task leaves it behind as a past
 *                   occurrence and creates the task of the next occurrence, if
 *                   there is one.
 * @next_task: Receives the message id of that next task, a copy of the
 *             completed one in its folder. Left alone if none is made.
 */
struct GX_EXPORT update_opts {
	std::optional<std::string> change_key;
	Structures::Enum::MessageDispositionType disposition{Structures::Enum::SaveOnly};
	Structures::Enum::CalendarItemUpdateOperationType meeting{Structures::Enum::SendToNone};
	bool suppress_read_receipts = false, skip_unchanged = false;
	bool task_regenerate = false;
	uint64_t *next_task = nullptr;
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
	/* Budget for the body texts of the changed items, see find_query */
	uint64_t max_bytes = 0;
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
E(GetSearchSuggestions);
E(GetServerTimeZones);
E(GetUserAvailability);
E(GetUserOofSettings);
E(SendItem);
E(SetUserOofSettings);
E(UpdateInboxRules);
#undef E
extern GX_EXPORT Structures::mResponseMessageType execute(Structures::mStartSearchSessionRequest &&, const context &);
extern GX_EXPORT Structures::mResponseMessageType execute(Structures::mEndSearchSessionRequest &&, const context &);
extern GX_EXPORT Structures::mExecuteSearchResponse execute(const Structures::mExecuteSearchRequest &, const context &, res_builder filter = nullptr, void *arg = nullptr);
extern GX_EXPORT sMoveCopyFolderResponse execute(const Structures::mBaseMoveCopyFolder &, const context &);
extern GX_EXPORT sMoveCopyItemResponse execute(const Structures::mBaseMoveCopyItem &, const context &);
extern GX_EXPORT Structures::sFolder update_folder(const context &, const Structures::sFolderSpec &, const folder_patch &);
extern GX_EXPORT std::vector<Structures::sAttachment> list_attachments(const context &, const Structures::sMessageEntryId &);
extern GX_EXPORT attachment_data get_attachment(const context &, const Structures::sAttachmentId &, const attachment_opts &);
extern GX_EXPORT Structures::sAttachmentId create_attachment(const context &, const Structures::sMessageEntryId &, const TPROPVAL_ARRAY &props);
extern GX_EXPORT void set_contact_photo(const context &, const Structures::sMessageEntryId &, std::string_view image, const char *mime, const char *filename);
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
extern GX_EXPORT void findpeople_search_recipient_history(const context &, const std::string &query, std::vector<Structures::tPersona> &out);
extern GX_EXPORT Structures::sItem update_item(const context &, const Structures::sBaseItemId &, const item_patch &, const update_opts &, uint32_t *conflicts = nullptr);
extern GX_EXPORT void task_state_touch(const context &, const std::string &dir, uint64_t mid, std::string_view field_uri, const Structures::sShape &, std::optional<Structures::sTaskState> &);

}
