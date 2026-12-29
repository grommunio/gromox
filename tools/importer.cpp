// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <unistd.h>
#include <utility>
#include <fmt/format.h>
#include <json/value.h>
#include <libHX/ctype_helper.h>
#include <libHX/endian.h>
#include <libHX/io.h>
#include <libHX/option.h>
#include <libHX/scope.hpp>
#include <gromox/exmdb_client.hpp>
#include <gromox/exmdb_rpc.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/genimport.hpp>
#include <gromox/json.hpp>
#include <gromox/mail.hpp>
#include <gromox/ruleproc.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/tie.hpp>
#include <gromox/util.hpp>
#include "staticnpmap.cpp"

using namespace gromox;
using namespace gi_dump;
using LLU = unsigned long long;

namespace {

struct ob_desc {
	enum mapi_object_type mapitype = MAPI_STORE;
	uint64_t nid = 0;
	parent_desc parent;
};

}

using propididmap_t = std::unordered_map<uint16_t, uint16_t>;

static const char *g_username, *g_anchor_folder_str;
static gi_folder_map_t g_folder_map;
static gi_name_map g_src_name_map;
static propididmap_t g_thru_name_map;
static uint8_t g_splice;
static uint64_t g_anchor_folder; /* GCV */
static unsigned int g_oexcl = 1, g_repeat_iter = 1;
static unsigned int g_do_delivery, g_skip_notif, g_skip_rules, g_update_goid;
static unsigned int g_continuous_mode, g_mrautoproc, g_mlog_level = MLOG_DEFAULT_LEVEL;

static constexpr generic_module g_dfl_svc_plugins[] = {
	{"libgxs_ruleproc.so", SVC_ruleproc},
};

static const char *strerror_eof(int e)
{
	return e != 0 ? strerror(e) : "EOF";
}

static constexpr HXoption g_options_table[] = {
	{nullptr, 'B', HXTYPE_STRING, &g_anchor_folder_str, nullptr, nullptr, 0, "Placement position for unanchored messages", "NAME"},
	{nullptr, 'D', HXTYPE_NONE, &g_do_delivery, nullptr, nullptr, 0, "Use delivery mode"},
	{nullptr, 'c', HXTYPE_NONE, &g_continuous_mode, {}, {}, 0, "Continuous operation mode (do not stop on errors)"},
	{nullptr, 'p', HXTYPE_NONE | HXOPT_INC, &g_show_props, nullptr, nullptr, 0, "Show properties in detail (if -t)"},
	{nullptr, 't', HXTYPE_NONE, &g_show_tree, nullptr, nullptr, 0, "Show tree-based analysis of the archive"},
	{nullptr, 'u', HXTYPE_STRING, {}, {}, {}, 0, "Username of store to import to", "EMAILADDR"},
	{nullptr, 'v', HXTYPE_NONE | HXOPT_INC, &g_verbose_create, nullptr, nullptr, 0, "Be more verbose"},
	{nullptr, 'x', HXTYPE_VAL, &g_oexcl, nullptr, nullptr, 0, "Disable O_EXCL like behavior for non-spliced folders"},
	{"loglevel", 0, HXTYPE_UINT, &g_mlog_level, {}, {}, {}, "Basic loglevel of the program", "N"},
	{"repeat", 0, HXTYPE_UINT, &g_repeat_iter, {}, {}, 0, "For testing purposes, import each message N times", "N"},
	{"skip-notif", 0, HXTYPE_NONE, &g_skip_notif, nullptr, nullptr, 0, "Skip emission of notifications (if -D)"},
	{"skip-rules", 0, HXTYPE_NONE, &g_skip_rules, nullptr, nullptr, 0, "Skip execution of rules (if -D)"},
	{"autoproc", 0, HXTYPE_NONE, &g_mrautoproc, {}, {}, 0, "Perform meeting request processing (development)"},
	{"update-goid", 0, HXTYPE_NONE, &g_update_goid, nullptr, nullptr, 0, "Rewrite a calendar item that has the same GlobalObjectId"},
	HXOPT_AUTOHELP,
	HXOPT_TABLEEND,
};

static void filter_folder_map(gi_folder_map_t &fmap)
{
	if (!g_public_folder)
		fmap.emplace(MAILBOX_FID_UNANCHORED, tgt_folder{false, g_anchor_folder != 0 ?
			g_anchor_folder : PRIVATE_FID_DRAFT, ""});
	else
		fmap.emplace(MAILBOX_FID_UNANCHORED, tgt_folder{false, g_anchor_folder != 0 ?
			g_anchor_folder : PUBLIC_FID_IPMSUBTREE, ""});
	for (auto &p : fmap)
		if (p.second.fid_to != MAILBOX_FID_UNANCHORED)
			p.second.fid_to = eid_t(1, p.second.fid_to);
}

static void validate_magic(const char *magic)
{
	if (memcmp(magic, "GXMT", 4) != 0 || !HX_isdigit(magic[4]) ||
	    !HX_isdigit(magic[5]) || !HX_isdigit(magic[6]) ||
	    !HX_isdigit(magic[7]))
		throw YError("PG-1127: Unrecognized input format. GXMT0005 file signature is missing.");
	if (memcmp(&magic[4], "0005", 4) == 0)
		return;
	throw YError("PG-1127: Input is from an unsupported version. "
		"Observed signature \"%.8s\", but only \"GXMT0005\" is understood.", magic);
}

static int exm_read_base_maps()
{
	errno = 0;
	char magic[8];
	auto ret = HXio_fullread(STDIN_FILENO, magic, std::size(magic));
	if (ret == 0)
		return 0;
	if (ret < 0 || static_cast<size_t>(ret) != std::size(magic))
		throw YError("PG-1126: %s", strerror_eof(errno));
	validate_magic(magic);
	ret = HXio_fullread(STDIN_FILENO, &g_splice, sizeof(g_splice));
	if (ret < 0 || static_cast<size_t>(ret) != sizeof(g_splice))
		throw YError("PG-1120: %s", strerror_eof(errno));
	ret = HXio_fullread(STDIN_FILENO, &magic[0], 1);
	if (ret < 0 || static_cast<size_t>(ret) != 1)
		throw YError("PG-1124: %s", strerror_eof(errno));
	if (g_splice && g_public_folder && magic[0] != 1)
		throw YError("PG-1125: Cannot satisfy splice request. The target is a public store, but input is from a private store."
			" Remove the -s option from your kdb2mt/pff2mt command and retry.");
	else if (g_splice && !g_public_folder && magic[0] != 0)
		throw YError("PG-1128: Cannot satisfy splice request. The target is a private store, but input is from a public store."
			" Remove the -s option from your kdb2mt/pff2mt command and retry.");

	uint64_t xsize = 0;
	errno = 0;
	ret = HXio_fullread(STDIN_FILENO, &xsize, sizeof(xsize));
	if (ret < 0 || static_cast<size_t>(ret) != sizeof(xsize))
		throw YError("PG-1001: %s", strerror_eof(errno));
	xsize = le64_to_cpu(xsize);
	auto buf = std::make_unique<char[]>(xsize);
	errno = 0;
	ret = HXio_fullread(STDIN_FILENO, buf.get(), xsize);
	if (ret < 0 || static_cast<size_t>(ret) != xsize)
		throw YError("PG-1002: %s", strerror_eof(errno));
	gi_folder_map_read(buf.get(), xsize, g_folder_map);
	gi_dump_folder_map(g_folder_map);
	filter_folder_map(g_folder_map);
	if (g_show_props)
		fprintf(stderr, "Folder map adjusted (for a %s store):\n", g_public_folder ? "public" : "private");
	gi_dump_folder_map(g_folder_map);

	errno = 0;
	ret = HXio_fullread(STDIN_FILENO, &xsize, sizeof(xsize));
	if (ret < 0 || static_cast<size_t>(ret) != sizeof(xsize))
		throw YError("PG-1003: %s", strerror_eof(errno));
	xsize = std::min(le64_to_cpu(xsize), static_cast<uint64_t>(UINT64_MAX));
	buf = std::make_unique<char[]>(xsize);
	ret = HXio_fullread(STDIN_FILENO, buf.get(), xsize);
	if (ret < 0 || static_cast<size_t>(ret) != xsize)
		throw YError("PG-1004: %s", strerror_eof(errno));
	gi_name_map_read(buf.get(), xsize, g_src_name_map);
	gi_dump_name_map(g_src_name_map);
	return 1;
}

static void exm_adjust_staticprops(TPROPVAL_ARRAY &props)
{
	/*
	 * The WRITE_MESSAGE RPC has certain constraints, mostly centered
	 * around computed properties (cf.
	 * exmdb_provider:common_util_set_properties) and would reject
	 * messages. Apply the same substitutions here that
	 * exmdb_server_set_instance_properties would do.
	 */
	auto mfp = props.get<uint32_t>(PR_MESSAGE_FLAGS);
	uint32_t mf = mfp != nullptr ? *mfp : 0;
	static constexpr std::pair<unsigned int, unsigned int> xmap[] = {
		{MSGFLAG_READ, PR_READ},
		{MSGFLAG_ASSOCIATED, PR_ASSOCIATED},
		{MSGFLAG_RN_PENDING, PR_READ_RECEIPT_REQUESTED},
		{MSGFLAG_NRN_PENDING, PR_NON_RECEIPT_NOTIFICATION_REQUESTED},
	};
	for (const auto &e : xmap)
		if (mf & e.first && props.set(e.second, &byte_value_one) == ecServerOOM)
			throw std::bad_alloc();
}

static void exm_adjust_namedprops(TPROPVAL_ARRAY &props)
{
	if (g_username == nullptr)
		return;
	for (size_t i = 0; i < props.count; ++i) {
		auto old_tag = props.ppropval[i].proptag;
		if (!is_nameprop_id(PROP_ID(old_tag)))
			continue;
		auto thru_iter = g_thru_name_map.find(PROP_ID(old_tag));
		if (thru_iter != g_thru_name_map.end()) {
			props.ppropval[i].proptag = PROP_TAG(PROP_TYPE(old_tag), thru_iter->second);
			continue;
		}
		auto name_iter = g_src_name_map.find(old_tag);
		if (name_iter == g_src_name_map.end())
			name_iter = g_src_name_map.find(CHANGE_PROP_TYPE(old_tag, PT_UNSPECIFIED));
		if (name_iter == g_src_name_map.end()) {
			fprintf(stderr, "gromox-import: broken input stream does not specify namedpropinfo for tag %xh.\n", old_tag);
			continue;
		}
		auto new_id = gi_resolve_namedprop(name_iter->second);
		props.ppropval[i].proptag = PROP_TAG(PROP_TYPE(old_tag), new_id);
		g_thru_name_map.emplace(PROP_ID(old_tag), new_id);
	}
}

static void exm_adjust_propids(MESSAGE_CONTENT &);
static void exm_adjust_propids(ATTACHMENT_CONTENT &ac)
{
	exm_adjust_staticprops(ac.proplist);
	exm_adjust_namedprops(ac.proplist);
	if (ac.pembedded != nullptr)
		exm_adjust_propids(*ac.pembedded);
}

static void exm_adjust_propids(MESSAGE_CONTENT &mc)
{
	exm_adjust_staticprops(mc.proplist);
	exm_adjust_namedprops(mc.proplist);
	if (mc.children.prcpts != nullptr)
		for (auto &rcpt : *mc.children.prcpts) {
			exm_adjust_staticprops(rcpt);
			exm_adjust_namedprops(rcpt);
		}
	if (mc.children.pattachments != nullptr)
		for (auto &at : *mc.children.pattachments)
			exm_adjust_propids(at);
}

static void exm_folder_adjust(TPROPVAL_ARRAY &props)
{
	/*
	 * exmdb_server_create_folder only allows two types,
	 * upgrade everything else for best import.
	 */
	auto ft = props.get<uint32_t>(PR_FOLDER_TYPE);
	if (ft != nullptr && *ft != FOLDER_GENERIC && *ft != FOLDER_SEARCH)
		*ft = FOLDER_GENERIC;
	exm_adjust_staticprops(props);
	exm_adjust_namedprops(props);
}

/**
 * @o_excl:	Enforce that we are the first to create the folder, just like
 * 		open(2)'s %O_EXCL flag.
 */
static int exm_create_folder(uint64_t parent_fld, TPROPVAL_ARRAY *props,
    bool o_excl, uint64_t *new_fld_id)
{
	uint64_t change_num = 0;
	props->erase(PidTagFolderId);
	if (!exmdb_client->allocate_cn(g_storedir, &change_num)) {
		fprintf(stderr, "exm: allocate_cn(fld) RPC failed\n");
		return -EIO;
	}
	if (!props->has(PR_LAST_MODIFICATION_TIME)) {
		auto last_time = rop_util_current_nttime();
		auto ret = props->set(PR_LAST_MODIFICATION_TIME, &last_time);
		if (ret == ecServerOOM)
			return -ENOMEM;
		else if (ret != ecSuccess)
			return -EIO;
	}
	auto err = props->set(PidTagParentFolderId, &parent_fld);
	if (err == ecServerOOM)
		return -ENOMEM;
	else if (err != ecSuccess)
		return -EIO;
	auto ret = exm_set_change_keys(props, change_num);
	if (ret != 0) {
		fprintf(stderr, "exm: tpropval: %s\n", strerror(-ret));
		return ret;
	}
	auto dn = props->get<const char>(PR_DISPLAY_NAME);
	if (!o_excl && dn != nullptr) {
		if (!exmdb_client->get_folder_by_name(g_storedir,
		    parent_fld, dn, new_fld_id)) {
			fprintf(stderr, "exm: get_folder_by_name \"%s\" RPC/network failed\n", dn);
			return -EIO;
		}
		if (*new_fld_id != 0)
			return 0;
	}
	if (dn == nullptr)
		dn = "";
	if (!exmdb_client->create_folder(g_storedir, CP_ACP, props, new_fld_id, &err)) {
		fprintf(stderr, "exm: create_folder_by_properties \"%s\" RPC failed\n", dn);
		return -EIO;
	} else if (err != ecSuccess) {
		fprintf(stderr, "exm: create_folder_by_properties \"%s\" RPC failed: %s\n",
			dn, mapi_strerror(err));
		return -EIO;
	} else if (*new_fld_id == 0) {
		fprintf(stderr, "exm: Could not create folder \"%s\". "
			"Either it already existed or some there was some other unspecified problem.\n", dn);
		return -EEXIST;
	} else if (g_verbose_create) {
		fprintf(stderr, "exm: Created folder \"%s\" (fid=0x%llx)\n", dn,
			LLU{eid_t(*new_fld_id).gcv()});
	}
	return 0;
}

static int exm_folder(const ob_desc &obd, TPROPVAL_ARRAY &props,
    const std::vector<PERMISSION_DATA> &perms)
{
	if (g_show_tree) {
		fprintf(stderr, "exm: Folder %llxh (parent=%llxh)\n",
			LLU{obd.nid}, LLU{obd.parent.folder_id});
		if (g_show_props)
			gi_print(0, props, ee_get_propname);
	}
	if (g_username == nullptr) {
		g_folder_map.try_emplace(obd.nid, tgt_folder{false, obd.nid});
		return 0;
	}
	exm_folder_adjust(props);

	auto current_it  = g_folder_map.find(obd.nid);
	auto parent_it   = g_folder_map.find(obd.parent.folder_id);
	uint64_t new_fid = 0;

	if (current_it != g_folder_map.end() && current_it->second.create) {
		/*
		 * #1. Instruction to create folder beneath @fid_to
		 * such as NID_ROOT_FOLDER =>
		 * {true, IPMSUBTREE/UNANCHORED, "Import of ..."}
		 */
		if (props.set(PR_DISPLAY_NAME, current_it->second.create_name.c_str()) == ecServerOOM)
			throw std::bad_alloc();
		auto fid_to = current_it->second.fid_to;
		if (fid_to == MAILBOX_FID_UNANCHORED)
			fid_to = eid_t(1, g_anchor_folder);
		auto ret = exm_create_folder(fid_to, &props, g_oexcl, &new_fid);
		if (ret < 0) {
			fprintf(stderr, "exm: folder for input object %llxh could not be created\n", LLU{obd.nid});
			return ret;
		}
		if (new_fid != 0) {
			if (g_show_tree)
				fprintf(stderr, "Updated mapping {%llxh -> %llxh}\n", LLU{obd.nid}, LLU{new_fid});
			current_it->second.create = false;
			current_it->second.fid_to = new_fid;
		}
		return exm_permissions(new_fid, perms);
	} else if (current_it != g_folder_map.end() && !current_it->second.create) {
		/*
		 * #2. Instruction to splice @nid onto @fid_to (preexisting folder)
		 * such as 0x8062 => {false, WASTEBASKET}.
		 *
		 * Nothing needs to be done.
		 * Subobjects will enter case #3.
		 */
		const auto &fid_to = current_it->second.fid_to;
		if (fid_to == MAILBOX_FID_UNANCHORED)
			return 0;
		return exm_permissions(fid_to, perms);
	} else if (parent_it != g_folder_map.end()) {
		/*
		 * #3. The parent appears in the folder map.
		 * Create or reuse (depending on splice) "subfolder of e.g. wastebasket".
		 */
		auto ret = exm_create_folder(parent_it->second.fid_to,
			   &props, !g_splice && g_oexcl, &new_fid);
		if (ret < 0) {
			fprintf(stderr, "exm: folder for input object %llxh could not be created\n", LLU{obd.nid});
			return ret;
		}
		if (new_fid != 0) {
			/* Make subobjects (seen later) to take exm_folder case #3/exm_messages case #n. */
			if (g_show_tree)
				fprintf(stderr, "exm: Learned new folder {%llxh -> %llxh}\n",
					LLU{obd.nid}, LLU{new_fid});
			g_folder_map.try_emplace(obd.nid, tgt_folder{false, new_fid});
		}
		return exm_permissions(new_fid, perms);
	}
	fprintf(stderr, "exm: No known placement method for NID %llxh, skipping.\n", LLU{obd.nid});
	return 0;
}

/* PidLidGlobalObjectId as stored on this message, after named-prop remap. */
static proptag_t exm_calendar_goid_tag()
{
	for (const auto &entry : g_src_name_map) {
		const auto &name = entry.second;
		if (name.kind != MNID_ID || name.lid != PidLidGlobalObjectId ||
		    name.guid != PSETID_Meeting)
			continue;
		auto thru = g_thru_name_map.find(PROP_ID(entry.first));
		if (thru == g_thru_name_map.end())
			return 0;
		return PROP_TAG(PT_BINARY, thru->second);
	}
	return 0;
}

/* First calendar message with this GlobalObjectId, or 0 when none exists. */
static int exm_find_goid(eid_t folder, proptag_t goid_tag,
    const BINARY *goid, uint64_t *mid)
{
	*mid = 0;
	RESTRICTION_PROPERTY rprop;
	rprop.relop = RELOP_EQ;
	rprop.proptag = goid_tag;
	rprop.propval.proptag = goid_tag;
	rprop.propval.pvalue = deconst(goid);
	RESTRICTION rst;
	rst.rt = RES_PROPERTY;
	rst.prop = &rprop;
	uint32_t table_id = 0, row_count = 0;
	if (!exmdb_client->load_content_table(g_storedir, CP_UTF8, folder,
	    nullptr, TABLE_FLAG_NONOTIFICATIONS, &rst, nullptr,
	    &table_id, &row_count)) {
		fprintf(stderr, "exm: load_content_table RPC failed\n");
		return -EIO;
	}
	auto unload = HX::make_scope_exit([&]() {
		exmdb_client->unload_table(g_storedir, table_id);
	});
	if (row_count == 0)
		return 0;
	proptag_t tags[] = {PidTagMid};
	TARRAY_SET rows{};
	if (!exmdb_client->query_table(g_storedir, nullptr, CP_UTF8, table_id,
	    proptag_cspan(tags, 1), 0, 1, &rows)) {
		fprintf(stderr, "exm: query_table RPC failed\n");
		return -EIO;
	}
	if (rows.count == 0 || rows.pparray == nullptr || rows.pparray[0] == nullptr)
		return 0;
	auto found = rows.pparray[0]->get<uint64_t>(PidTagMid);
	if (found == nullptr)
		return 0;
	*mid = *found;
	return 0;
}

static int exm_create_msg(eid_t parent_fld, MESSAGE_CONTENT *ctnt,
    const std::string &im_repr, Json::Value &digest)
{
	uint64_t msg_id = 0, change_num = 0;
	bool replaced = false;
	if (g_update_goid && !g_public_folder &&
	    parent_fld.raw() == eid_t(1, PRIVATE_FID_CALENDAR).raw()) {
		auto goid_tag = exm_calendar_goid_tag();
		auto goid = goid_tag != 0 ? ctnt->proplist.get<const BINARY>(goid_tag) : nullptr;
		if (goid != nullptr && goid->cb != 0 && goid->pb != nullptr) {
			auto iret = exm_find_goid(parent_fld, goid_tag, goid, &msg_id);
			if (iret != 0)
				return iret;
			replaced = msg_id != 0;
		}
	}
	if (!replaced &&
	    !exmdb_client->allocate_message_id(g_storedir, parent_fld, &msg_id)) {
		fprintf(stderr, "exm: allocate_message_id RPC failed (timeout?)\n");
		return -EIO;
	}
	if (!exmdb_client->allocate_cn(g_storedir, &change_num)) {
		fprintf(stderr, "exm: allocate_cn(msg) RPC failed\n");
		return -EIO;
	}
	ec_error_t ret;
	if ((ret = ctnt->proplist.set(PidTagMid, &msg_id)) != ecSuccess) {
		fprintf(stderr, "exm: tpropval: %s\n", mapi_strerror(ret));
		return ece2nerrno(ret);
	}
	auto iret = exm_set_change_keys(&ctnt->proplist, change_num);
	if (iret != 0) {
		fprintf(stderr, "exm: tpropval: %s\n", strerror(-iret));
		return iret;
	}
	/*
	 * midstr can be (almost) anything we want, the name is not
	 * interpreted. But it should be chosen such that it does not collide
	 * with a different process. A GUID fits that easily.
	 *
	 * Unlike attachments, the content of eml files is expected to be
	 * different (look at all those timestamps in Date:, Received:, etc.),
	 * so no effort is made to hash the content―which also conveniently
	 * does away with the issue of multiple processes trying to potentially
	 * vivify the same filename-derived-from-same-content.
	 */
	std::string djson;
	if (im_repr.size() > 0) {
		char guidtxt[GUIDSTR_SIZE]{};
		GUID::random_new().to_str(guidtxt, std::size(guidtxt), 32);
		auto midstr = fmt::format("R-{}/{}", &guidtxt[30], guidtxt);
		digest["file"] = midstr;
		if (!exmdb_client->imapfile_write(g_storedir, "eml",
		    midstr.c_str(), im_repr.c_str())) {
			fprintf(stderr, "exm: imapfile_write RPC failed\n");
			return -EIO;
		}
		djson = json_to_str(digest);
		digest.removeMember("file");
	}

	uint64_t outmid = 0, outcn = 0;
	if (!exmdb_client->write_message(g_storedir, CP_UTF8, parent_fld,
	    ctnt, djson.c_str(), &outmid, &outcn, &ret)) {
		fprintf(stderr, "exm: write_message RPC failed\n");
		return -EIO;
	} else if (ret != ecSuccess) {
		fprintf(stderr, "exm: write_message: %s\n", mapi_strerror(ret));
		return -EIO;
	} else if (g_verbose_create) {
		fprintf(stderr, "%s f%llu:m%llu\n",
			replaced ? "Updated existing message" : "Created new message",
			LLU{parent_fld.gcv()},
			LLU{eid_t(outmid).gcv()});
	}
	return 0;
}

static int exm_deliver_msg(const char *target, MESSAGE_CONTENT *ct,
    const std::string &im_repr, Json::Value &digest, unsigned int mode)
{
	auto ts = rop_util_current_nttime();
	auto ret = ct->proplist.set(PR_MESSAGE_DELIVERY_TIME, &ts);
	if (ret != ecSuccess)
		return ece2nerrno(ret);
	uint64_t folder_id = 0, msg_id = 0;
	uint32_t r32 = 0;
	uint64_t change_num = 0;
	if (!exmdb_client->allocate_cn(g_storedir, &change_num)) {
		fprintf(stderr, "exm: allocate_cn(msg)[delivery] RPC failed\n");
		return -EIO;
	}
	auto iret = exm_set_change_keys(&ct->proplist, change_num);
	if (iret != 0) {
		fprintf(stderr, "exm: tpropval: %s\n", strerror(-iret));
		return iret;
	}
	char guidtxt[GUIDSTR_SIZE]{};
	GUID::random_new().to_str(guidtxt, std::size(guidtxt), 32);
	auto midstr = fmt::format("R-{}/{}", &guidtxt[30], guidtxt);
	digest["file"] = midstr;
	if (!exmdb_client->imapfile_write(g_storedir, "eml",
	    midstr.c_str(), im_repr.c_str())) {
		fprintf(stderr, "exm: imapfile_write RPC failed\n");
		return -EIO;
	}
	auto djson = json_to_str(digest);
	digest.removeMember("file");
	if (!exmdb_client->deliver_message(g_storedir, ENVELOPE_FROM_NULL,
	    target, CP_ACP, mode, ct, djson.c_str(), &folder_id, &msg_id, &r32)) {
		fprintf(stderr, "exm: deliver_message RPC failed: code %u\n",
		        r32);
		return -EIO;
	}

	auto dm_status = static_cast<deliver_message_result>(r32);
	switch (dm_status) {
	case deliver_message_result::result_ok:
		if (g_verbose_create)
			fprintf(stderr, "Created/delivered new message 0x%llx:0x%llx\n",
				LLU{eid_t(folder_id).gcv()},
				LLU{eid_t(msg_id).gcv()});
		break;
	case deliver_message_result::result_error:
		fprintf(stderr, "Message rejected - unspecified reason\n");
		return EXIT_FAILURE;
	case deliver_message_result::mailbox_full_bysize:
		fprintf(stderr, "Message rejected - mailbox has reached quota limit");
		return EXIT_FAILURE;
	case deliver_message_result::mailbox_full_bymsg:
		fprintf(stderr, "Message rejected - mailbox has reached maximum message count (cf. exmdb_provider.cfg:max_store_message_count)");
		return EXIT_FAILURE;
	case deliver_message_result::partial_completion:
		fprintf(stderr, "Partial completion - The server could not save all of the message (wrong permissions/disk full/...)\n");
		return EXIT_FAILURE;
	}
	if (msg_id == 0) {
		fprintf(stderr, "deliver_message RPC did not give us a message_id -- not executing any rules.\n");
		return EXIT_SUCCESS;
	}
	fprintf(stderr, "Running rule processor...\n");
	auto err = exmdb_local_rules_execute(g_storedir, ENVELOPE_FROM_NULL,
	           target, folder_id, msg_id, mode);
	if (err != ecSuccess) {
		fprintf(stderr, "Rule execution not successful: %s\n", mapi_strerror(err));
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int exm_message(const ob_desc &obd, MESSAGE_CONTENT &ctnt,
    const std::string &im_repr)
{
	if (g_show_tree) {
		fprintf(stderr, "exm: Message %llxh (parent=%llxh)",
			LLU{obd.nid}, LLU{obd.parent.folder_id});
		if (im_repr.size() > 0)
			fprintf(stderr, " [RFC5322: %zu bytes]", im_repr.size());
		fprintf(stderr, "\n");
	}
	if (g_show_tree && g_show_props)
		gi_print(0, ctnt, ee_get_propname);
	auto folder_it = g_folder_map.find(obd.parent.folder_id);
	if (!g_do_delivery && folder_it == g_folder_map.end()) {
		fprintf(stderr, "PF-1123: unknown parent folder %llxh\n",
		        static_cast<unsigned long long>(obd.parent.folder_id));
		return 0;
	}
	exm_adjust_propids(ctnt);
	if (g_show_tree && g_show_props) {
		tree(0);
		tlog("adjusted properties:\n");
		gi_print(0, ctnt, ee_get_propname);
	}
	if (g_username == nullptr)
		return 0;

	Json::Value digest;
	if (im_repr.size() > 0) {
		vmime::message vmail;
		auto vpctx = vmail_default_parsectx();
		vmail.parse(vpctx, im_repr);
		auto ret = vmail_to_digest(im_repr, vmail, digest);
		if (ret <= 0) {
			fprintf(stderr, "Failed to produce JDigest for RFC5322 block\n");
			return -EIO;
		}
	}

	if (!g_do_delivery) {
		for (auto i = 0U; i < g_repeat_iter; ++i) {
			if (i > 0 && i % 1024 == 0)
				fprintf(stderr, "importer repeat cycle %u/%u\n", i, g_repeat_iter);
			auto fid_to = folder_it->second.fid_to;
			if (fid_to == MAILBOX_FID_UNANCHORED)
				fid_to = g_anchor_folder;
			auto ret = exm_create_msg(fid_to, &ctnt, im_repr, digest);
			if (ret != EXIT_SUCCESS)
				return ret;
		}
		return EXIT_SUCCESS;
	}
	unsigned int mode = DELIVERY_DO_RULES_CL | DELIVERY_DO_NOTIF_CL;
	if (g_mrautoproc)
		mode |= DELIVERY_DO_MRAUTOPROC;
	if (g_skip_rules)
		mode &= ~DELIVERY_DO_RULES_CL;
	if (g_skip_notif)
		mode &= ~DELIVERY_DO_NOTIF_CL;
	for (auto i = 0U; i < g_repeat_iter; ++i) {
		if (i > 0 && i % 1024 == 0)
			fprintf(stderr, "importer repeat cycle %u/%u\n", i, g_repeat_iter);
		auto ret = exm_deliver_msg(g_username, &ctnt, im_repr,
		           digest, mode);
		if (ret != EXIT_SUCCESS)
			return ret;
	}
	return EXIT_SUCCESS;
}

static int exm_packet(const void *buf, size_t bufsize)
{
	EXT_PULL ep;
	ep.init(buf, bufsize, zalloc, EXT_FLAG_WCOUNT);
	ob_desc obd;
	uint32_t type = 0, parent_type = 0;
	if (ep.g_uint32(&type) != pack_result::ok ||
	    ep.g_uint64(&obd.nid) != pack_result::ok)
		throw YError("PG-1121");
	if (ep.g_uint32(&parent_type) != pack_result::success ||
	    ep.g_uint64(&obd.parent.folder_id) != pack_result::ok)
		throw YError("PG-1116");
	if (type == GXMT_NAMEDPROP) {
		PROPERTY_NAME propname{};
		if (ep.g_propname(&propname) != pack_result::success)
			throw YError("PG-1138");
		g_src_name_map.insert_or_assign(obd.nid, std::move(propname));
		return 0;
	}
	obd.mapitype = static_cast<enum mapi_object_type>(type);
	obd.parent.type = static_cast<enum mapi_object_type>(parent_type);
	if (obd.mapitype == MAPI_FOLDER && g_do_delivery) {
		return 0;
	} else if (obd.mapitype == MAPI_FOLDER) {
		TPROPVAL_ARRAY props{};
		auto cl_0 = HX::make_scope_exit([&]() { tpropval_array_free_internal(&props); });
		if (ep.g_tpropval_a(&props) != pack_result::ok)
			throw YError("PG-1118");
		uint64_t acl_items = 0;
		if (ep.g_uint64(&acl_items) != pack_result::ok)
			throw YError("PG-1132");
		std::vector<PERMISSION_DATA> perms;
		for (uint64_t i = 0; i < acl_items; ++i) {
			PERMISSION_DATA d;
			if (ep.g_permission_data(&d) != pack_result::ok)
				throw YError("PG-1129");
			if (d.flags == ROW_ADD)
				perms.emplace_back(std::move(d));
			else
				fprintf(stderr, "ACE not of type ROW_ADD, ignoring\n");
		}
		auto ret = exm_folder(obd, props, perms);
		if (ret < 0)
			throw YError("PG-1122: %s", strerror(-ret));
		return 0;
	} else if (obd.mapitype == MAPI_MESSAGE) {
		MESSAGE_CONTENT ctnt{};
		auto cl_0 = HX::make_scope_exit([&]() { message_content_free_internal(&ctnt); });
		if (ep.g_msgctnt(&ctnt) != pack_result::ok)
			throw YError("PG-1119");
		std::string im_std, reserved;
		if (ep.g_str(&im_std) != pack_result::ok ||
		    ep.g_str(&reserved) != pack_result::ok)
			throw YError("PG-1113");
		reserved = {};
		return exm_message(obd, ctnt, im_std);
	}
	throw YError("PG-1117: unknown obd.mapitype %u", static_cast<unsigned int>(obd.mapitype));
}

static void gi_dump_thru_map(const propididmap_t &map)
{
	if (!g_show_props)
		return;
	fprintf(stderr, "propid-to-propid map (%zu entries):\n", map.size());
	fprintf(stderr, "\t# src propid <-> dst propid:\n");
	for (const auto &[from, to] : map)
		fprintf(stderr, "\t%04xh <-> %04xh\n", from, to);
}

int main(int argc, char **argv) try
{
	HXopt6_auto_result argp;
	setvbuf(stdout, nullptr, _IOLBF, 0);
	if (HX_getopt6(g_options_table, argc, argv, &argp,
	    HXOPT_USAGEONERR | HXOPT_ITER_OPTS) != HXOPT_ERR_SUCCESS)
		return EXIT_FAILURE;
	for (int i = 0; i < argp.nopts; ++i)
		if (argp.desc[i]->sh == 'u')
			g_username = argp.oarg[i];
	if (g_username == nullptr)
		fprintf(stderr, "No username (-u) was given. The importer will operate in read-only mode.\n");
	mlog_init(nullptr, nullptr, g_mlog_level, nullptr);
	setup_utf8_locale();
	if (g_continuous_mode)
		fprintf(stderr, "Continuous mode has been selcted: On errors, the import will NOT abort\n");
	if (g_do_delivery && g_anchor_folder != 0)
		fprintf(stderr, "gromox-import: -B option has no effect when -D is used\n");
	if (iconv_validate() != 0)
		return EXIT_FAILURE;
	service_init({nullptr, g_dfl_svc_plugins, 1});
	auto cl_1 = HX::make_scope_exit(service_stop);
	if (service_run() != 0) {
		fprintf(stderr, "service_run: failed\n");
		return EXIT_FAILURE;
	}
	textmaps_init();
	if (g_username != nullptr && gi_setup_by_user(g_username) != EXIT_SUCCESS)
		return EXIT_FAILURE;
	if (gi_startup_client() != EXIT_SUCCESS)
		return EXIT_FAILURE;
	auto cl_0 = HX::make_scope_exit(gi_shutdown);
	if (g_anchor_folder_str == nullptr) {
		/* g_public_folder populated by gi_setup* */
		if (g_public_folder) {
			fprintf(stderr, "You must specify -B when importing to public stores\n");
			return EXIT_FAILURE;
		}
		g_anchor_folder = PRIVATE_FID_DRAFT;
	} else {
		g_anchor_folder = gi_lookup_eid_any_way(g_storedir, g_anchor_folder_str).gcv();
		if (g_anchor_folder == 0) {
			fprintf(stderr, "Folder not recognized/found: \"%s\"\n", g_anchor_folder_str);
			return EXIT_FAILURE;
		}
	}
	if (exm_read_base_maps() == 0)
		return EXIT_SUCCESS;
	int iret = EXIT_SUCCESS;
	while (true) {
		uint64_t xsize = 0;
		errno = 0;
		auto ret = HXio_fullread(STDIN_FILENO, &xsize, sizeof(xsize));
		if (ret == 0)
			break;
		else if (ret < 0 || static_cast<size_t>(ret) != sizeof(xsize))
			throw YError("PG-1005: %s", strerror_eof(errno));
		xsize = std::min(le64_to_cpu(xsize), UINT64_MAX);
		auto buf = std::make_unique<char[]>(xsize);
		errno = 0;
		ret = HXio_fullread(STDIN_FILENO, buf.get(), xsize);
		if (ret < 0 || static_cast<size_t>(ret) != xsize)
			throw YError("PG-1006: %s", strerror_eof(errno));
		auto pkret = exm_packet(buf.get(), xsize);
		if (pkret != EXIT_SUCCESS && !g_continuous_mode) {
			iret = pkret;
			break;
		}
	}
	gi_dump_thru_map(g_thru_name_map);
	return iret;
} catch (const std::exception &e) {
	fprintf(stderr, "gromox-import: Exception: %s\n", e.what());
	return EXIT_FAILURE;
}
