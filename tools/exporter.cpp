// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>
#include <libHX/endian.h>
#include <libHX/io.h>
#include <libHX/option.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/config_file.hpp>
#include <gromox/exmdb_client.hpp>
#include <gromox/genimport.hpp>
#include <gromox/ical.hpp>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/paths.h>
#include <gromox/svc_loader.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/tnef.hpp>
#include <gromox/vcard.hpp>
#include "mbop.hpp"

using namespace std::string_literals;
using namespace gromox;

#include "mbop_walk.cpp"
#include "staticnpmap.cpp"

using namespace gi_dump;
using LLU = unsigned long long;

enum {
	EXPORT_MAIL,
	EXPORT_ICAL,
	EXPORT_VCARD,
	EXPORT_GXMT,
	EXPORT_TNEF,
};

static std::shared_ptr<config_file> g_config_file;
static const char *g_username;
static unsigned int g_export_mode = EXPORT_MAIL, g_mlog_level = MLOG_DEFAULT_LEVEL;
static unsigned int g_recursive, g_associated, g_splice;
/* Objects that could not be read and are missing from the output */
static unsigned int g_objects_failed;
static constexpr HXoption g_options_table[] = {
	{nullptr, 'a', HXTYPE_NONE, &g_associated, nullptr, nullptr, 0, "Include Associated Messages (FAI) in the export"},
	{nullptr, 'p', HXTYPE_NONE | HXOPT_INC, &g_show_props, nullptr, nullptr, 0, "Show properties in detail (if -t)"},
	{nullptr, 'r', HXTYPE_NONE, &g_recursive, {}, {}, 0, "Export folders recursively"},
	{nullptr, 's', HXTYPE_NONE, &g_splice, {}, {}, 0, "Splice objects into existing store hierarchy"},
	{nullptr, 't', HXTYPE_NONE, &g_show_tree, nullptr, nullptr, 0, "Show tree-based analysis of the archive"},
	{nullptr, 'u', HXTYPE_STRING, {}, {}, {}, 0, "Username of store to export from", "EMAILADDR"},
	{"ical", 0, HXTYPE_VAL, &g_export_mode, nullptr, nullptr, EXPORT_ICAL, "Export as calendar object"},
	{"loglevel", 0, HXTYPE_UINT, &g_mlog_level, {}, {}, {}, "Basic loglevel of the program", "N"},
	{"mail", 0, HXTYPE_VAL, &g_export_mode, nullptr, nullptr, EXPORT_MAIL, "Export as RFC5322 mail"},
	{"mt", 0, HXTYPE_VAL, &g_export_mode, nullptr, nullptr, EXPORT_GXMT, "Export as Gromox mailbox transfer format"},
	{"tnef", 0, HXTYPE_VAL, &g_export_mode, nullptr, nullptr, EXPORT_TNEF, "Export as TNEF object"},
	{"vcard", 0, HXTYPE_VAL, &g_export_mode, nullptr, nullptr, EXPORT_VCARD, "Export as vCard object"},
	HXOPT_AUTOHELP,
	HXOPT_TABLEEND,
};

static bool cu_get_propids(std::span<const property_name> names, PROPID_ARRAY *ids)
{
	return exmdb_client_remote::get_named_propids(g_storedir,
	       false, names, ids);
}

static BOOL cu_get_propname(propid_t propid, PROPERTY_NAME **name) try
{
	PROPNAME_ARRAY names = {};
	if (!exmdb_client_remote::get_named_propnames(g_storedir,
	    {&propid, 1}, &names) || names.size() != 1)
		return false;
	*name = &names.ppropname[0];
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2238: ENOMEM");
	return false;
}

static void terse_help()
{
	fprintf(stderr, "Usage: gromox-exm2eml -u source@mbox.de msgid >dump.eml\n");
	fprintf(stderr, "       gromox-exm2mt -u source@mbox.de msgid >dump.mt\n");
}

static constexpr generic_module g_dfl_svc_plugins[] =
	{{"libgxs_mysql_adaptor.so", SVC_mysql_adaptor}};

static constexpr cfg_directive exm2eml_cfg_defaults[] = {
	{"config_file_path", PKGSYSCONFDIR},
	{"data_path", PKGDATADIR},
	{"x500_org_name", "Gromox default"},
	CFG_TABLE_END,
};

static int fetch_as_instance(const char *idstr, std::string &log_id,
    eid_t &msg_id, MESSAGE_CONTENT &ctnt)
{
	char *sep = nullptr;
	eid_t folder_id(1, strtoull(idstr, &sep, 0));
	if (sep == nullptr || sep == idstr || *sep != ':') {
		fprintf(stderr, "Could not parse part of \"%s\" as a folder ID\n", idstr);
		return -1;
	}
	log_id = idstr;
	idstr  = sep + 1;
	msg_id = eid_t(1, strtoull(idstr, &sep, 0));
	if (sep == nullptr || sep == idstr || *sep != '\0') {
		fprintf(stderr, "Could not parse \"%s\" as a message ID\n", idstr);
		return -1;
	}
	uint32_t inst_id = 0;
	if (!exmdb_client_remote::load_message_instance(g_storedir,
	    nullptr, CP_UTF8, false, folder_id, msg_id, &inst_id)) {
		fprintf(stderr, "RPC load_message_instance rejected; probably message not found.\n");
		return -1;
	}
	auto cl_6 = HX::make_scope_exit([&]() { exmdb_client_remote::unload_instance(g_storedir, inst_id); });
	if (!exmdb_client_remote::read_message_instance(g_storedir,
	    inst_id, &ctnt)) {
		fprintf(stderr, "The RPC was rejected for an unspecified reason.\n");
		return -1;
	}
	return 0;
}

static int fetch_message(const char *idstr, std::string &log_id, eid_t &msg_id,
    message_content *&ctnt)
{
	char *sep = nullptr;
	msg_id = eid_t(1, strtoull(idstr, &sep, 0));
	if (sep == nullptr || sep == idstr || *sep != '\0') {
		fprintf(stderr, "Could not parse \"%s\" as a message ID\n", idstr);
		return -1;
	}
	log_id = g_storedir_s + ":m" + std::to_string(msg_id.gcv());
	if (!exmdb_client_remote::read_message(g_storedir, nullptr, CP_UTF8,
	    msg_id, &ctnt)) {
		fprintf(stderr, "The RPC was rejected for an unspecified reason.\n");
		return -1;
	}
	if (ctnt == nullptr) {
		fprintf(stderr, "A message by the id %llxh was not found\n",
			static_cast<unsigned long long>(msg_id.gcv()));
		return -1;
	}
	return 0;
}

static int emit_message_im(const message_content &ctnt, const std::string &log_id)
{
	auto vmail = vmime::make_shared<vmime::message>();
	oxcmail_converter cvt;
	cvt.log_id = log_id.c_str();
	cvt.alloc = zalloc;
	cvt.get_propids = cu_get_propids;
	cvt.get_propname = cu_get_propname;
	auto ec = cvt.mapi_to_inet(ctnt, vmail);
	if (ec != ecSuccess) {
		fprintf(stderr, "oxcmail_export: %s\n", mapi_strerror(ec));
		return -1;
	}
	auto str = vmail_to_string(*vmail);
	auto err = HXio_fullwrite(STDOUT_FILENO, str.c_str(), str.size());
	if (err < 0) {
		perror("write");
		return -1;
	}
	return 0;
}

static int emit_header_gxmt()
{
	if (HXio_fullwrite(STDOUT_FILENO, "GXMT0005", 8) < 0)
		throw YError("PG-1014: %s", strerror(errno));
	uint8_t flag = g_splice;
	if (HXio_fullwrite(STDOUT_FILENO, &flag, sizeof(flag)) < 0) /* splice flag */
		throw YError("PG-1015: %s", strerror(errno));
	flag = g_public_folder;
	if (HXio_fullwrite(STDOUT_FILENO, &flag, sizeof(flag)) < 0) /* public store flag */
		throw YError("PG-1016: %s", strerror(errno));

	gi_folder_map_t fm;
	if (g_splice) {
		if (g_public_folder)
			for (uint64_t i = PUBLIC_FID_ROOT; i < PUBLIC_FID_UNASSIGNED_START; ++i)
				fm.emplace(i, tgt_folder{false, i});
		else
			for (uint64_t i = PRIVATE_FID_ROOT; i < PRIVATE_FID_UNASSIGNED_START; ++i)
				fm.emplace(i, tgt_folder{false, i});
	} else {
		/* Unlike pff2mt, the new choice was made to leave first-level objects unanchored */
	}
	gi_folder_map_write(fm);
	gi_dump_name_map(static_namedprop_map.fwd);
	gi_name_map_write(static_namedprop_map.fwd);
	return 0;
}

static void get_all_nptags(const message_content &ctnt, std::vector<propid_t> &tags)
{
	for (const auto &p : ctnt.proplist)
		if (is_nameprop_id(PROP_ID(p.proptag)))
			tags.emplace_back(PROP_ID(p.proptag));
	if (ctnt.children.pattachments == nullptr)
		return;
	for (const auto &at : *ctnt.children.pattachments) {
		for (const auto &p : at.proplist)
			if (is_nameprop_id(PROP_ID(p.proptag)))
				tags.emplace_back(PROP_ID(p.proptag));
		if (at.pembedded != nullptr)
			get_all_nptags(*at.pembedded, tags);
	}
}

static int emit_message_gxmt(const message_content &ctnt,
    const parent_desc &pd, eid_t msg_id)
{
	std::vector<propid_t> tags;
	get_all_nptags(ctnt, tags);
	sort_unique(tags);
	PROPNAME_ARRAY propnames{};
	if (tags.size() > 0 &&
	    (!exmdb_client_remote::get_named_propnames(g_storedir, tags, &propnames) ||
	    propnames.size() != tags.size())) {
		fprintf(stderr, "get_all_named_propids failed\n");
		return -1;
	}
	for (size_t i = 0; i < tags.size() && i < propnames.count; ++i) {
		const auto &p = propnames.ppropname[i];
		if (p.kind > MNID_STRING)
			continue;
		if (!static_namedprop_map.emplace_2(tags[i], p).second)
			continue; /* alreay added previously */

		EXT_PUSH ep;
		if (!ep.init(nullptr, 0, EXT_FLAG_WCOUNT))
			throw YError("ENOMEM");
		auto proptag = PROP_TAG(PT_UNSPECIFIED, tags[i]);
		if (ep.p_uint32(GXMT_NAMEDPROP) != pack_result::success ||
		    ep.p_uint64(proptag) != pack_result::success ||
		    ep.p_uint32(0) != pack_result::success ||
		    ep.p_uint64(0) != pack_result::success ||
		    ep.p_propname(p) != pack_result::success)
			throw YError("PG-1143");
		uint64_t xsize = cpu_to_le64(ep.m_offset);
		if (HXio_fullwrite(STDOUT_FILENO, &xsize, sizeof(xsize)) < 0)
			throw YError("PG-1144: %s", strerror(errno));
		if (HXio_fullwrite(STDOUT_FILENO, ep.m_vdata, ep.m_offset) < 0)
			throw YError("PG-1145: %s", strerror(errno));

		/* Emit report */
		if (!g_show_props)
			continue;
		char g[40];
		p.guid.to_str(g, std::size(g), 38);
		if (p.kind == MNID_ID)
			fprintf(stderr, "Recorded namedprop: %08xh -> {MNID_ID, %s, %xh}\n",
				proptag, g, static_cast<unsigned int>(p.lid));
		else if (p.kind == MNID_STRING)
			fprintf(stderr, "Recorded namedprop: %08xh -> {MNID_STRING, %s, %s}\n",
				proptag, g, p.pname);
	}
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, EXT_FLAG_WCOUNT))
		throw YError("ENOMEM");
	if (ep.p_uint32(static_cast<uint32_t>(MAPI_MESSAGE)) != pack_result::ok ||
	    ep.p_uint64(msg_id.gcv()) != pack_result::ok ||
	    ep.p_uint32(static_cast<uint32_t>(pd.type)) != pack_result::ok ||
	    ep.p_uint64(pd.folder_id) != pack_result::ok ||
	    ep.p_msgctnt(ctnt) != pack_result::ok ||
	    ep.p_str("") != pack_result::ok ||
	    ep.p_str("") != pack_result::ok) {
		fprintf(stderr, "E-2005\n");
		return -1;
	}
	uint64_t xsize = cpu_to_le64(ep.m_offset);
	if (HXio_fullwrite(STDOUT_FILENO, &xsize, sizeof(xsize)) < 0)
		throw YError("PG-1017: %s", strerror(errno));
	if (HXio_fullwrite(STDOUT_FILENO, ep.m_vdata, ep.m_offset) < 0)
		throw YError("PG-1018: %s", strerror(errno));
	return 0;
}

static int emit_message_ical(const message_content &ctnt, const std::string &log_id)
{
	ical ic;
	oxcical_converter cvt;
	cvt.log_id = log_id.c_str();
	cvt.org_name = g_config_file->get_value("x500_org_name");
	cvt.alloc = zalloc;
	cvt.get_propids = cu_get_propids;
	cvt.id2user = mysql_adaptor_userid_to_name;

	if (!cvt.mapi_to_ical(ctnt, ic)) {
		fprintf(stderr, "oxcical_export failed for an unspecified reason.\n");
		return -1;
	}
	std::string buf;
	auto err = ic.serialize(buf);
	if (err != ecSuccess) {
		fprintf(stderr, "ical::serialize: %s\n", mapi_strerror(err));
		return -1;
	}
	fwrite(buf.c_str(), buf.size(), 1, stdout);
	return 0;
}

static int emit_message_vcard(const message_content &ctnt, const std::string &log_id)
{
	oxvcard_converter cvt;
	cvt.log_id = log_id.c_str();
	cvt.get_propids = cu_get_propids;
	vcard vc;
	if (!cvt.mapi_to_vcard(ctnt, vc)) {
		fprintf(stderr, "oxvcard_export %s failed for an unspecified reason.\n", log_id.c_str());
		return -1;
	}
	std::string buf;
	if (!vc.serialize(buf)) {
		fprintf(stderr, "vcard::serialize %s failed for an unspecified reason.\n", log_id.c_str());
		return -1;
	}
	fwrite(buf.c_str(), buf.size(), 1, stdout);
	return 0;
}

static int emit_message_tnef(const message_content &ctnt, const std::string &log_id)
{
	auto bin = tnef_serialize(&ctnt, log_id.c_str(), zalloc, cu_get_propname);
	if (bin == nullptr) {
		fprintf(stderr, "tnef_serialize failed for an unspecified reason.\n");
		return -1;
	}
	auto ret = write(STDOUT_FILENO, bin->pv, bin->cb);
	if (ret < 0 || static_cast<size_t>(ret) != bin->cb) {
		fprintf(stderr, "write: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

static int do_content(const message_content &ctnt, const parent_desc &pd,
    eid_t msg_id, const std::string &log_id)
{
	if (g_show_tree) {
		fprintf(stderr, "Message %llxh\n", LLU{msg_id.gcv()});
		gi_print(0, ctnt);
	}

	if (g_export_mode == EXPORT_MAIL)
		return emit_message_im(ctnt, log_id);
	else if (g_export_mode == EXPORT_GXMT)
		return emit_message_gxmt(ctnt, pd, msg_id);
	else if (g_export_mode == EXPORT_ICAL)
		return emit_message_ical(ctnt, log_id);
	else if (g_export_mode == EXPORT_VCARD)
		return emit_message_vcard(ctnt, log_id);
	else if (g_export_mode == EXPORT_TNEF)
		return emit_message_tnef(ctnt, log_id);
	return 0;
}

static bool supports_multiple_objects(unsigned int x)
{
	return x == EXPORT_GXMT || x == EXPORT_VCARD;
}

/**
 * @named:	the folder is one that was given on the command line, and not
 * 		one that the recursion into another folder has led to
 */
static int do_folder(eid_t folder_id, const parent_desc &pd, bool named)
{
	if (g_export_mode != EXPORT_GXMT) {
		fprintf(stderr, "Folders are only supported by the Gromox Mailbox Transfer format (--mt).\n");
		return -1;
	}

	/* hack to cope with exmdb_client's idiotic reliance on alloc_context for everything */	
	auto cl_0 = HX::make_scope_exit(gi_purge_alloc);

	PROPTAG_ARRAY ptall{};
	if (!exmdb_client->get_folder_all_proptags(g_storedir, folder_id, &ptall))
		return -1;

	TPROPVAL_ARRAY fld_propvals{};
	if (!exmdb_client->get_folder_properties(g_storedir, CP_UTF8,
	    folder_id, ptall, &fld_propvals)) {
		fprintf(stderr, "get_folder_properties: RPC failed\n");
		return -1;
	}
	if (g_show_tree) {
		fprintf(stderr, "Folder %llxh\n", LLU{folder_id.gcv()});
		gi_print(0, fld_propvals);
	}

	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, EXT_FLAG_WCOUNT))
		throw YError("ENOMEM");
	if (ep.p_uint32(static_cast<uint32_t>(MAPI_FOLDER)) != pack_result::ok ||
	    ep.p_uint64(folder_id.gcv()) != pack_result::ok ||
	    ep.p_uint32(static_cast<uint32_t>(pd.type)) != pack_result::ok ||
	    ep.p_uint64(pd.folder_id) != pack_result::ok ||
	    ep.p_tpropval_a(fld_propvals) != pack_result::ok ||
	    ep.p_uint64(0) /* acl_size */ != pack_result::ok) {
		fprintf(stderr, "PG-2021\n");
		return -1;
	}
	uint64_t xsize = cpu_to_le64(ep.m_offset);
	if (HXio_fullwrite(STDOUT_FILENO, &xsize, sizeof(xsize)) < 0)
		throw YError("PG-1019: %s", strerror(errno));
	if (HXio_fullwrite(STDOUT_FILENO, ep.m_vdata, ep.m_offset) < 0)
		throw YError("PG-1020: %s", strerror(errno));

	/*
	 * The contents of a search folder are links to messages of other
	 * folders, and it has no subfolders. When the recursion gets to a
	 * search folder, those other folders are exported as well, and
	 * emitting its contents would duplicate the messages on import. A
	 * search folder which was asked for by name is exported with what it
	 * lists.
	 */
	auto fld_type = fld_propvals.get<const uint32_t>(PR_FOLDER_TYPE);
	if (!named && fld_type != nullptr && *fld_type == FOLDER_SEARCH)
		return 0;

	parent_desc new_pd;
	new_pd.type      = MAPI_FOLDER;
	new_pd.folder_id = folder_id.gcv();

	std::vector<eid_t> chosen;
	auto err = select_contents_from_folder(folder_id, 0, nullptr, chosen);
	if (err != ecSuccess) {
		fprintf(stderr, "get_contents RPC failed\n");
		return -1;
	}
	if (g_associated) {
		err = select_contents_from_folder(folder_id, TABLE_FLAG_ASSOCIATED, nullptr, chosen);
		if (err != ecSuccess) {
			fprintf(stderr, "get_contents RPC failed\n");
			return -1;
		}
	}
	std::string log_id_unused;
	for (auto msg_id : chosen) {
		auto cl_1 = HX::make_scope_exit(gi_purge_alloc);

		message_content *ctnt = nullptr;
		if (!exmdb_client_remote::read_message(g_storedir, nullptr, CP_UTF8,
		    msg_id, &ctnt)) {
			/*
			 * One unreadable message should not cost the rest of
			 * the mailbox; the exit status tells of the omission.
			 */
			fprintf(stderr, "read_message RPC failed for message %llxh "
				"in folder %llxh; message skipped\n",
				LLU{msg_id.gcv()}, LLU{folder_id.gcv()});
			++g_objects_failed;
			continue;
		}
		if (ctnt == nullptr)
			continue;
		auto ret = do_content(*ctnt, new_pd, msg_id, log_id_unused);
		if (ret != 0)
			return -1;
	}

	if (!g_recursive)
		return 0;

	chosen.clear();
	err = select_hierarchy(folder_id, 0, chosen);
	if (err != ecSuccess) {
		fprintf(stderr, "get_hierarchy %llxh RPC failed\n", LLU{folder_id.gcv()});
		return -1;
	}
	for (auto subfld_id : chosen) {
		auto ret = do_folder(subfld_id, new_pd, false);
		if (ret != 0)
			return ret;
	}
	return 0;
}

static int do_item(const char *idstr, const parent_desc &pd)
{
	auto cl_0 = HX::make_scope_exit(gi_purge_alloc);
	auto eid = gi_lookup_eid_by_name(g_storedir, idstr);
	if (eid != 0)
		return do_folder(eid, pd, true);
	if (*idstr == 'f') {
		eid = gi_lookup_eid_any_way(g_storedir, idstr + 1);
		if (eid == 0) {
			fprintf(stderr, "Could not parse part of \"%s\" as a folder ID\n", idstr + 1);
			return -1;
		}
		return do_folder(eid, pd, true);
	}

	std::string log_id;
	if (strchr(idstr, ':') != nullptr) {
		MESSAGE_CONTENT ctnt{};
		auto err = fetch_as_instance(idstr, log_id, eid, ctnt);
		if (err != 0)
			return err;
		return do_content(ctnt, pd, eid, std::move(log_id));
	}

	message_content *ctnt = nullptr;
	auto err = fetch_message(idstr, log_id, eid, ctnt);
	if (err != 0)
		return err;
	if (ctnt == nullptr)
		return ecNotFound;
	return do_content(*ctnt, pd, eid, std::move(log_id));
}

int main(int argc, char **argv) try
{
	auto bn = HX_basename(argv[0]);
	if (strcmp(bn, "gromox-export") == 0) {
		g_export_mode = EXPORT_GXMT;
	} else if (strcmp(bn, "gromox-exm2eml") == 0) {
		g_export_mode = EXPORT_MAIL;
	} else if (strcmp(bn, "gromox-exm2mt") == 0) {
		g_export_mode = EXPORT_GXMT;
	} else if (strcmp(bn, "gromox-exm2ical") == 0) {
		g_export_mode = EXPORT_ICAL;
	} else if (strcmp(bn, "gromox-exm2vcf") == 0) {
		g_export_mode = EXPORT_VCARD;
	} else if (strcmp(bn, "gromox-exm2tnef") == 0) {
		g_export_mode = EXPORT_TNEF;
	} else {
		fprintf(stderr, "Invocation of this utility as \"%s\" not recognized\n", argv[0]);
		return EXIT_FAILURE;
	}

	HXopt6_auto_result argp;
	setvbuf(stdout, nullptr, _IOLBF, 0);
	if (HX_getopt6(g_options_table, argc, argv, &argp,
	    HXOPT_USAGEONERR | HXOPT_ITER_OA) != HXOPT_ERR_SUCCESS)
		return EXIT_FAILURE;
	if (argp.nargs > 1 && !supports_multiple_objects(g_export_mode)) {
		fprintf(stderr, "Attempted to export more than one object, "
		        "which is only supported in some formats "
		        "(and possibly with limitations on what can be exported): "
		        "GXMT, vCard.\n");
		return EXIT_FAILURE;
	}
	for (int i = 0; i < argp.nopts; ++i)
		if (argp.desc[i]->sh == 'u')
			g_username = argp.oarg[i];
	if (g_username == nullptr || argp.nargs < 1) {
		terse_help();
		return EXIT_FAILURE;
	}
	if ((g_export_mode == EXPORT_GXMT || g_export_mode == EXPORT_TNEF) &&
	    isatty(STDOUT_FILENO)) {
		fprintf(stderr, "Refusing to output binary streams to a terminal.\n"
			"You probably wanted to redirect output into a file or pipe.\n");
		return EXIT_FAILURE;
	}
	mlog_init(nullptr, nullptr, g_mlog_level, nullptr);
	setup_utf8_locale();
	if (iconv_validate() != 0)
		return EXIT_FAILURE;
	textmaps_init();
	g_config_file = config_file_prg(nullptr, "midb.cfg",
	                exm2eml_cfg_defaults);
	if (g_config_file == nullptr) {
		fprintf(stderr, "Something went wrong with config files (e.g. permission denied)\n");
		return EXIT_FAILURE;
	}
	service_init({g_config_file, g_dfl_svc_plugins, 1});
	auto cl_1 = HX::make_scope_exit(service_stop);
	if (service_run() != 0) {
		fprintf(stderr, "service_run: failed\n");
		return EXIT_FAILURE;
	}

	if (!oxcmail_init_library(g_config_file->get_value("x500_org_name"),
	    mysql_adaptor_get_user_ids, mysql_adaptor_get_domain_ids,
	    mysql_adaptor_userid_to_name)) {
		fprintf(stderr, "oxcmail_init: unspecified error\n");
		return EXIT_FAILURE;
	}
	MAIL imail;

	if (gi_setup_by_user(g_username) != EXIT_SUCCESS)
		return EXIT_FAILURE;
	if (gi_startup_client() != EXIT_SUCCESS)
		return EXIT_FAILURE;
	auto cl_5 = HX::make_scope_exit(gi_shutdown);

	if (g_export_mode == EXPORT_GXMT)
		if (emit_header_gxmt() != 0)
			return EXIT_FAILURE;

	const auto pd = parent_desc::as_folder(MAILBOX_FID_UNANCHORED);
	for (int i = 0; i < argp.nargs; ++i) {
		auto err = do_item(argp.uarg[i], pd);
		if (err != 0)
			return EXIT_FAILURE;
	}
	if (g_objects_failed > 0) {
		fprintf(stderr, "gromox-export: %u message(s) could not be read "
			"and are missing from the output\n", g_objects_failed);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
} catch (const std::exception &e) {
	fprintf(stderr, "gromox-export: Exception: %s\n", e.what());
	return EXIT_FAILURE;
}
