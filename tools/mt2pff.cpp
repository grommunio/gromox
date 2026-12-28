// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unordered_map>
#include <utility>
#include <libHX/endian.h>
#include <libHX/io.h>
#include <libHX/option.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <libpff.h>
#include <gromox/genimport.hpp>
#include <gromox/tie.hpp>
#include <gromox/util.hpp>
#include "staticnpmap.cpp"

using namespace gromox;
using namespace gi_dump;
using LLU = unsigned long long;

struct libpff_error_del { STATIC_IN_CXX23 inline void operator()(libpff_error_t *x) CONST_BEFORE_CXX23 { libpff_error_free(&x); } };
struct libpff_file_del { STATIC_IN_CXX23 inline void operator()(libpff_file_t *x) CONST_BEFORE_CXX23 { libpff_file_free(&x, nullptr); } };
struct libpff_witem_del { STATIC_IN_CXX23 inline void operator()(libpff_write_item_t *x) CONST_BEFORE_CXX23 { libpff_write_item_free(&x, nullptr); } };

using libpff_error_ptr = std::unique_ptr<libpff_error_t, libpff_error_del>;
using libpff_file_ptr  = std::unique_ptr<libpff_file_t, libpff_file_del>;
using libpff_witem_ptr = std::unique_ptr<libpff_write_item_t, libpff_witem_del>;
using propididmap_t    = std::unordered_map<uint16_t, uint16_t>;

namespace {

struct ob_desc {
	enum mapi_object_type mapitype = MAPI_STORE;
	uint64_t nid = 0;
	parent_desc parent;
};

struct archive {
	int open(const char *);
	int close();
	libpff_file_t *rhandle() { return m_handle.get(); }
	void discover_static_nids();
	libpff_witem_ptr get_folder_by_nid(uint32_t);

	libpff_file_ptr m_handle;
	std::string errstr;
	uint32_t m_root_nid = 0, m_ipm_nid = 0, m_finder_nid = 0, m_trash_nid = 0;
};

}

static propididmap_t g_thru_name_map;
static bool g_np4096_warned;
static gi_folder_map_t g_folder_map;
static unsigned int g_mlog_level = MLOG_DEFAULT_LEVEL;
static std::string g_encryption;
static constexpr struct HXoption g_options_table[] = {
	{nullptr, 'o', HXTYPE_STRING, {}, {}, {}, 0, "Name of the PST file to create", "FILE"},
	{nullptr, 'p', HXTYPE_NONE | HXOPT_INC, &g_show_props, nullptr, nullptr, 0, "Show properties in detail (if -t)"},
	{nullptr, 't', HXTYPE_NONE, &g_show_tree, nullptr, nullptr, 0, "Show tree-based analysis of the archive"},
	{"encryption", 0, HXTYPE_STRING, {}, {}, {}, 'e', "Encoding of the data blocks: \"permute\" or \"none\"", "TYPE"},
	{"loglevel", 0, HXTYPE_UINT, &g_mlog_level, {}, {}, {}, "Basic loglevel of the program", "N"},
	HXOPT_AUTOHELP,
	HXOPT_TABLEEND,
};

static std::string pff_error(libpff_error_ptr &err)
{
	std::string buf;
	buf.resize(320);
	if (err != nullptr)
		libpff_error_backtrace_sprint(err.get(), buf.data(), buf.size());
	HX_chomp(buf.data());
	buf.resize(strlen(buf.data()));
	return buf;
}

static std::string pff_error(const char *prefix, libpff_error_ptr &err)
{
	return std::string(prefix) + ": " + pff_error(err);
}

static inline proptype_t base_type(proptype_t type)
{
	/* A multivalue instance is a single value (as in EXT_PULL::g_propval?) */
	return (type & MVI_FLAG) == MVI_FLAG ? type & ~MVI_FLAG : type;
}

static inline bool is_string_type(proptype_t t)
{
	return t == PT_UNICODE || t == PT_STRING8;
}

static inline bool is_binary_type(proptype_t t)
{
	return t == PT_BINARY || t == PT_OBJECT;
}

int archive::open(const char *filename)
{
	libpff_error_ptr err;

	if (libpff_file_initialize(&unique_tie(m_handle), &unique_tie(err)) < 1) {
		errstr = pff_error("PW-1060", err);
		return -1;
	}
	if (libpff_file_open(rhandle(), filename, LIBPFF_OPEN_WRITE,
	    &~unique_tie(err)) < 1) {
		errstr = pff_error("PW-1061", err);
		return -1;
	}
	uint8_t enc = LIBPFF_ENCRYPTION_TYPE_COMPRESSIBLE;
	if (g_encryption == "none")
		enc = LIBPFF_ENCRYPTION_TYPE_NONE;
	if (libpff_file_set_encryption_type(rhandle(), enc, &~unique_tie(err)) < 1) {
		errstr = pff_error("PW-1062", err);
		return -1;
	}
	return 0;
}

int archive::close()
{
	libpff_error_ptr err;

	if (libpff_file_write_finalize(rhandle(), &~unique_tie(err)) < 1) {
		errstr = pff_error("PW-1068", err);
		return -1;
	}
	uint64_t size = 0;
	if (libpff_file_get_write_size(rhandle(), &size, &~unique_tie(err)) < 1)
		size = 0;
	if (libpff_file_close(rhandle(), &~unique_tie(err)) != 0) {
		errstr = pff_error("PW-1069", err);
		return -1;
	}
	return 0;
}

void archive::discover_static_nids()
{
	auto file = rhandle();
	struct {
		int api_id;
		uint32_t *nid;
	} predefined[] = {
		{LIBPFF_WRITE_FOLDER_TYPE_ROOT, &m_root_nid},
		{LIBPFF_WRITE_FOLDER_TYPE_IPM_SUBTREE, &m_ipm_nid},
		{LIBPFF_WRITE_FOLDER_TYPE_SEARCH_ROOT, &m_finder_nid},
		{LIBPFF_WRITE_FOLDER_TYPE_DELETED_ITEMS, &m_trash_nid},
	};
	libpff_error_ptr err;
	libpff_witem_ptr item;
	for (const auto &[api_id, nid_ptr] : predefined) {
		if (libpff_file_get_write_folder(file, api_id,
		    &~unique_tie(item), &~unique_tie(err)) < 1)
			throw YError(pff_error("PW-1066", err));
		if (libpff_write_item_get_identifier(item.get(), nid_ptr,
		    &~unique_tie(err)) < 1)
			throw YError(pff_error("PW-1067", err));
	}
}

/**
 * Return a write handle for a folder that already exists in the archive.
 */
libpff_witem_ptr archive::get_folder_by_nid(uint32_t nid)
{
	libpff_witem_ptr fld;
	libpff_error_ptr err;
	if (libpff_file_get_write_folder_by_identifier(rhandle(), nid,
	    &unique_tie(fld), &unique_tie(err)) != 1) {
		fprintf(stderr, "libpff_file_get_write_folder_by_identifier(%u): %s\n",
			nid, pff_error(err).c_str());
		return nullptr;
	}
	return fld;
}

/**
 * Enter a named property of the stream into the name-to-id map of the PFF
 * and remember the property id it has there.
 */
static int np_register(archive &file, proptag_t src_tag,
    const PROPERTY_XNAME &propname)
{
	auto src_id = PROP_ID(src_tag);
	if (!is_nameprop_id(src_id))
		return 0;
	FLATUID flatguid = propname.guid;
	libpff_error_ptr err;
	uint32_t pst_id = 0;
	int ret;
	if (propname.kind == MNID_ID) {
		ret = libpff_file_add_named_property_by_number(file.rhandle(),
		      flatguid.ab, sizeof(flatguid.ab),
		      propname.lid, &pst_id, &unique_tie(err));
	} else if (propname.kind != MNID_STRING) {
		return 0;
	} else if (propname.guid == PS_INTERNET_HEADERS) {
		/* Outlook stores the names of this set in lower case */
		std::string name = propname.name;
		HX_strlower(name.data());
		ret = libpff_file_add_named_property_by_utf8_name(file.rhandle(),
		      flatguid.ab, sizeof(flatguid.ab),
		      reinterpret_cast<const uint8_t *>(name.data()), name.size(),
		      &pst_id, &unique_tie(err));
	} else {
		ret = libpff_file_add_named_property_by_utf8_name(file.rhandle(),
		      flatguid.ab, sizeof(flatguid.ab),
		      reinterpret_cast<const uint8_t *>(propname.name.c_str()), propname.name.size(),
		      &pst_id, &unique_tie(err));
	}
	if (ret != 1 || pst_id < 0x8000 || pst_id > 0xFFFE) {
		fprintf(stderr, "PW-1007");
		return -1;
	} else if (pst_id > 0x8FFF && !g_np4096_warned) {
		/* MS-PST v9.2 §2.4.2.2 */
		g_np4096_warned = true;
		fprintf(stderr, "mt2pff: More than 4096 named properties are in use. "
			"Some programs (which?) may not recognize this.\n");
	}
	g_thru_name_map.emplace(src_id, pst_id);
	return 1;
}

/**
 * Convert a named property frame. The nid of the frame is the property tag
 * which the property has in the source store.
 */
static int do_namedprop(archive &file, proptag_t tag, property_name &&propname)
{
	if (PROP_ID(tag) > 0xFFFE) {
		fprintf(stderr, "PW-1020: named property frame with implausible tag %xh\n", tag);
		return 0;
	}
	auto ret = np_register(file, tag, propname);
	if (ret < 0)
		return ret;
	if (!g_show_tree || !g_show_props)
		return 0;
	if (ret == 1)
		fprintf(stderr, "Named property: %08xh → %s → %08xh\n",
			static_cast<unsigned int>(tag), propname.repr(16, 1).c_str(),
			PROP_TAG(PT_UNSPECIFIED, g_thru_name_map[PROP_ID(tag)]));
	else if (ret == 0)
		fprintf(stderr, "Named property: %08xh → %s → not mapped\n",
			static_cast<unsigned int>(tag), propname.repr(16, 1).c_str());
	return 0;
}

static int do_message(archive &file, const ob_desc &obd, message_content &ctnt)
{
	if (g_show_tree)
		fprintf(stderr, "exm: Message %llxh (parent=%llxh)\n",
			LLU{obd.nid}, LLU{obd.parent.folder_id});
	if (g_show_tree && g_show_props)
		gi_print(0, ctnt, ee_get_propname);

	auto folder_it = g_folder_map.find(obd.parent.folder_id);
	if (folder_it == g_folder_map.end()) {
		fprintf(stderr, "PF-1123: unknown parent folder %llxh\n",
		        LLU{obd.parent.folder_id});
		return 0;
	}

	auto fld = file.get_folder_by_nid(folder_it->second.fid_to);
	if (fld == nullptr)
		return -1;
	libpff_error_ptr err;
	libpff_witem_ptr msg;
	if (libpff_write_folder_add_message(fld.get(), &unique_tie(msg),
	    &unique_tie(err)) != 1)
		throw YError(pff_error("PW-1052", err));
	return 0;
}

static int exm_packet(archive &file, std::string &&buf)
{
	EXT_PULL ep;
	ep.init(buf.data(), buf.size(), zalloc, EXT_FLAG_WCOUNT);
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
		return do_namedprop(file, obd.nid, std::move(propname));
	}
	obd.mapitype = static_cast<enum mapi_object_type>(type);
	obd.parent.type = static_cast<enum mapi_object_type>(parent_type);

	if (obd.mapitype == MAPI_FOLDER) {
		TPROPVAL_ARRAY props{};
		auto cl_0 = HX::make_scope_exit([&]() { tpropval_array_free_internal(&props); });
		if (ep.g_tpropval_a(&props) != pack_result::ok)
			throw YError("PG-1118");
		uint64_t acl_items = 0;
		if (ep.g_uint64(&acl_items) != pack_result::ok)
			throw YError("PG-1132");
		for (uint64_t i = 0; i < acl_items; ++i) {
			PERMISSION_DATA d;
			if (ep.g_permission_data(&d) != pack_result::ok)
				throw YError("PG-1129");
		}
		return 0;
	} else if (obd.mapitype == MAPI_MESSAGE) {
		message_content ctnt{};
		auto cl_0 = HX::make_scope_exit([&]() { message_content_free_internal(&ctnt); });
		if (ep.g_msgctnt(&ctnt) != pack_result::ok)
			throw YError("PG-1119");

		{
			/* EML, Digest fields have no equivalent in PFF */
			std::string u;
			if (ep.g_str(&u) != pack_result::ok ||
			    ep.g_str(&u) != pack_result::ok)
				throw YError("PG-1113");
		}
		ep = {};
		buf.clear();
		buf.shrink_to_fit();
		return do_message(file, obd, ctnt);
	}
	throw YError("PG-1117: unknown obd.mapitype %u", static_cast<unsigned int>(obd.mapitype));
}

int main(int argc, char **argv) try
{
	HXopt6_auto_result argp;
	setvbuf(stdout, nullptr, _IOLBF, 0);
	if (HX_getopt6(g_options_table, argc, argv, &argp,
	    HXOPT_USAGEONERR | HXOPT_ITER_OPTS) != HXOPT_ERR_SUCCESS)
		return EXIT_FAILURE;

	const char *out_filename = nullptr;
	for (int i = 0; i < argp.nopts; ++i) {
		if (argp.desc[i]->val == 'e')
			g_encryption = argp.oarg[i];
		else if (argp.desc[i]->sh == 'o')
			out_filename = argp.oarg[i];
	}
	if (out_filename == nullptr) {
		fprintf(stderr, "You need to specify an output filename (-o argument)\n");
		return EXIT_FAILURE;
	}

	mlog_init(nullptr, nullptr, g_mlog_level, nullptr);
	setup_utf8_locale();
	if (iconv_validate() != 0)
		return EXIT_FAILURE;

	archive le_file;
	if (le_file.open(out_filename) < 0) {
		fprintf(stderr, "open %s: %s\n", out_filename, le_file.errstr.c_str());
		return EXIT_FAILURE;
	}
	le_file.discover_static_nids();
	auto cl_pst = HX::make_scope_exit([&]() {
		if (le_file.close() < 0)
			fprintf(stderr, "close %s: %s\n", out_filename, le_file.errstr.c_str());
	});

	mt_reader rdr;
	int iret = rdr.read_base_maps(STDIN_FILENO);
	if (iret < 0)
		return EXIT_FAILURE;
	else if (iret == 0)
		return EXIT_SUCCESS;
	g_folder_map = std::move(rdr.m_folder_map);
	g_folder_map.emplace(MAILBOX_FID_UNANCHORED, tgt_folder{false, le_file.m_ipm_nid, ""});
	iret = EXIT_SUCCESS;
	while (true) {
		std::string buf;
		auto ret = rdr.read_atom(STDIN_FILENO, buf);
		if (ret == 0)
			break;
		else if (ret < 0)
			throw YError(std::move(rdr.errstr));
		auto pkret = exm_packet(le_file, std::move(buf));
		if (pkret != EXIT_SUCCESS) {
			iret = pkret;
			break;
		}
	}
	return iret;
} catch (const std::exception &e) {
	fprintf(stderr, "gromox-mt2pff: Exception: %s\n", e.what());
	return EXIT_FAILURE;
}
