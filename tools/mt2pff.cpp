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
	libpff_witem_ptr create_folder(uint32_t parent, uint32_t source_id, const TPROPVAL_ARRAY &, bool o_excl, uint32_t *new_fld_id);

	libpff_file_ptr m_handle;
	std::string errstr;
	uint32_t m_root_nid = 0, m_ipm_nid = 0, m_finder_nid = 0, m_trash_nid = 0;
};

/**
 * A value in the form the write side libpff needs it.
 */
class wpff_value {
	public:
	wpff_value(const TAGGED_PROPVAL &);
	std::string m_single;
	std::vector<std::string> m_multi;
	std::vector<const uint8_t *> m_ptr;
	std::vector<size_t> m_len;

	protected:
	static std::string ser_single(proptype_t, const void *);
	static std::vector<std::string> ser_multi(proptag_t, const void *);
};

enum class obj_kind {
	folder, message, attachment, recipient, embedded,
};

struct open_obj {
	libpff_witem_ptr item;
	obj_kind kind = obj_kind::message;
	bool claims_embedded = false;
};

class msg_sink {
	public:
	msg_sink(libpff_witem_ptr &&t) { push(std::move(t), obj_kind::message); }
	~msg_sink();
	NOMOVE(msg_sink);
	int write(const message_content &);

	protected:
	void push(libpff_witem_ptr &&t, obj_kind k) { m_stack.emplace_back(std::move(t), k); }
	void pop() { m_stack.pop_back(); }
	open_obj &top() { return m_stack.back(); }
	int write_streamed_value(const TAGGED_PROPVAL &);
	int write_recipient(const TPROPVAL_ARRAY &);
	int write_attachment(const attachment_content &);
	int write_content(const message_content &);
	int commit_top();

	libpff_write_item_t *m_item = nullptr;
	std::vector<open_obj> m_stack;
	bool m_assoc = false;
};

}

static propididmap_t g_thru_name_map;
static bool g_np4096_warned;
static gi_folder_map_t g_folder_map;
static unsigned int g_mlog_level = MLOG_DEFAULT_LEVEL;
static unsigned int g_stream_min_threshold = 1U << 16;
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

std::string wpff_value::ser_single(proptype_t type, const void *value)
{
	std::string out;
	switch (type) {
	case PT_SHORT:
		out.resize(sizeof(uint16_t));
		cpu_to_le16p(&out[0], *static_cast<const uint16_t *>(value));
		break;
	case PT_LONG:
		out.resize(sizeof(uint32_t));
		cpu_to_le32p(&out[0], *static_cast<const uint32_t *>(value));
		break;
	case PT_FLOAT: {
		out.resize(sizeof(float));
		cpu_to_le32p(&out[0], *static_cast<const float *>(value));
		break;
	}
	case PT_DOUBLE:
	case PT_APPTIME:
		out.resize(sizeof(double));
		cpu_to_le32p(&out[0], *static_cast<const double *>(value));
		break;
	case PT_CURRENCY:
	case PT_I8:
	case PT_SYSTIME:
		out.resize(sizeof(uint64_t));
		cpu_to_le32p(&out[0], *static_cast<const uint64_t *>(value));
		break;
	case PT_BOOLEAN:
		out.resize(sizeof(uint8_t));
		cpu_to_le32p(&out[0], !!*static_cast<const uint8_t *>(value));
		break;
	case PT_CLSID: {
		FLATUID f = *static_cast<const GUID *>(value);
		out = std::string_view(reinterpret_cast<const char *>(f.ab), sizeof(f.ab));
		break;
	}
	case PT_UNICODE:
	case PT_STRING8:
		out = iconvtext(static_cast<const char *>(value), "UTF-8", "UTF-16LE");
		break;
	case PT_BINARY:
	case PT_OBJECT:
		out = static_cast<std::string_view>(*static_cast<const BINARY *>(value));
		break;
	}
	return out;
}

std::vector<std::string> wpff_value::ser_multi(proptag_t tag, const void *value)
{
	std::vector<std::string> out;
	auto ntyp = tag & ~MV_FLAG;
	switch (PROP_TYPE(tag)) {
	case PT_MV_SHORT: {
		auto &a = *static_cast<const SHORT_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.ps[i]));
		return out;
	}
	case PT_MV_LONG: {
		auto &a = *static_cast<const LONG_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.pl[i]));
		return out;
	}
	case PT_MV_FLOAT: {
		auto &a = *static_cast<const FLOAT_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.mval[i]));
		return out;
	}
	case PT_MV_DOUBLE:
	case PT_MV_APPTIME: {
		auto &a = *static_cast<const DOUBLE_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.mval[i]));
		return out;
	}
	case PT_MV_CURRENCY:
	case PT_MV_I8:
	case PT_MV_SYSTIME: {
		auto &a = *static_cast<const LONGLONG_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.pll[i]));
		return out;
	}
	case PT_MV_CLSID: {
		auto &a = *static_cast<const GUID_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.pguid[i]));
		return out;
	}
	case PT_MV_UNICODE:
	case PT_MV_STRING8: {
		auto &a = *static_cast<const STRING_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, a.ppstr[i]));
		return out;
	}
	case PT_MV_BINARY: {
		auto &a = *static_cast<const BINARY_ARRAY *>(value);
		for (size_t i = 0; i < a.size(); ++i)
			out.emplace_back(ser_single(ntyp, &a.pbin[i]));
		return out;
	}
	default:
		return out;
	}
}

/**
 * Encode a value of the base type @type from its Gromox in-memory form.
 * Returns false if the type cannot be stored in a PST.
 */
wpff_value::wpff_value(const TAGGED_PROPVAL &pv)
{
	if (!(PROP_TYPE(pv.proptag) & MV_FLAG)) {
		m_single = ser_single(pv.proptag, pv.pvalue);
		return;
	}
	m_multi = ser_multi(pv.proptag, pv.pvalue);
	for (auto &e : m_multi) {
		m_ptr.emplace_back(reinterpret_cast<const uint8_t *>(e.c_str()));
		m_len.emplace_back(e.size());
	}
	assert(m_multi.size() == m_ptr.size());
	assert(m_ptr.size() == m_len.size());
}

/**
 * Return the streaming size and whether streaming is even allowed.
 */
static uint32_t pff_streaming_size(obj_kind kind, const TAGGED_PROPVAL &pv)
{
	size_t z = 0;
	auto btyp = base_type(PROP_TYPE(pv.proptag));
	if (is_string_type(btyp))
		z = strlen(static_cast<const char *>(pv.pvalue));
	else if (is_binary_type(btyp))
		z = static_cast<const BINARY *>(pv.pvalue)->cb;
	return z;
}

static std::pair<bool, uint32_t>
pff_should_stream(obj_kind kind, const TAGGED_PROPVAL &pv)
{
	auto force_strm = PROP_TYPE(pv.proptag) == PT_OBJECT;
	if (kind == obj_kind::recipient && !force_strm)
		return {false, 0};
	auto z = pff_streaming_size(kind, pv);
	return {z >= g_stream_min_threshold || force_strm, z};
}

static int pff_stream_write(libpff_item_t *item, std::string_view sv)
{
	libpff_error_ptr err;
	while (sv.size() > 0) {
		auto ret = libpff_write_item_write_entry_value_buffer(item,
		           reinterpret_cast<const uint8_t *>(sv.data()),
		           sv.size(), &unique_tie(err));
		if (ret <= 0) {
			fprintf(stderr, "libpff_write_item_write_entry_value_buffer: %s\n",
				pff_error(err).c_str());
			return -1;
		}
		sv.remove_prefix(ret);
	}
	return 0;
}

static int pff_set_prop(libpff_write_item_t *item, const TAGGED_PROPVAL &pv)
{
	wpff_value wp(pv);
	libpff_error_ptr err;
	int ret;

	if (PROP_TYPE(pv.proptag) & MV_FLAG) {
		ret = libpff_write_item_set_entry_multi_value(item,
		      PROP_ID(pv.proptag), PROP_TYPE(pv.proptag),
		      wp.m_ptr.data(), wp.m_len.data(), wp.m_multi.size(),
		      &unique_tie(err));
	} else {
		ret = libpff_write_item_set_entry_value(item,
		      PROP_ID(pv.proptag), PROP_TYPE(pv.proptag),
		      reinterpret_cast<const uint8_t *>(wp.m_single.data()),
		      wp.m_single.size(), &unique_tie(err));
	}
	if (ret > 0) /* value accepted */
		return 0;
	if (ret == 0) /* library takes care of it */
		return 0;
	fprintf(stderr, "%s: %s\n", __func__, pff_error(err).c_str());
	return -1;
}

/**
 * Write a value of the object on top through the stream calls of libpff. A
 * binary value is passed on as the decoded message has it.
 */
static int pff_set_prop_streamed(libpff_write_item_t *item,
    const TAGGED_PROPVAL &pv)
{
	if (item == nullptr)
		return 0;
	auto btyp = base_type(PROP_TYPE(pv.proptag));
	if (btyp == PT_STRING8)
		/* Everything in Gromox (and thus GXMT) is UTF-8 */
		btyp = PT_UNICODE;
	libpff_error_ptr err;
	auto ret = libpff_write_item_open_entry_value_stream(item,
	           PROP_ID(pv.proptag), btyp, &unique_tie(err));
	if (ret == 0) {
		fprintf(stderr, "dropped prop %xh\n", pv.proptag);
		return 0;
	} else if (ret < 0) {
		fprintf(stderr, "libpff_write_item_open_entry_value_stream failed: %s\n",
			pff_error(err).c_str());
		return -1;
	}

	int wrret = 0;
	if (is_string_type(btyp))
		wrret = pff_stream_write(item, iconvtext(static_cast<const char *>(pv.pvalue), "UTF-8", "UTF-16LE"));
	else if (is_binary_type(btyp))
		wrret = pff_stream_write(item, *static_cast<const BINARY *>(pv.pvalue));

	if (libpff_write_item_close_entry_value_stream(item, &~unique_tie(err)) != 1) {
		fprintf(stderr, "pff: %s\n", pff_error(err).c_str());
		if (wrret < 0)
			return wrret;
		return -1;
	}
	return wrret;
}

/**
 * Write the property list of the object on top. Large values are written
 * when the walk gets to them, the others at the end of the list.
 */
static int pff_set_props(const open_obj &o, const TPROPVAL_ARRAY &props)
{
	for (const auto &pv : props) {
		auto ret = pff_should_stream(o.kind, pv).first > 0 ?
		           pff_set_prop_streamed(o.item.get(), pv) :
		           pff_set_prop(o.item.get(), pv);
		if (ret != 0)
			return ret;
	}
	return 0;
}

msg_sink::~msg_sink()
{
	while (!m_stack.empty())
		m_stack.pop_back();
}

int msg_sink::write_recipient(const TPROPVAL_ARRAY &props)
{
	/*
	 * libpff keeps the recipients of a message in memory until the
	 * message is committed.
	 */
	auto &parent = top();
	if (parent.item == nullptr) {
		push(nullptr, obj_kind::recipient);
	} else {
		libpff_error_ptr err;
		libpff_witem_ptr rcpt;
		auto ret = libpff_write_message_add_recipient(parent.item.get(),
		           &unique_tie(rcpt), &unique_tie(err));
		if (ret != 1)
			throw YError(pff_error("PW-1040", err));
		push(std::move(rcpt), obj_kind::recipient);
	}
	auto cl_0 = HX::make_scope_exit([this]() { pop(); });
	auto ret = pff_set_props(top(), props);
	if (ret == 0)
		ret = commit_top();
	return ret;
}

int msg_sink::write_attachment(const attachment_content &at)
{
	auto &parent = top();
	if (parent.item == nullptr) {
		push(nullptr, obj_kind::attachment);
	} else {
		libpff_error_ptr err;
		libpff_witem_ptr att;
		auto ret = libpff_write_message_add_attachment(parent.item.get(),
		           &unique_tie(att), &unique_tie(err));
		if (ret != 1) {
			fprintf(stderr, "libpff_write_message_add_attachment: %s\n",
				pff_error(err).c_str());
			return -1;
		}
		push(std::move(att), obj_kind::attachment);
	}
	auto cl_0 = HX::make_scope_exit([this]() { pop(); });
	auto ret = pff_set_props(top(), at.proplist);
	if (ret == 0)
		ret = commit_top();
	return ret;
}

/* The walk in the order of the stream */
int msg_sink::write_content(const message_content &ctnt)
{
	auto ret = pff_set_props(top(), ctnt.proplist);
	if (ret != 0)
		return ret;
	if (ctnt.children.prcpts != nullptr) {
		for (const auto &rcpt : *ctnt.children.prcpts) {
			ret = write_recipient(rcpt);
			if (ret != 0)
				return ret;
		}
	}
	if (ctnt.children.pattachments != nullptr) {
		for (const auto &at : *ctnt.children.pattachments) {
			ret = write_attachment(at);
			if (ret != 0)
				return ret;
		}
	}
	return 0;
}

int msg_sink::commit_top()
{
	auto &o = top();
	if (o.item == nullptr)
		return 0;
	libpff_error_ptr err;
	if (libpff_write_item_commit(o.item.get(), &unique_tie(err)) != 1) {
		fprintf(stderr, "libpff_write_item_commit: %s\n",
			pff_error(err).c_str());
		return -1;
	}
	return 0;
}

int msg_sink::write(const message_content &c)
{
	auto ret = write_content(c);
	if (ret == 0)
		ret = commit_top();
	return ret;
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

static void exm_adjust_staticprops(TPROPVAL_ARRAY &props)
{
	/* Placeholder for other static edits (e.g. PR_MESSAGE_FLAGS/PR_READ handling) */
}

static void exm_adjust_namedprops(TPROPVAL_ARRAY &props)
{
	for (size_t i = 0; i < props.count; ++i) {
		auto old_tag = props.ppropval[i].proptag;
		if (!is_nameprop_id(PROP_ID(old_tag)))
			continue;
		auto thru_iter = g_thru_name_map.find(PROP_ID(old_tag));
		if (thru_iter == g_thru_name_map.end()) {
			fprintf(stderr, "No namedpropinfo for %xh, ignoring property\n", old_tag);
			props.ppropval[i].proptag = 0;
			continue;
		}
		props.ppropval[i].proptag = PROP_TAG(PROP_TYPE(old_tag), thru_iter->second);
	}
}

static void exm_adjust_propids(message_content &);
static void exm_adjust_propids(attachment_content &ac)
{
	exm_adjust_staticprops(ac.proplist);
	exm_adjust_namedprops(ac.proplist);
	if (ac.pembedded != nullptr)
		exm_adjust_propids(*ac.pembedded);
}

static void exm_adjust_propids(message_content &mc)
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

/**
 * Create a folder with a display name beneath another folder of the archive.
 *
 * @parent_nid: Parent id in the PFF to create the new object under
 * @source_nid: The folder id equivalent in the GXMT source
 * @new_fld_id: Return value for the new folder's PFF node id
 */
libpff_witem_ptr archive::create_folder(uint32_t parent_id, uint32_t source_id,
    const TPROPVAL_ARRAY &props, bool o_excl, uint32_t *new_fld_id)
{
	libpff_witem_ptr fld;
	auto parent = get_folder_by_nid(parent_id);
	libpff_error_ptr err;
	if (libpff_write_folder_add_sub_folder(parent.get(),
	    &unique_tie(fld), &unique_tie(err)) != 1)
		throw YError(pff_error("PW-1012", err));
	if (libpff_write_item_get_identifier(fld.get(), new_fld_id,
	    &unique_tie(err)) != 1)
		throw YError(pff_error("PW-1011", err));

	auto dispname = props.get<const char>(PR_DISPLAY_NAME);
	auto u16name = iconvtext(dispname != nullptr ? std::string_view(dispname) :
	               "Folder " + std::to_string(source_id),
	               "UTF-8", "UTF-16LE");
	if (libpff_write_item_set_entry_value(fld.get(), PROP_ID(PR_DISPLAY_NAME),
	    PT_UNICODE, reinterpret_cast<const uint8_t *>(u16name.data()),
	    u16name.size(), &~unique_tie(err)) != 1)
		throw YError(pff_error("PW-1013", err));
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

/**
 * Convert a folder frame. What becomes of the folder depends on its role in
 * the mailbox it comes from:
 *
 * - The root folder, the top of the IPM subtree, the search root and the
 *   folder for deleted items are the folders of the same kind which every
 *   PST has.
 * - Search folders are left out with all they contain. So are hidden folders
 *   and the folders outside of the IPM subtree, unless --with-hidden is
 *   given.
 * - Any other folder is created beneath the folder that its parent in the
 *   stream has become, or beneath the top of the IPM subtree if there is no
 *   such folder.
 */
static int do_folder(archive &file, const ob_desc &obd,
    const TPROPVAL_ARRAY &props)
{
	if (g_show_tree) {
		fprintf(stderr, "mt2pff: Folder %llxh (parent=%llxh)\n",
			LLU{obd.nid}, LLU{obd.parent.folder_id});
		if (g_show_props)
			gi_print(0, props, ee_get_propname);
	}

	auto current_it = g_folder_map.find(obd.nid);
	auto parent_it  = g_folder_map.find(obd.parent.folder_id);

	/* The three cases are modeled like importer.cpp. (See comments over there.) */
	if (current_it != g_folder_map.end() && current_it->second.create) {
		auto fid_to = current_it->second.fid_to;
		if (fid_to == MAILBOX_FID_UNANCHORED)
			fid_to = file.m_ipm_nid;
		uint32_t new_nid = 0;
		auto fld = file.create_folder(fid_to, obd.nid, props, 0, &new_nid);
		if (fld == nullptr) {
			fprintf(stderr, "exm: folder for input object %llxh could not be created\n", LLU{obd.nid});
			return -1;
		}
		if (new_nid != 0) {
			if (g_show_tree)
				fprintf(stderr, "Updated mapping {%llxh -> %llxh}\n", LLU{obd.nid}, LLU{new_nid});
			current_it->second.create = false;
			current_it->second.fid_to = new_nid;
		}
		return 0;
	} else if (current_it != g_folder_map.end() && !current_it->second.create) {
		return 0;
	} else if (parent_it != g_folder_map.end()) {
		uint32_t new_nid = 0;
		auto fld = file.create_folder(parent_it->second.fid_to, obd.nid, props, 0, &new_nid);
		if (fld == nullptr) {
			fprintf(stderr, "exm: folder for input object %llxh could not be created\n", LLU{obd.nid});
			return -1;
		}
		if (new_nid != 0) {
			if (g_show_tree)
				fprintf(stderr, "exm: Learned new folder {%llxh -> %llxh}\n",
					LLU{obd.nid}, LLU{new_nid});
			g_folder_map.try_emplace(obd.nid, tgt_folder{false, new_nid});
		}
		return 0;
	}
	fprintf(stderr, "pff: No known placement method for FID %llxh, skipping.\n", LLU{obd.nid});
	return 0;
}

static int do_message(archive &file, const ob_desc &obd, message_content &ctnt)
{
	if (g_show_tree)
		fprintf(stderr, "exm: Message %llxh (parent=%llxh)\n",
			LLU{obd.nid}, LLU{obd.parent.folder_id});
	if (g_show_tree && g_show_props)
		gi_print(0, ctnt, ee_get_propname);
	exm_adjust_propids(ctnt);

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
	msg_sink sink(std::move(msg));
	return sink.write(std::move(ctnt));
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
		return do_folder(file, obd, props);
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
