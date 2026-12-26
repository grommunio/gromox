// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#define _GNU_SOURCE 1
#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <fmt/format.h>
#include <libHX/ctype_helper.h>
#include <libHX/endian.h>
#include <libHX/io.h>
#include <libHX/scope.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/fileio.h>
#include <gromox/genimport.hpp>
#include <gromox/list_file.hpp>
#include <gromox/mapidefs.h>
#include <gromox/paths.h>
#include <gromox/pcl.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/tie.hpp>
#include <gromox/util.hpp>

using namespace gromox;
using namespace gi_dump;
using LLU = unsigned long long;

std::string g_dstuser, g_storedir_s;
const char *g_storedir;
unsigned int g_user_id, g_wet_run = 1;
unsigned int g_public_folder, g_verbose_create;

YError::YError(const std::string &s) : m_str(s)
{}

YError::YError(std::string &&s) : m_str(std::move(s))
{}

YError::YError(const char *fmt, ...)
{
	if (strchr(fmt, '%') == nullptr) {
		m_str = fmt;
		return;
	}
	va_list args;
	va_start(args, fmt);
	std::unique_ptr<char[], stdlib_delete> strp;
	auto ret = vasprintf(&unique_tie(strp), fmt, args);
	va_end(args);
	m_str = ret >= 0 && strp != nullptr ? strp.get() : "vasprintf";
}

void gi_dump_folder_map(const gi_folder_map_t &map)
{
	if (!g_show_props)
		return;
	fprintf(stderr, "Folder map (%zu entries):\n", map.size());
	fprintf(stderr, "\t# HierID (hex) -> Target name\n");
	for (const auto &[nid, tgt] : map)
		fprintf(stderr, "\t%llxh -> %s (%s %llxh)\n", LLU{nid}, tgt.create_name.c_str(),
		        tgt.create ? "create under" : "splice into", LLU{tgt.fid_to});
}

void gi_dump_name_map(const gi_name_map_t &map)
{
	if (!g_show_props)
		return;
	fprintf(stderr, "Prologue's named property map (%zu entries):\n", map.size());
	fprintf(stderr, "\t# proptag (hex) -> MAPINAMEID definition:\n");
	for (const auto &[proptag, propname] : map)
		fprintf(stderr, "\t%08xh -> %s\n",
			proptag, propname.repr(16, 1).c_str());
}

namespace gromox {

const char *strerror_eof(ssize_t r)
{
	return r < 0 ? strerror(errno) : "Short read/EOF";
}

int mt_reader::validate_magic(std::string_view magic)
{
	if (magic.size() < 8 || memcmp(&magic[0], "GXMT", 4) != 0 ||
	    !HX_isdigit(magic[4]) || !HX_isdigit(magic[5]) ||
	    !HX_isdigit(magic[6]) || !HX_isdigit(magic[7])) {
		errstr = "Unrecognized input format. GXMT0005 file signature is missing.";
		return -EINVAL;
	}
	if (memcmp(&magic[4], "0005", 4) == 0)
		return 0;
	errstr = fmt::format("Input is from an unsupported version. "
	         "Observed signature \"{}\", but only \"GXMT0005\" is understood.", magic);
	return -EINVAL;
}

/**
 * Read an atom (length prefix + data portion). Returns 0 on EOF, or >0 on success.
 */
int mt_reader::read_atom(int fd, std::string &buf)
{
	uint64_t xsize = 0;
	auto ret = HXio_fullread(fd, &xsize, sizeof(xsize));
	if (ret == 0) {
		return 0;
	} else if (ret < 0 || static_cast<size_t>(ret) != sizeof(xsize)) {
		errstr = fmt::format("PG-1001: {}", strerror_eof(ret));
		return -EIO;
	}
	buf.resize(le64_to_cpu(xsize));
	ret = HXio_fullread(fd, buf.data(), buf.size());
	if (ret < 0 || static_cast<size_t>(ret) != buf.size()) {
		errstr = fmt::format("PG-1002: {}", strerror_eof(ret));
		return -EIO;
	}
	return 1;
}

static void *mt_zalloc(size_t x) { return calloc(1, x); }

int mt_reader::parse_folder_map(std::string_view buf, gi_folder_map_t &map)
{
	EXT_PULL ep;
	ep.init(buf.data(), buf.size(), mt_zalloc, EXT_FLAG_WCOUNT);
	uint64_t max = 0;
	if (ep.g_uint64(&max) != pack_result::ok) {
		errstr = "PG-1100";
		return -EIO;
	}
	for (size_t n = 0; n < max; ++n) {
		uint64_t nid;
		uint8_t create;
		uint64_t fidto;
		std::unique_ptr<char[], stdlib_delete> name;
		if (ep.g_uint64(&nid) != pack_result::ok ||
		    ep.g_uint8(&create) != pack_result::ok ||
		    ep.g_uint64(&fidto) != pack_result::ok ||
		    ep.g_str(&unique_tie(name)) != pack_result::ok) {
			errstr = "PG-1101";
			return -EIO;
		}
		map.insert_or_assign(nid, tgt_folder{!!create, fidto, name != nullptr ? name.get() : ""});
	}
	return 0;
}

/**
 * Read the header portion of a Gromox Mail Transfer stream.
 * @fd: file descriptor to read from
 *
 * Consumes bytes from the fd.
 * Returns <0 on problems (errstr will be set), 0 if EOF was reached before
 * anything was read, or >0 on success.
 */
int mt_reader::read_base_maps(int fd) try
{
	std::string buf;
	buf.resize(8);
	auto ret = HXio_fullread(fd, buf.data(), buf.size());
	if (ret == 0)
		return 0;
	if (ret < 0 || static_cast<size_t>(ret) != buf.size()) {
		errstr = fmt::format("PG-1126: {}", strerror_eof(ret));
		return -EINVAL;
	}
	auto err = validate_magic(buf);
	if (err != 0)
		return err;
	ret = HXio_fullread(fd, &m_splice, 1);
	if (ret < 0 || static_cast<size_t>(ret) != 1) {
		errstr = fmt::format("PG-1120: {}", strerror_eof(ret));
		return -EIO;
	}
	ret = HXio_fullread(fd, &m_public, 1);
	if (ret < 0 || static_cast<size_t>(ret) != 1) {
		errstr = fmt::format("PG-1124: {}", strerror_eof(ret));
		return -EIO;
	}

	/* Folder mapping */
	ret = read_atom(fd, buf);
	if (ret == 0)
		return -EIO;
	else if (ret < 0)
		return ret;
	ret = parse_folder_map(buf, m_folder_map);
	if (ret != 0)
		return ret;

	/* Named properties */
	ret = read_atom(fd, buf);
	if (ret == 0)
		return -EIO;
	else if (ret < 0)
		return ret;
	ret = parse_name_map(buf, m_name_map);
	if (ret != 0)
		return ret;
	return 1;
} catch (const std::bad_alloc &) {
	return ENOMEM;
}

} /* namespace gromox */

void gi_folder_map_write(const gi_folder_map_t &map)
{
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, EXT_FLAG_WCOUNT))
		throw std::bad_alloc();
	if (ep.p_uint64(map.size()) != pack_result::ok)
		throw YError("PG-1102");
	for (const auto &[nid, tgt] : map)
		if (ep.p_uint64(nid) != pack_result::ok ||
		    ep.p_uint8(!!tgt.create) != pack_result::ok ||
		    ep.p_uint64(tgt.fid_to) != pack_result::ok ||
		    ep.p_str(tgt.create_name.c_str()) != pack_result::ok)
			throw YError("PG-1103");
	uint64_t xsize = cpu_to_le64(ep.m_offset);
	if (HXio_fullwrite(STDOUT_FILENO, &xsize, sizeof(xsize)) < 0)
		throw YError("PG-1104: %s", strerror(errno));
	if (HXio_fullwrite(STDOUT_FILENO, ep.m_vdata, ep.m_offset) < 0)
		throw YError("PG-1106: %s", strerror(errno));
}

namespace gromox {

int mt_reader::parse_name_map(std::string_view buf, gi_name_map_t &map)
{
	EXT_PULL ep;
	ep.init(buf.data(), buf.size(), mt_zalloc, EXT_FLAG_WCOUNT);
	uint64_t max = 0;
	if (ep.g_uint64(&max) != pack_result::ok) {
		errstr = "PG-1108";
		return -EIO;
	}
	for (size_t n = 0; n < max; ++n) {
		proptag_t proptag;
		PROPERTY_NAME propname{};
		if (ep.g_uint32(&proptag) != pack_result::ok ||
		    ep.g_propname(&propname) != pack_result::ok) {
			errstr = "PG-1109";
			return -EIO;
		}
		map.insert_or_assign(proptag, std::move(propname));
	}
	return 0;
}

int mt_writer::write_namedprop(int fd, propid_t le_id, const property_name &name)
{
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, EXT_FLAG_WCOUNT))
		throw YError("ENOMEM");
	auto proptag = PROP_TAG(PT_UNSPECIFIED, le_id);
	if (ep.p_uint32(GXMT_NAMEDPROP) != pack_result::success ||
	    ep.p_uint64(proptag) != pack_result::success ||
	    ep.p_uint32(0) != pack_result::success ||
	    ep.p_uint64(0) != pack_result::success ||
	    ep.p_propname(name) != pack_result::success) {
		errstr = "PG-1150";
		return -ENOMEM;
	}
	uint64_t xsize = cpu_to_le64(ep.m_offset);
	if (HXio_fullwrite(fd, &xsize, sizeof(xsize)) < 0) {
		errstr = fmt::format("PG-1151: {}", strerror(errno));
		return -EIO;
	} else if (HXio_fullwrite(fd, ep.m_vdata, ep.m_offset) < 0) {
		errstr = fmt::format("PG-1152: {}", strerror(errno));
		return -EIO;
	}
	return 0;
}

}

void gi_name_map_write(const gi_name_map_t &map)
{
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, EXT_FLAG_WCOUNT))
		throw std::bad_alloc();
	if (ep.p_uint64(map.size()) != pack_result::ok)
		throw YError("PG-1110");
	for (const auto &[proptag, xn] : map) {
		static_assert(sizeof(gi_name_map_t::key_type) == sizeof(uint32_t),
			"Something is fishy with the definition of gi_name_map");
		if (ep.p_uint32(proptag) != pack_result::ok ||
		    ep.p_propname(static_cast<PROPERTY_NAME>(xn)) != pack_result::ok)
			throw YError("PG-1111");
	}
	uint64_t xsize = cpu_to_le64(ep.m_offset);
	if (HXio_fullwrite(STDOUT_FILENO, &xsize, sizeof(xsize)) < 0)
		throw YError("PG-1112: %s", strerror(errno));
	if (HXio_fullwrite(STDOUT_FILENO, ep.m_vdata, ep.m_offset) < 0)
		throw YError("PG-1114: %s", strerror(errno));
}

int exm_set_change_keys(TPROPVAL_ARRAY *props, eid_t change_num,
    const BINARY *oldpcl)
{
	/* Set the change key and initial PCL for the object */
	XID zxid{g_public_folder ? rop_util_make_domain_guid(g_user_id) :
	         rop_util_make_user_guid(g_user_id), change_num};
	char tmp_buff[22];
	BINARY bxid;
	EXT_PUSH ep;
	if (!ep.init(tmp_buff, std::size(tmp_buff), 0) ||
	    ep.p_xid(zxid) != pack_result::ok) {
		fprintf(stderr, "exm: ext_push: ENOMEM\n");
		return -ENOMEM;
	}
	bxid.pv = tmp_buff;
	bxid.cb = ep.m_offset;
	PCL pcl;
	if (oldpcl != nullptr)
		pcl.deserialize(oldpcl);
	if (!pcl.replace(zxid)) {
		fprintf(stderr, "exm: pcl_append: ENOMEM\n");
		return -ENOMEM;
	}
	binary_ptr pclbin(pcl.serialize());
	if (pclbin == nullptr) {
		fprintf(stderr, "exm: pcl_serialize: ENOMEM\n");
		return -ENOMEM;
	}
	ec_error_t ret;
	if ((ret = props->set(PidTagChangeNumber, &change_num)) != ecSuccess ||
	    (ret = props->set(PR_CHANGE_KEY, &bxid)) != ecSuccess ||
	    (ret = props->set(PR_PREDECESSOR_CHANGE_LIST, pclbin.get())) != ecSuccess) {
		fprintf(stderr, "%s: %s\n", __func__, mapi_strerror(ret));
		return ece2nerrno(ret);
	}
	return 0;
}

/**
 * @idx:	zero-based index for selecting attachment
 */
errno_t gi_decapsulate_attachment(message_content_ptr &ctnt, unsigned int idx)
{
	auto &atxlist = *ctnt->children.pattachments;
	if (idx >= atxlist.count || atxlist.pplist[idx])
		return ENOENT;
	auto &ebptr = atxlist.pplist[idx]->pembedded;
	if (ebptr == nullptr)
		return ENOENT;
	auto embed = std::move(ebptr);
	ebptr = nullptr;
	ctnt.reset(embed);
	return 0;
}
