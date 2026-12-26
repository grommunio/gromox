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
#include <mysql.h>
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
#include <gromox/config_file.hpp>
#include <gromox/database_mysql.hpp>
#include <gromox/exmdb_client.hpp>
#include <gromox/exmdb_rpc.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/fileio.h>
#include <gromox/genimport.hpp>
#include <gromox/list_file.hpp>
#include <gromox/mapidefs.h>
#include <gromox/paths.h>
#include <gromox/pcl.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/svc_loader.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/tie.hpp>
#include <gromox/util.hpp>

using namespace std::string_literals;
using namespace gromox;
using namespace gi_dump;
using LLU = unsigned long long;

std::string g_dstuser, g_storedir_s;
const char *g_storedir;
unsigned int g_user_id, g_wet_run = 1;
unsigned int g_public_folder, g_verbose_create;
static thread_local alloc_context g_alloc_mgr;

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

namespace gromox{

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

uint16_t gi_resolve_namedprop(const PROPERTY_XNAME &xpn_req)
{
	const property_name pna_req[] = {static_cast<property_name>(xpn_req)};
	PROPID_ARRAY pid_rsp{};
	if (!exmdb_client->get_named_propids(g_storedir, TRUE, pna_req, &pid_rsp))
		throw YError("PF-1047: request to server for propname mapping failed");
	if (pid_rsp.size() != std::size(pna_req))
		throw YError("PF-1048");
	return pid_rsp[0];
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

int exm_permissions(eid_t fid, const std::vector<PERMISSION_DATA> &perms)
{
	if (perms.size() == 0)
		return 0;
	if (!exmdb_client->update_folder_permission(g_storedir, fid, false,
	    perms.size(), perms.data())) {
		fprintf(stderr, "exm: update_folder_perm(%llxh) RPC failed\n", LLU{fid});
		return -EIO;
	}
	return 0;
}

static std::string sql_escape(MYSQL *sqh, const char *in)
{
	std::string out;
	out.resize(strlen(in) * 2 + 1);
	auto ret = mysql_real_escape_string(sqh, out.data(), in, strlen(in));
	out.resize(ret);
	return out;
}

static std::unique_ptr<MYSQL, mysql_delete> sql_login()
{
	auto cfg = config_file_initd("mysql_adaptor.cfg", PKGSYSCONFDIR, nullptr);
	if (cfg == nullptr) {
		fprintf(stderr, "exm: No mysql_adaptor.cfg: %s\n", strerror(errno));
		return nullptr;
	}
	auto sql_host = cfg->get_value("mysql_host");
	auto v = cfg->get_value("mysql_port");
	auto sql_port = v != nullptr ? strtoul(v, nullptr, 0) : 0;
	auto sql_user = cfg->get_value("mysql_username");
	if (sql_user == nullptr)
		sql_user = "root";
	auto sql_pass = cfg->get_value("mysql_password");
	auto sql_dbname = cfg->get_value("mysql_dbname");
	if (sql_dbname == nullptr)
		sql_dbname = "email";
	std::unique_ptr<MYSQL, mysql_delete> conn(mysql_init(nullptr));
	if (conn == nullptr) {
		fprintf(stderr, "exm: mysql_init failed\n");
		return nullptr;
	}
	mysql_options(conn.get(), MYSQL_READ_DEFAULT_GROUP, "client");
	if (mysql_real_connect(conn.get(), sql_host, sql_user, sql_pass,
	    sql_dbname, sql_port, nullptr, 0) == nullptr) {
		fprintf(stderr, "exm: Failed to connect to SQL %s@%s: %s\n",
		        sql_user, sql_host, mysql_error(conn.get()));
		return nullptr;
	}
	if (mysql_set_character_set(conn.get(), "utf8mb4") != 0) {
		fprintf(stderr, "mysql: \"utf8mb4\" not available: %s\n",
		        mysql_error(conn.get()));
		return nullptr;
	}
	return conn;
}

static int sql_meta(MYSQL *sqh, const char *username, bool is_domain,
    unsigned int *user_id, std::string &storedir) try
{
	std::string query = is_domain ?
		("SELECT `id`, `homedir` FROM `domains` WHERE `domainname`='"s + sql_escape(sqh, username) + "'") :
		("SELECT `id`, `maildir` FROM `users` WHERE `username`='"s + sql_escape(sqh, username) + "'");
	if (mysql_real_query(sqh, query.c_str(), query.size()) != 0) {
		fprintf(stderr, "exm: mysql_query: %s\n", mysql_error(sqh));
		return -EINVAL;
	}
	DB_RESULT result = mysql_store_result(sqh);
	if (result == nullptr) {
		fprintf(stderr, "exm: mysql_store: %s\n", mysql_error(sqh));
		return -ENOENT;
	}
	auto row = result.fetch_row();
	if (row == nullptr)
		return -ENOENT;
	*user_id = strtoul(row[0], nullptr, 0);
	storedir = znul(row[1]);
	return 0;
} catch (const std::bad_alloc &) {
	return -ENOMEM;
}

static int sql_dir_to_user(MYSQL *sqh, const char *dir,
    unsigned int &user_id, std::string &username) try
{
	auto query = "SELECT `id`, `username` FROM `users` WHERE `maildir`='"s + sql_escape(sqh, dir) + "'";
	if (mysql_real_query(sqh, query.c_str(), query.size()) != 0) {
		fprintf(stderr, "exm: mysql_query: %s\n", mysql_error(sqh));
		return -EINVAL;
	}
	DB_RESULT result = mysql_store_result(sqh);
	if (result == nullptr) {
		fprintf(stderr, "exm: mysql_store: %s\n", mysql_error(sqh));
		return -ENOENT;
	}
	auto row = result.fetch_row();
	if (row == nullptr || row[0] == nullptr || row[1] == nullptr)
		return -ENOENT;
	user_id = strtoul(row[0], nullptr, 0);
	username = row[1];
	return 0;
} catch (const std::bad_alloc &) {
	return -ENOMEM;
}

static void *gi_alloc(size_t z) { return g_alloc_mgr.alloc(z); }
static void gi_free(void *) {}

int gi_setup_by_dir(const char *dir)
{
	auto sqh = sql_login();
	if (sqh == nullptr)
		return EXIT_FAILURE;
	g_storedir_s = dir;
	for (auto z = g_storedir_s.size(); z > 1 && g_storedir_s[z-1] == '/'; --z)
		g_storedir_s[z-1] = '\0';
	g_storedir = g_storedir_s.c_str();
	auto ret = sql_dir_to_user(sqh.get(), g_storedir, g_user_id, g_dstuser);
	if (ret == -ENOENT) {
		fprintf(stderr, "exm: No user with homedir \"%s\"\n", g_storedir);
		fprintf(stderr, "exm: (No attempt was made to locate a domain mailbox)\n");
		return EXIT_FAILURE;
	} else if (ret < 0) {
		fprintf(stderr, "get_id_from_maildir(\"%s\"): %s\n",
		        g_storedir, strerror(-ret));
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

int gi_setup_by_user(const char *username)
{
	if (*username == '@') {
		g_public_folder = true;
		++username;
	}
	g_dstuser = username;
	auto sqh = sql_login();
	if (sqh == nullptr)
		return EXIT_FAILURE;
	auto ret = sql_meta(sqh.get(), g_dstuser.c_str(), g_public_folder,
	           &g_user_id, g_storedir_s);
	sqh.reset();
	if (ret == -ENOENT) {
		fprintf(stderr, "exm: No such %s \"%s\"\n",
		        g_public_folder ? "domain" : "username", g_dstuser.c_str());
		return EXIT_FAILURE;
	} else if (ret < 0) {
		fprintf(stderr, "exm: sql_meta(\"%s\"): %s\n",
		        g_dstuser.c_str(), strerror(-ret));
		return EXIT_FAILURE;
	}
	g_storedir = g_storedir_s.c_str();
	return EXIT_SUCCESS;
}

namespace {

static constexpr std::pair<const char *, uint8_t> fld_special_names[] = {
	{"", PRIVATE_FID_ROOT},
	{"ARCHIVE", PRIVATE_FID_ARCHIVE},
	{"CALENDAR", PRIVATE_FID_CALENDAR},
	{"COMMON_VIEWS", PRIVATE_FID_COMMON_VIEWS},
	{"CONFLICTS", PRIVATE_FID_CONFLICTS},
	{"CONTACTS", PRIVATE_FID_CONTACTS},
	{"CONVERSATION_HISTORY", PRIVATE_FID_CONVERSATION_HISTORY},
	{"DEFERRED_ACTION", PRIVATE_FID_DEFERRED_ACTION},
	{"DELETED", PRIVATE_FID_DELETED_ITEMS},
	{"DRAFT", PRIVATE_FID_DRAFT},
	{"DRAFTS", PRIVATE_FID_DRAFT},
	{"FINDER", PRIVATE_FID_FINDER},
	{"INBOX", PRIVATE_FID_INBOX},
	{"IPM_SUBTREE", PRIVATE_FID_IPMSUBTREE},
	{"JOURNAL", PRIVATE_FID_JOURNAL},
	{"JUNK", PRIVATE_FID_JUNK},
	{"LOCAL_FAILURES", PRIVATE_FID_LOCAL_FAILURES},
	{"NOTES", PRIVATE_FID_NOTES},
	{"OUTBOX", PRIVATE_FID_OUTBOX},
	{"RECIPIENT_CACHE", PRIVATE_FID_RECIPIENT_CACHE},
	{"SENT", PRIVATE_FID_SENT_ITEMS},
	{"SERVER_FAILURES", PRIVATE_FID_SERVER_FAILURES},
	{"SHORTCUTS", PRIVATE_FID_SHORTCUTS},
	{"SYNC_ISSUES", PRIVATE_FID_SYNC_ISSUES},
	{"TASKS", PRIVATE_FID_TASKS},
	{"TRASH", PRIVATE_FID_DELETED_ITEMS},
	{"VIEWS", PRIVATE_FID_VIEWS},
	{"WASTEBASKET", PRIVATE_FID_DELETED_ITEMS},
};

}

eid_t gi_lookup_eid_by_name(const char *dir, const char *name)
{
	const char *sep = strpbrk(name, "/\\"); /* CONST-STRCHR-MARKER */
	if (sep == nullptr)
		sep = "/";
	auto pathcomp = gx_split(name, *sep);
	if (pathcomp.size() == 0)
		return 0;
	auto ptr = std::lower_bound(std::begin(fld_special_names), std::end(fld_special_names),
	           pathcomp[0].c_str(), [](const std::pair<const char *, uint8_t> &pair, const char *x) STATIC_IN_CXX23 {
	           	return strcasecmp(pair.first, x) < 0;
	           });
	if (ptr == std::end(fld_special_names) ||
	    strcasecmp(ptr->first, pathcomp[0].c_str()) != 0)
		return 0;

	eid_t fid(1, ptr->second);
	for (size_t i = 1; i < pathcomp.size(); ++i) {
		if (pathcomp[i].empty())
			continue;
		RESTRICTION_CONTENT rst_4 = {FL_IGNORECASE, PR_DISPLAY_NAME, {PR_DISPLAY_NAME, deconst(pathcomp[i].c_str())}};
		RESTRICTION_EXIST rst_3   = {PR_DISPLAY_NAME};
		RESTRICTION rst_2[2]      = {{RES_EXIST, {&rst_3}}, {RES_CONTENT, {&rst_4}}};
		RESTRICTION_AND_OR rst_1  = {std::size(rst_2), rst_2};
		RESTRICTION rst           = {RES_AND, {&rst_1}};
		uint32_t table_id = 0, rowcount = 0;
		if (!exmdb_client->load_hierarchy_table(dir, fid, nullptr,
		    0, &rst, &table_id, &rowcount)) {
			mlog(LV_ERR, "load_hierarchy_table RPC rejected");
			return 0;
		}
		auto cl_0 = HX::make_scope_exit([&]() { exmdb_client->unload_table(dir, table_id); });

		static constexpr proptag_t qtags[] = {PidTagFolderId};
		tarray_set rowset;
		if (!exmdb_client->query_table(dir, nullptr, CP_ACP, table_id,
		    qtags, 0, rowcount, &rowset)) {
			mlog(LV_ERR, "query_table RPC rejected");
			return 0;
		}
		if (rowset.count == 0) {
			return 0;
		} else if (rowset.count > 1) {
			mlog(LV_ERR, "\"%s\" is ambiguous.", pathcomp[i].c_str());
			return 0;
		}
		auto newfid = rowset.pparray[0]->get<const eid_t>(PidTagFolderId);
		if (newfid == nullptr)
			return 0;
		fid = *newfid;
	}
	return fid;
}

eid_t gi_lookup_eid_any_way(const char *dir, const char *name)
{
	char *end = nullptr;
	auto pure_id = strtoull(name, &end, 0);
	if (end != name && *znul(end) == '\0')
		return eid_t(1, pure_id);
	return gi_lookup_eid_by_name(dir, name);
}

int gi_startup_client(unsigned int maxconn)
{
	exmdb_rpc_alloc = gi_alloc;
	exmdb_rpc_free = gi_free;
	exmdb_client.emplace(maxconn);
	return exmdb_client_run(PKGSYSCONFDIR);
}

void gi_purge_alloc()
{
	g_alloc_mgr.clear();
}

void gi_shutdown()
{
	g_alloc_mgr.clear();
	exmdb_client.reset();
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
