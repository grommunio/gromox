#pragma once
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <json/value.h>
#include <gromox/element_data.hpp>
#include <gromox/fileio.h>
#include <gromox/pcl.hpp>
#include <gromox/rop_util.hpp>

enum {
	GXMT_FOLDER = static_cast<unsigned int>(MAPI_FOLDER),
	GXMT_MESSAGE = static_cast<unsigned int>(MAPI_MESSAGE),
	GXMT_NAMEDPROP = 250U,
};

struct PERMISSION_DATA;

namespace gromox {

class YError final : public std::exception {
	public:
	YError(const std::string &);
	YError(std::string &&);
	YError(const char *fmt, ...) __attribute__((format(printf, 2, 3)));
	virtual const char *what() const noexcept { return m_str.c_str(); }

	protected:
	std::string m_str;
};

using gi_name_map_t = std::unordered_map<gromox::proptag_t, PROPERTY_XNAME>;
struct namedprop_bimap;

struct parent_desc {
	/* Here, MAPI_STORE is used to mean "unset" */
	enum mapi_object_type type = MAPI_STORE;
	union {
		void *unknown = nullptr;
		uint64_t folder_id;
		MESSAGE_CONTENT *message;
		ATTACHMENT_CONTENT *attach;
	};
	namedprop_bimap *names = nullptr;

	static inline parent_desc as_msg(MESSAGE_CONTENT *m)
	{
		parent_desc d{MAPI_MESSAGE};
		d.message = m;
		return d;
	}
	static inline parent_desc as_attach(ATTACHMENT_CONTENT *a)
	{
		parent_desc d{MAPI_ATTACH};
		d.attach = a;
		return d;
	}
	static inline parent_desc as_folder(uint64_t id)
	{
		parent_desc d{MAPI_FOLDER};
		d.folder_id = id;
		return d;
	}
};

struct tgt_folder {
	bool create = false;
	uint64_t fid_to = 0;
	std::string create_name;
};

using gi_folder_map_t = std::unordered_map<uint64_t, tgt_folder>;

class GX_EXPORT mt_reader {
	public:
	int read_atom(int fd, std::string &);
	int read_base_maps(int fd);

	bool m_splice = false, m_public = false;
	gi_folder_map_t m_folder_map;
	gi_name_map_t m_name_map;
	std::string errstr;

	protected:
	int validate_magic(std::string_view);
	int parse_folder_map(std::string_view, gi_folder_map_t &);
	int parse_name_map(std::string_view, gi_name_map_t &);
};

class GX_EXPORT mt_writer {
	public:
	int write_namedprop(int fd, propid_t, const property_name &);
	std::string errstr;
};

extern GX_EXPORT const char *strerror_eof(ssize_t);

}

extern std::string g_dstuser, g_storedir_s;
extern const char *g_storedir;
extern unsigned int g_user_id, g_wet_run;
extern unsigned int g_public_folder, g_verbose_create;

extern void gi_dump_folder_map(const gromox::gi_folder_map_t &);
extern void gi_dump_name_map(const gromox::gi_name_map_t &);
extern void gi_folder_map_read(std::string_view, gromox::gi_folder_map_t &);
extern void gi_folder_map_write(const gromox::gi_folder_map_t &);
extern void gi_name_map_read(std::string_view, gromox::gi_name_map_t &);
extern void gi_name_map_write(const gromox::gi_name_map_t &);
extern gromox::propid_t gi_resolve_namedprop(const PROPERTY_XNAME &);
extern int exm_set_change_keys(TPROPVAL_ARRAY *props, eid_t cn, const BINARY *oldpcl = nullptr);
extern int exm_permissions(eid_t, const std::vector<PERMISSION_DATA> &);
extern int gi_setup_by_user(const char *);
extern int gi_setup_by_dir(const char *);
extern int gi_startup_client(unsigned int maxconn = 1);
extern eid_t gi_lookup_eid_by_name(const char *dir, const char *name);
extern eid_t gi_lookup_eid_any_way(const char *dir, const char *name); /* also accepts numeric folder ID */
extern void gi_purge_alloc();
extern void gi_shutdown();
extern gromox::errno_t gi_decapsulate_attachment(gromox::message_content_ptr &, unsigned int);
