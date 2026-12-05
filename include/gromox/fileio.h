#pragma once
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <unistd.h>
#include <vector>
#include <sys/types.h>
#include <gromox/defs.h>

struct BINARY;

extern GX_EXPORT gromox::errno_t read_file_by_line(const char *file, std::vector<std::string> &);
extern GX_EXPORT gromox::errno_t read_file_by_line(const char *file, const char *sdlist, std::vector<std::string> &);

namespace gromox {

struct GX_EXPORT file_deleter {
	STATIC_IN_CXX23 inline void operator()(DIR *d) CONST_BEFORE_CXX23 { closedir(d); }
	STATIC_IN_CXX23 inline void operator()(FILE *f) CONST_BEFORE_CXX23 { fclose(f); }
};

struct GX_EXPORT DIR_mp {
	std::string m_path;
	std::unique_ptr<DIR, file_deleter> m_dir;
};

/**
 * open_anon():	make a file
 * open_link():	make a file that can subsequently be linked into the filesystem
 * linkto():	make the temporary permannt using a given name
 * 		[requires open_link to be used]
 */
class GX_EXPORT tmpfile {
	public:
	tmpfile() = default;
	tmpfile(const tmpfile &) = delete;
	tmpfile(tmpfile &&o) noexcept :
		m_fd(o.m_fd), m_path(std::move(o.m_path))
	{
		o.m_fd = -1;
		o.m_path.clear();
	}
	~tmpfile() { close(); }
	tmpfile &operator=(const tmpfile &) = delete;
	tmpfile &operator=(tmpfile &&o) noexcept
	{
		if (this == &o)
			return *this;
		close();
		m_fd = o.m_fd;
		o.m_fd = -1;
		m_path = std::move(o.m_path);
		o.m_path.clear();
		return *this;
	}
	operator int() const { return m_fd; }
	void close();
	int open_anon(const char *dir, unsigned int flags, unsigned int mode = FMODE_PRIVATE);
	int open_linkable(const char *dir, unsigned int flags, unsigned int mode = FMODE_PRIVATE);
	errno_t link_to_overwrite(const char *newpath);
	errno_t link_to_noreplace(const char *newpath);

	int m_fd = -1;
	std::string m_path;

	private:
	int open_impl(const char *dir, unsigned int flags, unsigned int mode, bool anon);
};

/**
 * close_rd: Regular closing routine, generally meant for read-only fds.
 * close_wr: Preferably use this when the wrapped fd is in read-write mode.
 *           (close() could return an error, e.g. disk full)
 */
class GX_EXPORT wrapfd {
	public:
	wrapfd() = default;
	wrapfd(int z) noexcept : m_fd{z} {}
	wrapfd(wrapfd &&o) noexcept
	{
		close_rd();
		m_fd = o.m_fd;
		o.m_fd = -1;
	}
	~wrapfd() { close_rd(); }
	int get() const noexcept { return m_fd; }
	int release() noexcept { int t = m_fd; m_fd = -1; return t; }
	errno_t close_rd() noexcept;
	GX_WUR errno_t close_wr() noexcept { return close_rd(); };
	wrapfd &operator=(wrapfd &&o) noexcept {
		if (this == &o)
			return *this;
		close_rd();
		m_fd = o.m_fd;
		o.m_fd = -1;
		return *this;
	}

	private:
	int m_fd = -1;
};

enum {
	REND_HTMLTOPLAIN = 0x1,
	REND_HTMLTORTF = 0x2,
	REND_RTFTOHTML = 0x3,
	REND_CONVMASK = 0xf,

	REND_W3M = 0x20,
	REND_CHAWAN = 0x30,
	/* From here on, UTF-8 forced for these conversion programs: */
	REND_PANDOC = 0x40,
	REND_INT = 0x50,
	REND_SOFFICE = 0x60,
	REND_PROGMASK = 0xf0,

	REND_W3M_HTP = REND_W3M | REND_HTMLTOPLAIN,
	REND_CHAWAN_HTP = REND_CHAWAN | REND_HTMLTOPLAIN,
	REND_PANDOC_HTP = REND_PANDOC | REND_HTMLTOPLAIN,
	REND_PANDOC_HTR = REND_PANDOC | REND_HTMLTORTF,
	REND_PANDOC_RTH = REND_PANDOC | REND_RTFTOHTML,
	REND_INT_RTH = REND_INT | REND_RTFTOHTML,
	REND_SOFFICE_HTP = REND_SOFFICE | REND_HTMLTOPLAIN,
	REND_SOFFICE_HTR = REND_SOFFICE | REND_HTMLTORTF,
	REND_SOFFICE_RTH = REND_SOFFICE | REND_RTFTOHTML,
};

extern GX_EXPORT errno_t canonical_hostname(std::string &);
extern GX_EXPORT pid_t popenfd(const char *, const char *const *, int *, int *, int *, const char *const *, unsigned int flags = 0);
extern GX_EXPORT int convert_doc_with_program(std::string_view, const char *in_cset, std::string &out, unsigned int rend);
extern GX_EXPORT DIR_mp opendir_sd(const char *, const char *);
extern GX_EXPORT std::unique_ptr<FILE, file_deleter> fopen_sd(const char *, const char *);
extern GX_EXPORT std::string zstd_decompress(std::string_view);
extern GX_EXPORT size_t gx_decompressed_size(const char *);
extern GX_EXPORT errno_t gx_decompress_file(const char *, std::string &);
extern GX_EXPORT errno_t gx_compress_tofd(std::string_view, int fd, uint8_t complvl = 0);
extern GX_EXPORT errno_t gx_compress_tofile(std::string_view, const char *outfile, uint8_t complvl = 0, unsigned int mode = FMODE_PRIVATE);
extern GX_EXPORT int gx_mkbasedir(const char *file, unsigned int mode);
extern GX_EXPORT bool midstr_ok(std::string_view);

extern GX_EXPORT int popenfd_keepfd_marker;
enum {
	POPENFD_SETPGRP = 0x1U,
};
#define POPENFD_NULL (nullptr)
#define POPENFD_KEEP (&::gromox::popenfd_keepfd_marker)

}
