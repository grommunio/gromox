// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iconv.h>
#include <memory>
#include <netdb.h>
#include <optional>
#include <poll.h>
#include <semaphore>
#include <spawn.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>
#include <zstd.h>
#include <libHX/ctype_helper.h>
#include <libHX/defs.h>
#include <libHX/endian.h>
#include <libHX/io.h>
#include <libHX/libxml_helper.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <libxml/HTMLparser.h>
#include <libxml/HTMLtree.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#if defined(HAVE_SYS_XATTR_H)
#	include <sys/xattr.h>
#endif
#include <gromox/archive.hpp>
#include <gromox/config_file.hpp>
#include <gromox/defs.h>
#include <gromox/fileio.h>
#include <gromox/mapidefs.h>
#include <gromox/paths.h>
#include <gromox/util.hpp>

using namespace std::string_literals;
using namespace gromox;

extern "C" {
extern char **environ;
}

namespace {

struct popen_fdset {
	int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1}, null = -1;

	popen_fdset() = default;
	~popen_fdset()
	{
		if (in[0] != -1) close(in[0]);
		if (in[1] != -1) close(in[1]);
		if (out[0] != -1) close(out[0]);
		if (out[1] != -1) close(out[1]);
		if (err[0] != -1) close(err[0]);
		if (err[1] != -1) close(err[1]);
		if (null != -1) close(null);
	}
	NOMOVE(popen_fdset);
};

struct soffice_param {
	soffice_param(const std::string &tmpdir, const char *tn);
	~soffice_param();
	NOMOVE(soffice_param);

	std::string outdir, prefarg;
	bool ok = false;
};

}

static constexpr char tmpfile_charpool[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
static std::counting_semaphore<> g_soffice_slots(std::max(2U,
	std::thread::hardware_concurrency()));

soffice_param::soffice_param(const std::string &tmpdir, const char *tn)
{
	outdir = tmpdir + "/" + tn + ".d";
	if (::mkdir(outdir.c_str(), S_IRWXU) != 0) {
		outdir.clear();
		return;
	}
	auto prefdir = outdir + "/prefs";
	if (::mkdir(prefdir.c_str(), S_IRWXU) != 0)
		return;
	prefarg = "-env:UserInstallation=file://" + prefdir;
	ok = true;
}

soffice_param::~soffice_param()
{
	if (!outdir.empty() && HX_rrmdir(outdir.c_str()) < 0)
		/* ignore */;
}

archive::~archive()
{
	if (mapped_area != nullptr)
		munmap(deconst(mapped_area), mapped_size);
}

errno_t archive::open(const char *file)
{
	wrapfd fd(::open(file, O_RDONLY | O_BINARY | O_CLOEXEC));
	if (fd.get() < 0)
		return errno;
	struct stat sb;
	if (fstat(fd.get(), &sb) < 0)
		return errno;
	if (mapped_area != nullptr)
		munmap(deconst(mapped_area), mapped_size);
	mapped_size = sb.st_size;
	mapped_area = static_cast<char *>(mmap(nullptr, mapped_size, PROT_READ, MAP_SHARED, fd.get(), 0));
	if (mapped_area == (void *)-1)
		return errno;
	if (mapped_size < 12 || memcmp(mapped_area, "PACK", 4) != 0)
		return EINVAL;
	auto dirofs   = le32p_to_cpu(&mapped_area[4]);
	auto dirbytes = le32p_to_cpu(&mapped_area[8]);
	auto dirsize  = dirbytes / 64;
	if (dirofs > mapped_size || dirbytes > mapped_size - dirofs)
		return EINVAL;
	entries.clear();
	for (unsigned int i = 0; i < dirsize; ++i) {
		auto deofs = dirofs + 64 * i;
		auto entryofs = le32p_to_cpu(&mapped_area[deofs+56]);
		auto entrysz  = le32p_to_cpu(&mapped_area[deofs+60]);
		if (entryofs > mapped_size || entrysz > mapped_size - entryofs)
			return EINVAL;
		std::string_view name(&mapped_area[deofs], strnlen(&mapped_area[deofs], 56));
		std::string_view data(&mapped_area[entryofs], entrysz);
		entries.emplace(std::move(name), std::move(data));
	}
	return 0;
}

const std::string_view *archive::find(const std::string &file) const
{
	auto i = entries.find(file);
	return i == entries.cend() ? nullptr : &i->second;
}

/**
 * Routine intended for programs:
 *
 * Read user-specified config file (@ov) or, if that is unset, try the default file
 * (@fb, located in default searchpaths) in silent mode.
 */
std::shared_ptr<config_file> config_file_prg(const char *ov, const char *fb,
    const cfg_directive *key_desc)
{
	if (ov == nullptr)
		return config_file_initd(fb, PKGSYSCONFDIR, key_desc);
	auto cfg = config_file_init(ov, key_desc);
	if (cfg == nullptr)
		mlog(LV_ERR, "config_file_init %s: %s", ov, strerror(errno));
	return cfg;
}

BOOL config_file::save()
{
	if (!m_touched)
		return TRUE;
	std::unique_ptr<FILE, file_deleter> fp(fopen(m_filename.c_str(), "w"));
	if (fp == nullptr) {
		fprintf(stderr, "config_file.save %s: %s\n", m_filename.c_str(), strerror(errno));
		return false;
	}
	for (const auto &kv : m_vars)
		fprintf(fp.get(), "%s = %s\n", kv.first.c_str(), kv.second.m_val.c_str());
	return TRUE;
}

void tmpfile::close()
{
	if (m_fd < 0)
		return;
	::close(m_fd);
	m_fd = -1;
	if (m_path.empty())
		return;
	if (::remove(m_path.c_str()) < 0 && errno != ENOENT)
		mlog(LV_ERR, "E-2902: remove %s: %s", m_path.c_str(), strerror(errno));
	m_path.clear();
}

int tmpfile::open_anon(const char *dir, unsigned int flags, unsigned int mode)
{
#if defined(O_TMPFILE)
	return open_impl(dir, flags, mode, true);
#else
	return open_impl(dir, flags, mode, false);
#endif
}

int tmpfile::open_linkable(const char *dir, unsigned int flags, unsigned int mode)
{
	return open_impl(dir, flags, mode, false);
}

int tmpfile::open_impl(const char *dir, unsigned int flags, unsigned int mode,
    bool make_anon) try
{
	close();
#ifdef O_TMPFILE
	if (make_anon) {
		m_path.clear();
		m_fd = ::open(dir, O_TMPFILE | O_CLOEXEC | flags, mode);
		if (m_fd >= 0)
			return m_fd;
		if (errno != EISDIR && errno != EOPNOTSUPP)
			return -errno;
	}
#endif
	char tn[17];
	randstring(tn, 16, tmpfile_charpool);
	m_path = dir + "/"s + tn;
	m_fd = ::open(m_path.c_str(), O_CREAT | flags, mode);
	return m_fd >= 0 ? m_fd : -errno;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return -ENOMEM;
}

errno_t tmpfile::link_to_overwrite(const char *newpath)
{
	if (m_path.empty())
		return EINVAL;
	if (m_fd < 0)
		return EBADF;
	/*
	 * write()+rename() could succeed and only close() could return ENOSPC.
	 * This breaks the tmpfile class's goal for atomic placement of
	 * files-with-content. Call fsync as a remedy.
	 */
	if (::fsync(m_fd) < 0)
		return errno;
	if (::rename(m_path.c_str(), newpath) != 0)
		return errno;
	m_path.clear();
	return 0;
}

errno_t tmpfile::link_to_noreplace(const char *newpath)
{
	if (m_path.empty())
		return EINVAL;
	if (m_fd < 0)
		return EBADF;
	if (::fsync(m_fd) < 0)
		return errno;
#ifdef HAVE_RENAMEAT2
	if (renameat2(AT_FDCWD, m_path.c_str(), AT_FDCWD, newpath, RENAME_NOREPLACE) == 0) {
		m_path.clear();
		return 0;
	}
#endif
	/*
	 * If we land here, renameat2 is not implemented for the particular
	 * filesystem.
	 *
	 * renameat2 guarantees that at most one name will exist at any one
	 * time. We do not need this guarantee. The file is just for this class
	 * instsance. The "noreplace" logic can be implemented with link+unlink
	 * instead. If unlink fails because the fs cannot allocate space to
	 * start a transaction for unlink(), so be it.
	 */
	if (::link(m_path.c_str(), newpath) != 0)
		return errno;
	if (::unlink(m_path.c_str()) != 0)
		/* ignore */;
	m_path.clear();
	return 0;
}

errno_t wrapfd::close_rd() noexcept
{
	if (m_fd < 0)
		return 0;
	auto ret = ::close(m_fd);
	m_fd = -1;
	if (ret == 0)
		return 0;
	ret = errno;
	try {
		mlog(LV_ERR, "wrapfd::close: %s", strerror(ret));
	} catch (...) {
	}
	return (errno = ret);
}

namespace gromox {

errno_t canonical_hostname(std::string &out) try
{
	char buf[UDOM_SIZE];
	if (gethostname(buf, std::size(buf)) != 0)
		return errno;
	if (strchr(buf, '.') != nullptr) {
		out = buf;
		return 0;
	}
	static constexpr struct addrinfo hints = {AI_CANONNAME};
	struct addrinfo *aires = nullptr;
	mlog(LV_DEBUG, "my_hostname: canonicalization of hostname \"%s\"...", buf);
	auto err = getaddrinfo(buf, nullptr, &hints, &aires);
	if (err != 0) {
		mlog(LV_ERR, "getaddrinfo %s: %s", buf, gai_strerror(err));
		return EINVAL;
	}
	auto cl_0 = HX::make_scope_exit([&]() { freeaddrinfo(aires); });
	out = aires->ai_canonname;
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ENOMEM;
}

std::unique_ptr<FILE, file_deleter> fopen_sd(const char *filename, const char *sdlist)
{
	if (filename[0] == '/')
		return std::unique_ptr<FILE, file_deleter>(fopen(filename, "r"));
	if (sdlist == nullptr) {
		errno = ENOENT;
		return nullptr;
	}
	try {
		for (auto &&dir : gx_split(sdlist, ':')) {
			errno = 0;
			auto full = std::move(dir) + "/" + filename;
			std::unique_ptr<FILE, file_deleter> fp(fopen(full.c_str(), "r"));
			if (fp != nullptr)
				return fp;
			if (errno != ENOENT) {
				mlog(LV_ERR, "fopen_sd %s: %s",
				        full.c_str(), strerror(errno));
				return nullptr;
			}
		}
	} catch (const std::bad_alloc &) {
		errno = ENOMEM;
		return nullptr;
	}
	return nullptr;
}

DIR_mp opendir_sd(const char *dirname, const char *sdlist)
{
	DIR_mp dn;
	if (sdlist == nullptr || strchr(dirname, '/') != nullptr) {
		dn.m_path = dirname;
		dn.m_dir.reset(opendir(dirname));
		return dn;
	}
	for (auto &&dir : gx_split(sdlist, ':')) {
		errno = 0;
		dn.m_path = std::move(dir) + "/" + dirname;
		dn.m_dir.reset(opendir(dn.m_path.c_str()));
		if (dn.m_dir != nullptr)
			return dn;
		if (errno != ENOENT) {
			mlog(LV_ERR, "opendir_sd %s: %s",
			        dn.m_path.c_str(), strerror(errno));
			return dn;
		}
	}
	dn.m_path.clear();
	return dn;
}

int popenfd_keepfd_marker;

/**
 * Launches a separate subprocess and connects it with pipes to the current process.
 *
 * @argv:   which program to execute
 * @fdinp:  If POPENFD_NULL, assigns /dev/null to the subprocess's stdin.
 *          If POPENFD_KEEP, behaves like POPENFD_NULL.
 *          For all other values, builds a pipe and returns the fd in *fdinp.
 * @fdoutp: If POPENFD_NULL, assigns /dev/null to the subprocess's stdout.
 *          If POPENFD_KEEP, stdout is carried over.
 *          For all other values, builds a pipe and returns the fd in *fdoutp.
 * @fderrp: If POPENFD_NULL, assigns /dev/null to the subprocess's stderr.
 *          If POPENFD_KEEP, stderr is carried over.
 *          If the same as @fdoutp, stdout and stderr will be appropriately
 *          duplicated.
 *          For all other values, builds a pipe and returns the fd in *fderrp.
 * @env:    Environment to pass on. If nullptr, no environment is passed(!).
 *          Pass the C stdlib variable `environ` explicitly to carry it over.
 */
pid_t popenfd(const char *prog, const char *const *argv, int *fdinp,
    int *fdoutp, int *fderrp, const char *const *env, unsigned int flags)
{
	if (argv == nullptr || argv[0] == nullptr)
		return -EINVAL;

	popen_fdset fd;
	if (fdinp == nullptr || fdoutp == nullptr || fderrp == nullptr) {
		fd.null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
		if (fd.null < 0)
			return -errno;
	}
	posix_spawn_file_actions_t fa{};
	auto ret = posix_spawn_file_actions_init(&fa);
	if (ret != 0)
		return -ret;
	auto cl2 = HX::make_scope_exit([&]() { posix_spawn_file_actions_destroy(&fa); });

	/* Close child-unused ends of the pipes; move child-used ends to fd 0-2. */
	if (fdinp == POPENFD_NULL || fdinp == POPENFD_KEEP) {
		ret = posix_spawn_file_actions_adddup2(&fa, fd.null, STDIN_FILENO);
		if (ret != 0)
			return -ret;
	} else {
		if (::pipe2(fd.in, O_CLOEXEC) < 0)
			return -errno;
		ret = posix_spawn_file_actions_addclose(&fa, fd.in[1]);
		if (ret != 0)
			return -ret;
		ret = posix_spawn_file_actions_adddup2(&fa, fd.in[0], STDIN_FILENO);
		if (ret != 0)
			return -ret;
	}

	if (fdoutp == POPENFD_NULL) {
		ret = posix_spawn_file_actions_adddup2(&fa, fd.null, STDOUT_FILENO);
		if (ret != 0)
			return -ret;
	} else if (fdoutp == POPENFD_KEEP) {
	} else {
		if (::pipe2(fd.out, O_CLOEXEC) < 0)
			return -errno;
		ret = posix_spawn_file_actions_addclose(&fa, fd.out[0]);
		if (ret != 0)
			return -ret;
		ret = posix_spawn_file_actions_adddup2(&fa, fd.out[1], STDOUT_FILENO);
		if (ret != 0)
			return -ret;
	}

	if (fderrp == POPENFD_NULL) {
		ret = posix_spawn_file_actions_adddup2(&fa, fd.null, STDERR_FILENO);
		if (ret != 0)
			return -ret;
	} else if (fderrp == POPENFD_KEEP) {
	} else if (fderrp == fdoutp) {
		ret = posix_spawn_file_actions_adddup2(&fa, fd.out[1], STDERR_FILENO);
		if (ret != 0)
			return -ret;
	} else {
		if (fderrp != nullptr && fderrp != fdoutp && ::pipe2(fd.err, O_CLOEXEC) < 0)
			return -errno;
		ret = posix_spawn_file_actions_addclose(&fa, fd.err[0]);
		if (ret != 0)
			return -ret;
		ret = posix_spawn_file_actions_adddup2(&fa, fd.err[1], STDERR_FILENO);
		if (ret != 0)
			return -ret;
	}

	/* Close all pipe ends that were not already fd 0-2. */
	if (fd.in[0] != -1 && fd.in[0] != STDIN_FILENO &&
	    (ret = posix_spawn_file_actions_addclose(&fa, fd.in[0])) != 0)
		return -ret;
	if (fderrp != fdoutp) {
		if (fd.out[1] != -1 && fd.out[1] != STDOUT_FILENO &&
		    (ret = posix_spawn_file_actions_addclose(&fa, fd.out[1])) != 0)
			return -ret;
		if (fd.err[1] != -1 && fd.err[1] != STDERR_FILENO &&
		    (ret = posix_spawn_file_actions_addclose(&fa, fd.err[1])) != 0)
			return -ret;
	} else {
		if (fd.out[1] != -1 && fd.out[1] != STDOUT_FILENO &&
		    fd.out[1] != STDERR_FILENO &&
		    (ret = posix_spawn_file_actions_addclose(&fa, fd.out[1])) != 0)
			return -ret;
	}
	if (fd.null != -1 && fd.null != STDIN_FILENO &&
	    fd.null != STDOUT_FILENO && fd.null != STDERR_FILENO &&
	    (ret = posix_spawn_file_actions_addclose(&fa, fd.null)) != 0)
		return -ret;

	posix_spawnattr_t attr{};
	ret = posix_spawnattr_init(&attr);
	if (ret != 0)
		return -ret;
	auto cl3 = HX::make_scope_exit([&]() { posix_spawnattr_destroy(&attr); });
	if (flags & POPENFD_SETPGRP) {
		ret = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
		if (ret == 0)
			ret = posix_spawnattr_setpgroup(&attr, 0);
		if (ret != 0)
			return -ret;
	}
	pid_t pid = -1;
	ret = posix_spawnp(&pid, prog, &fa, &attr,
	      const_cast<char **>(argv), const_cast<char **>(env));
	if (ret != 0)
		return -ret;
	if (fdinp != nullptr && fdinp != POPENFD_KEEP) {
		*fdinp = fd.in[1];
		fd.in[1] = -1;
	}
	if (fdoutp != nullptr && fdoutp != POPENFD_KEEP) {
		*fdoutp = fd.out[0];
		fd.out[0] = -1;
	}
	if (fderrp != nullptr && fderrp != fdoutp && fderrp != POPENFD_KEEP) {
		*fderrp = fd.err[0];
		fd.err[0] = -1;
	}
	return pid;
}

static constexpr std::chrono::seconds convert_deadline{60};

static void html_meta_utf8(xmlNode *node)
{
	for (; node != nullptr; node = node->next) {
		if (node->type != XML_ELEMENT_NODE)
			continue;
		html_meta_utf8(node->children);
		if (xml_strcasecmp(node->name, "meta") != 0)
			continue;
		if (xmlHasProp(node, reinterpret_cast<const xmlChar *>("charset")) != nullptr)
			xml_setprop(node, "charset", "utf-8");
		auto heq = xml_getprop(node, "http-equiv");
		if (heq == nullptr)
			continue;
		bool is_ctype = strcasecmp(heq, "Content-Type") == 0;
		xmlFree(heq);
		if (is_ctype)
			xml_setprop(node, "content", "text/html; charset=utf-8");
	}
}

/**
 * soffice trusts the charset declaration over the bytes it is given, so
 * rewrite all <meta charset=...> and <meta http-equiv=Content-Type ...>
 * declarations to say UTF-8. @doc must already be UTF-8. If the document
 * cannot be parsed, it is left unchanged.
 */
static void html_meta_utf8(std::string &doc)
{
	auto hdoc = htmlReadMemory(doc.data(), doc.size(), nullptr, "utf-8",
	            HTML_PARSE_NOERROR | HTML_PARSE_NOWARNING | HTML_PARSE_NONET);
	if (hdoc == nullptr)
		return;
	auto cl_0 = HX::make_scope_exit([&]() { xmlFreeDoc(hdoc); });
	auto root = xmlDocGetRootElement(hdoc);
	if (root == nullptr)
		return;
	html_meta_utf8(root);
	xmlChar *raw = nullptr;
	int rawsize = 0;
	htmlDocDumpMemoryFormat(hdoc, &raw, &rawsize, 0);
	if (raw == nullptr)
		return;
	auto cl_1 = HX::make_scope_exit([&]() { xmlFree(raw); });
	doc.assign(reinterpret_cast<const char *>(raw), rawsize);
}

static void wrap_lines(std::string &text, size_t width)
{
	std::string out;
	out.reserve(text.size() + text.size() / 32);
	for (size_t ls = 0; ls < text.size(); ) {
		auto le = text.find('\n', ls);
		if (le == text.npos)
			le = text.size();
		std::string_view line(&text[ls], le - ls);
		auto ind = line.find_first_not_of(" \t");
		auto prefix = line.substr(0, ind == line.npos ? 0 : ind);
		line.remove_prefix(prefix.size());
		while (true) {
			size_t cols = prefix.size(), brk = line.npos;
			for (size_t i = 0; i < line.size(); ++i) {
				if ((static_cast<unsigned char>(line[i]) & 0xC0) == 0x80)
					continue;
				if (cols >= width && brk != line.npos)
					break;
				if (line[i] == ' ')
					brk = i;
				++cols;
			}
			if (brk == line.npos)
				break;
			out += prefix;
			out.append(line.data(), brk);
			out += '\n';
			line.remove_prefix(brk + 1);
			auto nz = line.find_first_not_of(' ');
			line.remove_prefix(nz == line.npos ? line.size() : nz);
		}
		out += prefix;
		out += line;
		if (le < text.size())
			out += '\n';
		ls = le + 1;
	}
	text = std::move(out);
}

static const char *base_tmpdir()
{
	auto s = getenv("TMPDIR");
	if (s != nullptr && *s == '/')
		return s;
	return "/tmp";
}

/**
 * Run an external document converter.
 *
 * @inbuf:  input data
 * @cset:   character set of input data (overriding any <meta> tag
 *          inside the data), or %nullptr if unknown
 * @outbuf: result variable for caller
 *
 * It is valid for @inbuf to point to the same object as @outbuf.
 * Returns 0 on success, negative non-zero on error with errno set.
 * @outbuf is only replaced on success.
 *
 * Conversion to UTF-8 happens before hand-off:
 * - pandoc expects UTF-8 (and the manpage is rather clear on that)
 * - w3m knows only a fixed set of encodings (UTF-16 not among them)
 */
int convert_doc_with_program(std::string_view inbuf, const char *cset,
    std::string &final_buf, unsigned int rend) try
{
	auto prog = rend & REND_PROGMASK, conv = rend & REND_CONVMASK;
	std::string tmpdir = base_tmpdir();
	char tn[13];
	randstring(tn, 12, tmpfile_charpool);
	auto filename = tmpdir + "/" + tn +
	                (conv == REND_RTFTOHTML ? ".rtf" : ".html");
	std::string doc;
	/* pandoc immediately switches to latin1 on funny characters; forbid that */
	{
	bool force_conv = cset == nullptr || rend >= REND_PANDOC;
	if (cset == nullptr)
		cset = "utf-8";
	bool input_is_utf8 = strcasecmp(cset, "utf8") == 0 ||
	                     strcasecmp(cset, "utf-8") == 0;
	if (input_is_utf8 && !force_conv)
		doc.assign(inbuf);
	else
		doc = iconvtext_csetforce(inbuf, cset, "utf-8");
	}

	if (prog == REND_SOFFICE &&
	    (conv == REND_HTMLTOPLAIN || conv == REND_HTMLTORTF))
		html_meta_utf8(doc);
	std::unique_ptr<FILE, file_deleter> fp(fopen(filename.c_str(), "w"));
	if (fp == nullptr)
		return -1;
	auto cl1 = HX::make_scope_exit([&]() { unlink(filename.c_str()); });
	if (doc.size() > 0 && fwrite(doc.data(), doc.size(), 1, fp.get()) != 1)
		return -1;
	fp.reset();
	int fout = -1;
	auto cl2 = HX::make_scope_exit([&]() { if (fout != -1) close(fout); });
	std::optional<soffice_param> sofpar;
	std::string outfile;
	const char *argv[12];
	int argc = 0;
	if (prog == REND_SOFFICE) {
		sofpar.emplace(tmpdir, tn);
		if (!sofpar->ok)
			return -1;
		argv[argc++] = "soffice";
		argv[argc++] = sofpar->prefarg.c_str();
		argv[argc++] = "--headless";
		if (conv != REND_RTFTOHTML)
			/* Writer/Web, the default for HTML input, has no RTF export filter */
			argv[argc++] = "--infilter=HTML (StarWriter)";
		argv[argc++] = "--convert-to";
		outfile = sofpar->outdir + "/" + tn;
		if (conv == REND_HTMLTOPLAIN) {
			argv[argc++] = "txt:Text (encoded):UTF8";
			outfile += ".txt";
		} else if (conv == REND_HTMLTORTF) {
			argv[argc++] = "rtf";
			outfile += ".rtf";
		} else if (conv == REND_RTFTOHTML) {
			argv[argc++] = "html:HTML (StarWriter):EmbedImages";
			outfile += ".html";
		} else {
			return -1;
		}
		argv[argc++] = "--outdir";
		argv[argc++] = sofpar->outdir.c_str();
	} else if (rend == REND_PANDOC_HTP) {
		argv[argc++] = "pandoc";
		argv[argc++] = "-f";
		argv[argc++] = "html";
		argv[argc++] = "-t";
		argv[argc++] = "plain";
	} else if (rend == REND_PANDOC_HTR) {
		argv[argc++] = "pandoc";
		argv[argc++] = "-s";
		argv[argc++] = "-f";
		argv[argc++] = "html";
		argv[argc++] = "-t";
		argv[argc++] = "rtf";
	} else if (rend == REND_PANDOC_RTH) {
		argv[argc++] = "pandoc";
		argv[argc++] = "-f";
		argv[argc++] = "rtf";
		argv[argc++] = "-t";
		argv[argc++] = "html";
		argv[argc++] = "--embed-resources=true";
	} else if (rend == REND_INT_RTH) {
		/* The utility needs input on stdin, not as a file */
		return -1;
	} else if (rend == REND_CHAWAN_HTP) {
		argv[argc++] = "cha";
		argv[argc++] = "-I";
		argv[argc++] = "UTF-8";
		argv[argc++] = "-O";
		argv[argc++] = "UTF-8";
		argv[argc++] = "--dump";
		argv[argc++] = "-obuffer.styling=false";
		argv[argc++] = "-obuffer.mark-links=true";
	} else if (rend == REND_W3M_HTP) {
		argv[argc++] = "w3m";
		argv[argc++] = "-I";
		argv[argc++] = "UTF-8";
		argv[argc++] = "-O";
		argv[argc++] = "UTF-8";
		argv[argc++] = "-o";
		argv[argc++] = "display_link_number=1";
		argv[argc++] = "-dump";
	}
	argv[argc++] = filename.c_str();
	argv[argc]   = nullptr;
	if (prog == REND_SOFFICE &&
	    !g_soffice_slots.try_acquire_for(convert_deadline)) {
		errno = EBUSY;
		return -1;
	}
	auto cl_slot = HX::make_scope_exit([&]() {
		if (prog == REND_SOFFICE)
			g_soffice_slots.release();
	});
	auto pid = popenfd(argv[0], argv, POPENFD_NULL, &fout, POPENFD_NULL,
	           const_cast<const char *const *>(environ), POPENFD_SETPGRP);
	if (pid < 0)
		return -1;
	int status = 0;
	auto cl3 = HX::make_scope_exit([&]() {
		kill(-pid, SIGKILL);
		waitpid(pid, &status, 0);
	});

	std::string outbuf;
	char fbuf[4096];
	auto deadline = std::chrono::steady_clock::now() + convert_deadline;
	while (true) {
		auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
		            deadline - std::chrono::steady_clock::now()).count();
		if (left <= 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		struct pollfd pfd = {fout, POLLIN, 0};
		auto pr = poll(&pfd, 1, std::min<long long>(left, INT_MAX));
		if (pr == 0) {
			errno = ETIMEDOUT;
			return -1;
		} else if (pr < 0 && errno == EINTR) {
			continue;
		} else if (pr < 0) {
			return -1;
		}
		auto ret = ::read(fout, fbuf, std::size(fbuf));
		if (ret == 0)
			break;
		else if (ret < 0 && errno == EINTR)
			continue;
		else if (ret < 0)
			return -1;
		outbuf.append(fbuf, ret);
	}
	cl3.release();
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return -1;
	if (prog == REND_SOFFICE) {
		size_t osize = 0;
		std::unique_ptr<char[], stdlib_delete>
			obuf(HX_slurp_file(outfile.c_str(), &osize));
		if (obuf == nullptr)
			return -1;
		outbuf.assign(obuf.get(), osize);
		if (conv == REND_HTMLTOPLAIN) {
			if (outbuf.starts_with("\xEF\xBB\xBF"))
				outbuf.erase(0, 3);
			wrap_lines(outbuf, 72);
		}
	}
	final_buf = std::move(outbuf);
	return 0;
} catch (...) {
	return -1;
}

size_t gx_decompressed_size(const char *infile)
{
	wrapfd fd(::open(infile, O_RDONLY));
	if (fd.get() < 0)
		return errno == ENOENT ? SIZE_MAX : 0;
	struct stat sb;
	if (fstat(fd.get(), &sb) < 0 || !S_ISREG(sb.st_mode))
		return 0;
	size_t inbufsize = ZSTD_DStreamInSize();
	if (static_cast<unsigned long long>(sb.st_size) < inbufsize)
		inbufsize = sb.st_size;
	auto inbuf = std::make_unique<char[]>(inbufsize);
	auto rdret = ::read(fd.get(), inbuf.get(), inbufsize);
	if (rdret < 0)
		return 0;
	auto outsize = ZSTD_getFrameContentSize(inbuf.get(), rdret);
	if (outsize == ZSTD_CONTENTSIZE_ERROR)
		return 0;
	else if (outsize == ZSTD_CONTENTSIZE_UNKNOWN)
		return sb.st_size;
	return outsize;
}

/**
 * Even if this function returns an error, outbin.pv needs to be freed.
 */
errno_t gx_decompress_file(const char *infile, std::string &outblk) try
{
	outblk.clear();
	wrapfd fd(::open(infile, O_RDONLY));
	if (fd.get() < 0)
		return errno;
	struct stat sb;
	if (fstat(fd.get(), &sb) < 0)
		return errno;
	if (!S_ISREG(sb.st_mode))
		return 0;

	auto strm = ZSTD_createDStream();
	if (strm == nullptr)
		throw std::bad_alloc();
	auto cl_0 = HX::make_scope_exit([&]() { ZSTD_freeDStream(strm); });
	ZSTD_initDStream(strm);

	size_t inbufsize = ZSTD_DStreamInSize();
	if (static_cast<unsigned long long>(sb.st_size) < inbufsize)
		inbufsize = sb.st_size;
	auto inbuf = std::make_unique<char[]>(inbufsize);
#if defined(HAVE_POSIX_FADVISE)
	if (posix_fadvise(fd.get(), 0, sb.st_size, POSIX_FADV_SEQUENTIAL) != 0)
		/* ignore */;
#endif
	auto rdret = ::read(fd.get(), inbuf.get(), inbufsize);
	if (rdret < 0)
		return errno;
	auto outsize = ZSTD_getFrameContentSize(inbuf.get(), rdret);
	if (outsize == ZSTD_CONTENTSIZE_ERROR)
		return EIO;
	else if (outsize == ZSTD_CONTENTSIZE_UNKNOWN)
		outsize = 1022;
	/*
	 * outsize needs to be at least 1 now, so that multiplication"*2" done
	 * later works. The subsequent ULLONG_MAX test and ++outsize additions
	 * happens to take implicitly take care of that, too.
	 */
	if (outsize < ULLONG_MAX)
		/*
		 * The frame content size (FCS) is only a hint, and sometimes
		 * unavailable. When zstd_decompress has filled the output
		 * buffer exactly to the brim, we cannot distinguish between
		 * genuine end of frame (let alone the file), or the FCS being
		 * inaccurate/unknown. As a result, there is an unconditional
		 * resize() call after zstd_decompress (when outds.pos ==
		 * outds.size). But, if FCS is known and the buffer is made
		 * just one byte larger, then we can avert the situation with
		 * the exact fit and thus the reallocation.
		 */
		++outsize;

	if (outsize >= UINT32_MAX - 1)
		outsize = UINT32_MAX - 1;
	outblk.resize(outsize);

	ZSTD_inBuffer inds = {inbuf.get(), static_cast<size_t>(rdret)};
	ZSTD_outBuffer outds = {outblk.data(), outblk.size()};
	do {
		/*
		 * Repeat decompress attempt of current read buffer for as long
		 * as output buffer is not big enough.
		 */
		while (inds.pos < inds.size) {
			auto zret = ZSTD_decompressStream(strm, &outds, &inds);
			if (ZSTD_isError(zret)) {
				mlog(LV_ERR, "ZSTD_decompressStream %s: %s",
					infile, ZSTD_getErrorName(zret));
				return EIO;
			}
			if (zret == 0)
				/* One frame is done; but there may be more in @inds. */
				continue;
			if (outds.pos < outds.size)
				continue;
			if (outblk.size() >= UINT32_MAX - 1)
				/* MAPI attachments have limits */
				return EFBIG;
			/* realloc */
			size_t newsize = outblk.size() < UINT32_MAX / 2 ? outblk.size() * 2 : UINT32_MAX - 1;
			outblk.resize(newsize);
			outds.size = newsize;
			outds.dst  = outblk.data();
		}
		/*
		 * Read next bite from compressed file.
		 * There could be more zstd frames.
		 */
		rdret = read(fd.get(), inbuf.get(), inbufsize);
		if (rdret < 0)
			return errno;
		inds.pos = 0;
		inds.size = static_cast<size_t>(rdret);
	} while (rdret != 0);
	outblk.resize(outds.pos);
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ENOMEM;
}

errno_t gx_compress_tofd(std::string_view inbuf, int fd, uint8_t complvl)
{
#ifdef HAVE_FSETXATTR
	if (fsetxattr(fd, "btrfs.compression", "none", 4, XATTR_CREATE) != 0)
		/* ignore */;
#endif

	auto strm = ZSTD_createCStream();
	auto cl_0 = HX::make_scope_exit([&]() { ZSTD_freeCStream(strm); });
	ZSTD_initCStream(strm, complvl == 0 ? ZSTD_minCLevel() : complvl);
	ZSTD_CCtx_setParameter(strm, ZSTD_c_checksumFlag, 1);
	ZSTD_CCtx_setPledgedSrcSize(strm, inbuf.size());
	ZSTD_inBuffer inds = {inbuf.data(), inbuf.size()};
	ZSTD_outBuffer outds{};
	outds.size = std::min(ZSTD_CStreamOutSize(), static_cast<size_t>(SSIZE_MAX));
	auto outbuf = std::make_unique<char[]>(ZSTD_CStreamOutSize());
	outds.dst = outbuf.get();

	while (inds.pos < inds.size) {
		outds.pos = 0;
		auto zr = ZSTD_compressStream2(strm, &outds, &inds, ZSTD_e_continue);
		if (ZSTD_isError(zr))
			return EIO;
		if (HXio_fullwrite(fd, outds.dst, outds.pos) < 0)
			return EIO;
	}
	while (true) {
		outds.pos = 0;
		auto zr = ZSTD_compressStream2(strm, &outds, &inds, ZSTD_e_end);
		if (ZSTD_isError(zr))
			return EIO;
		if (HXio_fullwrite(fd, outds.dst, outds.pos) < 0)
			return EIO;
		if (zr == 0)
			break;
	}
	return 0;
}

errno_t gx_compress_tofile(std::string_view inbuf, const char *outfile,
    uint8_t complvl, unsigned int mode)
{
	wrapfd fd = ::open(outfile, O_WRONLY | O_TRUNC | O_CREAT, mode);
	auto ret = gx_compress_tofd(inbuf, fd.get(), complvl);
	if (ret != 0)
		return ret;
	return fd.close_wr();
}

std::string zstd_decompress(std::string_view x)
{
	std::string out;
	auto strm = ZSTD_createDStream();
	if (strm == nullptr)
		throw std::bad_alloc();
	auto cl_0 = HX::make_scope_exit([&]() { ZSTD_freeDStream(strm); });
	ZSTD_initDStream(strm);
	ZSTD_inBuffer xds = {x.data(), x.size()};
	auto ffsize = ZSTD_getFrameContentSize(x.data(), x.size());
	if (ffsize == ZSTD_CONTENTSIZE_ERROR)
		return out;
	if (ffsize == ZSTD_CONTENTSIZE_UNKNOWN)
		ffsize = 0;
	else if (ffsize < out.capacity())
		/* Offer the entire on-stack room in the first iteration */
		ffsize = out.capacity();
	if (ffsize == 0)
		ffsize = ZSTD_DStreamOutSize();
	out.resize(ffsize);
	ZSTD_outBuffer outds = {out.data(), out.size()};

	while (xds.pos < xds.size) {
		auto ret = ZSTD_decompressStream(strm, &outds, &xds);
		if (ZSTD_isError(ret))
			break;
		if (outds.pos == outds.size) {
			outds.size = out.size() * 2;
			out.resize(outds.size);
			outds.dst = out.data();
		}
	}
	out.resize(outds.pos);
	return out;
}

/**
 * Given a file path, create all directories leading up to it.
 * @mode: desired mode of directory (+x is always auto-added)
 */
int gx_mkbasedir(const char *file, unsigned int mode)
{
	std::unique_ptr<char[], stdlib_delete> base(HX_dirname(file));
	if (base == nullptr)
		return -ENOMEM;
	if (mode & (S_IRUSR | S_IWUSR))
		mode |= S_IXUSR;
	if (mode & (S_IRGRP | S_IWGRP))
		mode |= S_IXGRP;
	if (mode & (S_IROTH | S_IWOTH))
		mode |= S_IXOTH;
	return HX_mkdir(base.get(), mode);
}

/**
 * A midstr names a file relative to <maildir>/eml and <maildir>/ext, e.g.
 * "R-ab/<guid32>" or (older) "<time>.<seq>.<host>".
 *
 * Mid strings are relayed in the space-delimited midb protocol, where
 * whitespace and control characters break the response lines.
 */
bool midstr_ok(std::string_view s)
{
	if (s.empty() || s.front() == '/' || s.back() == '/' ||
	    s.find("//") != s.npos)
		return false;
	/* no ".", "..", or hidden components */
	if (s.front() == '.' || s.find("/.") != s.npos)
		return false;
	return std::none_of(s.cbegin(), s.cend(), [](unsigned char c) {
		return c <= 0x20 || c == 0x7f;
	});
}

}

static errno_t read_file_by_line(FILE *fp, std::vector<std::string> &out)
{
	hxmc_t *line = nullptr;
	try {
		while (HX_getl(&line, fp) != nullptr) {
			HX_chomp(line);
			out.emplace_back(line);
		}
		HXmc_free(line);
		return 0;
	} catch (const std::bad_alloc &) {
		HXmc_free(line);
		return ENOMEM;
	} catch (...) {
		HXmc_free(line);
		throw;
	}
}

errno_t read_file_by_line(const char *file, std::vector<std::string> &out)
{
	std::unique_ptr<FILE, file_deleter> fp(fopen(file, "r"));
	if (fp == nullptr)
		return errno;
	return read_file_by_line(fp.get(), out);
}

errno_t read_file_by_line(const char *file, const char *sdlist, std::vector<std::string> &out)
{
	auto fp = fopen_sd(file, sdlist);
	if (fp == nullptr)
		return errno;
	return read_file_by_line(fp.get(), out);
}
