// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2021–2024 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <libHX/ctype_helper.h>
#include <libHX/io.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <gromox/common_types.hpp>
#include <gromox/fileio.h>
#include <gromox/icase.hpp>
#include <gromox/json.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/paths.h>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>

using namespace std::string_literals;
using namespace gromox;
using int_to_str_t = std::unordered_map<unsigned int, std::string>;
using str_to_int_t = std::unordered_map<std::string, unsigned int, icasehash, icasecmp>;
using str_to_str_t = std::unordered_map<std::string, std::string, icasehash, icasecmp>;
using folder_name_map_t = std::unordered_map<std::string, std::unordered_map<unsigned int, std::string>>;
using mtg_prefix_map_t = std::unordered_map<std::string, str_to_str_t, icasehash, icasecmp>;
using search_kw_map_t = std::unordered_map<std::string, std::unordered_map<std::string, std::string>, icasehash, icasecmp>;
static int_to_str_t g_cpid2name_map, g_lcid2tag_map;
static str_to_int_t g_cpname2id_map, g_lctag2id_map;
static str_to_str_t g_ext2mime_map, g_mime2ext_map, g_ignore_map;
static folder_name_map_t folder_name_map;
static mtg_prefix_map_t g_mtg_prefix_map;
static search_kw_map_t g_search_kw_map;
static std::once_flag g_textmaps_done;
static std::unordered_map<proptag_t, std::string> g_mapitags;

static void xmap_read(const char *file, const char *dirs,
    int_to_str_t &fm, str_to_int_t &bm)
{
	auto filp = fopen_sd(file, dirs);
	if (filp == nullptr) {
		mlog(LV_ERR, "textmaps: fopen_sd %s: %s", file, strerror(errno));
		return;
	}
	hxmc_t *line = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { HXmc_free(line); });
	while (HX_getl(&line, filp.get()) != nullptr) {
		char *e = nullptr;
		auto a = strtoul(line, &e, 0);
		if (e == nullptr)
			continue;
		while (HX_isspace(*e))
			++e;
		if (*e == '\0')
			continue;
		auto eol = e;
		while (!HX_isspace(*eol) && *eol != '\0')
			++eol;
		*eol = '\0';
		fm.emplace(a, e);
		bm.emplace(e, a);
	}
}

/**
 * @file: name of file to read
 * @dirs: colon-separated list of directories (like $PATH) to search for @file
 *        if @file is a relative path
 * @fm:   forward map to write to
 * @bm:   backward map to write to
 */
static void smap_read(const char *file, const char *dirs,
    str_to_str_t &fm, str_to_str_t &bm)
{
	auto filp = fopen_sd(file, dirs);
	if (filp == nullptr) {
		mlog(LV_ERR, "textmaps: fopen_sd %s: %s", file, strerror(errno));
		return;
	}
	hxmc_t *line = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { HXmc_free(line); });
	while (HX_getl(&line, filp.get()) != nullptr) {
		char *value = line;
		while (!HX_isspace(*value))
			++value;
		if (*value == '\0')
			continue;
		*value++ = '\0';
		while (HX_isspace(*value))
			++value;
		if (*value == '\0')
			continue;
		auto eol = value;
		while (!HX_isspace(*eol) && *eol != '\0')
			++eol;
		*eol = '\0';
		HX_strlower(value);
		fm.emplace(line, value);
		if (&bm != &g_ignore_map)
			bm.emplace(value, line);
	}
}

namespace gromox {

static void folder_namedb_read(const char *file, const char *dirs, folder_name_map_t &fm)
{
	auto filp = fopen_sd(file, dirs);
	if (filp == nullptr) {
		mlog(LV_ERR, "textmaps: fopen_sd %s: %s", file, strerror(errno));
		return;
	}
	hxmc_t *line = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { HXmc_free(line); });
	folder_name_map_t::mapped_type *current_locale = nullptr;
	while (HX_getl(&line, filp.get()) != nullptr) {
		HX_chomp(line);
		if (*line == '\0')
			continue;
		if (*line == '[') { // ]
			auto value = strchr(line + 1, ']');
			if (value == nullptr)
				continue;
			*value = '\0';
			current_locale = &fm[line+1];
			continue;
		} else if (current_locale == nullptr) {
			continue;
		}
		char *value = strchr(line, '=');
		if (value == nullptr)
			continue;
		*value++ = '\0';
		char *end;
		auto id = strtoul(line, &end, 16);
		if (end == line)
			continue;
		current_locale->emplace(id, value);
	}
}

/*
 * Same layout as folder_names.txt, with names instead of numbers as keys.
 * Every pair is passed to @put along with the map of its section.
 */
template<typename M, typename F> static void locale_map_read(const char *file,
    const char *dirs, M &fm, F &&put)
{
	auto filp = fopen_sd(file, dirs);
	if (filp == nullptr) {
		mlog(LV_ERR, "textmaps: fopen_sd %s: %s", file, strerror(errno));
		return;
	}
	hxmc_t *line = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { HXmc_free(line); });
	typename M::mapped_type *current_locale = nullptr;
	while (HX_getl(&line, filp.get()) != nullptr) {
		HX_chomp(line);
		if (*line == '[') { // ]
			auto value = strchr(line + 1, ']');
			if (value == nullptr)
				continue;
			*value = '\0';
			current_locale = &fm[line+1];
			continue;
		} else if (current_locale == nullptr) {
			continue;
		}
		char *value = strchr(line, '=');
		if (value == nullptr || value == line)
			continue;
		*value++ = '\0';
		put(*current_locale, line, value);
	}
}

/* The space after the prefix is implied */
static void mtg_prefix_put(str_to_str_t &m, const char *key, const char *value)
{
	m.emplace(key, value + " "s);
}

/* A name may have several words. They are keyed by folded case. */
static void search_kw_put(search_kw_map_t::mapped_type &m, const char *name,
    const char *word)
{
	if (*word != '\0')
		m.emplace(utf8_fold(word, UTF8FOLD_CASE), name);
}

bool acceptable_cpid_for_mapi(uint32_t id)
{
	return g_cpid2name_map.find(id) != g_cpid2name_map.cend() &&
	       id != CP_UTF16 && id != CP_UTF16BE &&
	       id != CP_UTF32 && id != CP_UTF32BE &&
	       id != CP_UTF7;
}

const char *cpid_to_cset(cpid_t id)
{
	auto i = g_cpid2name_map.find(id);
	return i != g_cpid2name_map.cend() ? i->second.c_str() : nullptr;
}

cpid_t cset_to_cpid(const char *s)
{
	auto i = g_cpname2id_map.find(s);
	return i != g_cpname2id_map.cend() ? static_cast<cpid_t>(i->second) : CP_ACP;
}

const char *lcid_to_ltag(uint32_t id)
{
	auto i = g_lcid2tag_map.find(id);
	return i != g_lcid2tag_map.cend() ? i->second.c_str() : nullptr;
}

uint32_t ltag_to_lcid(const char *s)
{
	auto i = g_lctag2id_map.find(s);
	return i != g_lctag2id_map.cend() ? i->second : 0;
}

const char *mime_to_extension(const char *s)
{
	auto i = g_mime2ext_map.find(s);
	return i != g_mime2ext_map.cend() ? i->second.c_str() : nullptr;
}

const char *extension_to_mime(const char *s)
{
	auto i = g_ext2mime_map.find(s);
	return i != g_ext2mime_map.cend() ? i->second.c_str() : nullptr;
}

/**
 * @xpg_loc:	XPG-style locale string (e.g. "es_CA.UTF-8@valencia")
 *
 * Returns the closest language match for the folder_lang table.
 */
const char *folder_namedb_resolve(const char *xpg_loc) try
{
	std::string rloc = xpg_loc;
	/* Always ignore .encoding part */
	auto pos = rloc.find('.');
	if (pos != rloc.npos)
		rloc.erase(pos, rloc.find('@', pos));
	auto iter = folder_name_map.find(rloc);
	if (iter != folder_name_map.end())
		return iter->first.c_str();
	/* Try without @variant part */
	pos = rloc.find('@');
	if (pos != rloc.npos)
		rloc.erase(pos);
	iter = folder_name_map.find(rloc);
	if (iter != folder_name_map.end())
		return iter->first.c_str();
	/* Try without _territory part */
	pos = rloc.find('_');
	if (pos != rloc.npos)
		rloc.erase(pos);
	iter = folder_name_map.find(rloc);
	if (iter != folder_name_map.end())
		return iter->first.c_str();
	return nullptr;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return nullptr;
}

/**
 * @locale:	Language string matching those found in data/folder_names.txt.
 * 		Use e.g. folder_namedb_resolve to convert from XPG locale strings.
 * @tid:	Text id in data/folder_names.txt; coincides with PRIVATE_FID_*
 * 		most of the time.
 */
const char *folder_namedb_get(const char *locale, unsigned int tid)
{
	auto loc_it = folder_name_map.find(locale);
	if (loc_it != folder_name_map.end()) {
		auto id_it = loc_it->second.find(tid);
		if (id_it != loc_it->second.end())
			return id_it->second.c_str();
	}
	auto en = folder_name_map.find("en");
	if (en == folder_name_map.end())
		return "FLG-ERR-1";
	auto id_it = en->second.find(tid);
	if (id_it == en->second.end())
		return "FLG-ERR-2";
	return id_it->second.c_str();
}

/**
 * @map:	map keyed by language
 * @loc:	XPG locale like de_DE.UTF-8 or RFC 3066 tag like de-DE
 *
 * Returns the closest language key of @map, dropping the variant and then
 * the territory, or nullptr.
 */
template<typename M> static const std::string *lang_match(const M &map,
    const char *loc)
{
	std::string s = znul(loc);
	std::replace(s.begin(), s.end(), '-', '_');
	auto pos = s.find('.');
	if (pos != s.npos) {
		auto at = s.find('@', pos);
		s.erase(pos, at == s.npos ? s.npos : at - pos);
	}
	while (!s.empty()) {
		auto iter = map.find(s);
		if (iter != map.end())
			return &iter->first;
		pos = s.find('@');
		if (pos == s.npos)
			pos = s.find('_');
		if (pos == s.npos)
			break;
		s.erase(pos);
	}
	return nullptr;
}

static const std::string *prefix_lookup(const char *locale, const char *key)
{
	auto lang = lang_match(g_mtg_prefix_map, locale);
	for (const auto &l : {lang != nullptr ? *lang : "en"s, "en"s}) {
		auto map = g_mtg_prefix_map.find(l);
		if (map == g_mtg_prefix_map.end())
			continue;
		auto iter = map->second.find(key);
		if (iter != map->second.end())
			return &iter->second;
	}
	return nullptr;
}

/**
 * @locale:	user language, e.g. users.lang or the EWS MailboxCulture
 * @key:	String from the left-hand side of the '=' from data/meeting_prefixes.txt
 *
 * Returns the subject prefix for an item action.
 *
 * Re must not be translated because it is a magic string at this
 * point (RFC 5322 §3.6.5 p. 28), the same can be said about Fwd, and
 * no server or client knows what to make of e.g. AW:/WG:.
 */
const char *meeting_subject_prefix(const char *locale, const char *key) try
{
	auto s = prefix_lookup(locale, key);
	if (s != nullptr)
		return s->c_str();
	static constexpr std::pair<const char *, const char *> builtin[] = {
		{"accepted", "Accepted: "}, {"tentative", "Tentative: "},
		{"declined", "Declined: "}, {"newtime", "New Time Proposed: "},
		{"canceled", "Canceled: "}, {"forward", "Fwd: "},
		{"fwdnotify", "Meeting Forward Notification: "},
	};
	for (const auto &[k, v] : builtin)
		if (strcmp(k, key) == 0)
			return v;
	return "";
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return "";
}

/**
 * @locale:	Language identifier
 *
 * Ideally, @locale should be an XPG identifier, because that is what we use
 * most of the time, but as a transient measure, any identifier which is
 * present in search_keywords.txt is usable.
 *
 * Returns the words of data/search_keywords.txt for @locale in folded case,
 * mapping to their name on the left-hand side, or nullptr.
 */
const std::unordered_map<std::string, std::string> *
search_keywords(const char *locale) try
{
	auto lang = lang_match(g_search_kw_map, locale);
	return lang != nullptr ? &g_search_kw_map.find(*lang)->second : nullptr;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return nullptr;
}

/**
 * @locale:	user language, e.g. the EWS MailboxCulture
 * @word:	keyword or value of a search query, in any case
 *
 * Returns the name of @word, e.g. "subject" for "Betreff" in de-AT, or
 * nullptr. English words are not listed in data/search_keywords.txt.
 */
const char *search_keyword(const char *locale, std::string_view word) try
{
	auto map = search_keywords(locale);
	if (map == nullptr)
		return nullptr;
	auto iter = map->find(utf8_fold(word, UTF8FOLD_CASE));
	return iter != map->end() ? iter->second.c_str() : nullptr;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return nullptr;
}

/**
 * @key:	from, sent, to, cc or subject
 *
 * Returns the label of a header line that a forward quotes, without colon.
 */
std::string forward_header_label(const char *locale, const char *key) try
{
	/* [Grep keywords: hdr_from hdr_sent hdr_to hdr_cc hdr_subject] */
	auto s = prefix_lookup(locale, ("hdr_"s + key).c_str());
	if (s != nullptr && !s->empty())
		return s->substr(0, s->size() - 1);
	static constexpr std::pair<const char *, const char *> builtin[] = {
		{"from", "From"}, {"sent", "Sent"}, {"to", "To"}, {"cc", "Cc"},
		{"subject", "Subject"},
	};
	for (const auto &[k, v] : builtin)
		if (strcmp(k, key) == 0)
			return v;
	return key;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return key;
}

static bool mt_overwrite(const std::string &given, const std::string_view &replace)
{
	if (given[0] == 'P' && given[1] == 'R' && given[2] == '_')
		return false;
	if (replace[0] == 'P' && replace[1] == 'R' && replace[2] == '_')
		return true;
	return (given[0] != 'P' || given[1] != 'i' || given[2] != 'd') &&
	       replace[0] == 'P' && replace[1] == 'i' && replace[2] == 'd';
}

static void mapitags_read(const char *file, std::unordered_map<proptag_t, std::string> &map)
{
	std::unique_ptr<FILE, file_deleter> filp(fopen(file, "r"));
	if (filp == nullptr)
		return;
	hxmc_t *line = nullptr;
	auto cl_0 = HX::make_scope_exit([&]() { HXmc_free(line); });
	while (HX_getl(&line, filp.get()) != nullptr) {
		HX_chomp(line);
		char *opts = nullptr;
		proptag_t tag = strtoul(line, &opts, 16);
		if (tag == 0)
			continue;
		auto name = opts;
		while (*name != '\0' && !HX_isspace(*name))
			++name;
		while (HX_isspace(*name))
			++name;
		if (*name == '\0')
			continue;
		auto name_end = name;
		while (*name_end != '\0' && !HX_isspace(*name_end))
			++name_end;
		std::string name_sv(name, name_end - name);
		auto [iter, added] = map.emplace(tag, name_sv);
		bool do_overwrite = !added && mt_overwrite(iter->second, name_sv);
		if (do_overwrite)
			iter->second = name_sv;
		while (*opts == '+') {
			++opts;
			uint16_t newtype = *opts == 'A' ? PT_STRING8 :
			                   *opts == 'W' ? PT_UNICODE :
			                   *opts == 'O' ? PT_OBJECT : PT_NULL;
			if (newtype == PT_NULL)
				continue;
			std::tie(iter, added) = map.emplace(CHANGE_PROP_TYPE(tag, newtype), name_sv);
			if (do_overwrite)
				iter->second = name_sv;
		}
	}
}

const char *mapitags_namelookup(proptag_t tag)
{
	auto i = g_mapitags.find(tag);
	return i != g_mapitags.cend() ? i->second.c_str() : nullptr;
}

void textmaps_init(const char *datapath)
{
	if (datapath == nullptr)
		datapath = PKGDATADIR;
	std::call_once(g_textmaps_done, [=]() {
		xmap_read("cpid.txt", datapath, g_cpid2name_map, g_cpname2id_map);
		mlog(LV_DEBUG, "textmaps: cpid: %zu IDs, %zu names",
		        g_cpid2name_map.size(), g_cpname2id_map.size());
		xmap_read("lcid.txt", datapath, g_lcid2tag_map, g_lctag2id_map);
		mlog(LV_DEBUG, "textmaps: lcid: %zu IDs, %zu names",
		        g_lcid2tag_map.size(), g_lctag2id_map.size());
		smap_read("mime_extension.txt", datapath, g_ext2mime_map, g_mime2ext_map);

		/*
		 * mime.types is an _optional_ extension. Gromox has its own
		 * basic file (mime_extensions.txt). Possible distro package
		 * names that contain mime.types: aaa_base, mailcap,
		 * media-types.
		 *
		 * Only the first two columns are read from mime.types, so not
		 * all extensions are used.
		 */
		smap_read("/etc/mime.types", datapath, g_mime2ext_map, g_ext2mime_map);
		mlog(LV_DEBUG, "textmaps: mime_extension: %zu exts, %zu mimetypes",
		        g_ext2mime_map.size(), g_mime2ext_map.size());

		folder_namedb_read("folder_names.txt", datapath, folder_name_map);
		mlog(LV_DEBUG, "textmaps: %zu translations in folder namedb", folder_name_map.size());
		locale_map_read("meeting_prefixes.txt", datapath,
		                g_mtg_prefix_map, mtg_prefix_put);
		mlog(LV_DEBUG, "textmaps: %zu translations of meeting prefixes", g_mtg_prefix_map.size());
		locale_map_read("search_keywords.txt", datapath,
		                g_search_kw_map, search_kw_put);
		mlog(LV_DEBUG, "textmaps: %zu translations of search keywords", g_search_kw_map.size());
		mapitags_read(DATADIR "/mapitags/mapitags.txt", g_mapitags);
		mapitags_read(DATADIR "/mapitags/gromox.txt", g_mapitags);
	});
}

}
