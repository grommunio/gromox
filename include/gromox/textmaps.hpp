#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <gromox/common_types.hpp>
#include <gromox/defs.h>
namespace gromox {
extern GX_EXPORT void textmaps_init(const char *datapath = nullptr);
extern GX_EXPORT bool acceptable_cpid_for_mapi(uint32_t);
extern GX_EXPORT const char *cpid_to_cset(cpid_t);
extern GX_EXPORT cpid_t cset_to_cpid(const char *);
extern GX_EXPORT const char *lcid_to_ltag(uint32_t);
extern GX_EXPORT uint32_t ltag_to_lcid(const char *);
extern GX_EXPORT const char *mime_to_extension(const char *);
extern GX_EXPORT const char *extension_to_mime(const char *);
extern GX_EXPORT const char *folder_namedb_resolve(const char *locale);
extern GX_EXPORT const char *folder_namedb_get(const char *resolved_locale, unsigned int tid);
extern GX_EXPORT const char *mapitags_namelookup(uint32_t);
extern GX_EXPORT const char *meeting_subject_prefix(const char *locale, const char *key);
extern GX_EXPORT std::string forward_header_label(const char *locale, const char *key);
extern GX_EXPORT const std::unordered_map<std::string, std::string> *search_keywords(const char *locale);
extern GX_EXPORT const char *search_keyword(const char *locale, std::string_view word);
}
