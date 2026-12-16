#pragma once
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <gromox/common_types.hpp>
#include <gromox/defs.h>
#include <gromox/double_list.hpp>
#include <gromox/util.hpp>
#define FILE_BLOCK_SIZE 0x100
#define STREAM_BLOCK_SIZE 0x10000

enum {
	ICONVTEXT_TRANSLIT = 0x1U,
};

enum class mime_type {
	none, single, single_obj, multiple,
};

/*
 * A custom memory allocator that hands out memory in a stack-like (LIFO) fashion
 * and where deallocation happens in a single operation and nukes all objects.
 *
 * It's full of drawbacks.
 * - You can’t easily return memory early
 * - Memory usage spikes silently
 * - Tools like Valgrind often won’t flag leaks /
 *   Memory is freed eventually, just very late.
 * - Not suitable for long-lived objects (objects supposed to outlive the
 *   allocator instance lifetime or a .clear call)
 * - Anything with ownership transfer (e.g transferring to another scope which
 *   outlives the allocator)
 */
struct GX_EXPORT alloc_context {
	alloc_context() = default;
	NOMOVE(alloc_context);
	void *alloc(size_t z) try {
		auto p = std::make_unique<char[]>(z);
		m_ptrs.emplace_back(std::move(p));
		m_total_size += z;
		return m_ptrs.back().get();
	} catch (const std::bad_alloc &) {
		return nullptr;
	}
	size_t get_total() const { return m_total_size; }
	void clear() { m_ptrs.clear(); }

	std::vector<std::unique_ptr<char[]>> m_ptrs;
	size_t m_total_size = 0;
};

extern GX_EXPORT bool utf8_valid(const char *str);
extern GX_EXPORT BOOL utf8_truncate(char *str, int length);
extern GX_EXPORT void utf8_filter(char *string);
extern GX_EXPORT void utf8_sanitize_codepoints(std::string &);
extern GX_EXPORT std::string uchar_to_utf8(char32_t);
extern GX_EXPORT const char *replace_iconv_charset(const char *charset);
extern GX_EXPORT BOOL string_mb_to_utf8(const char *charset, const char *in_string, char *out_string, size_t out_len);
extern GX_EXPORT BOOL string_utf8_to_mb(const char *charset, const char *in_string, char *out_string, size_t out_len);
extern GX_EXPORT ssize_t utf8_to_utf16le(const char *src, void *dst, size_t len);
extern GX_EXPORT BOOL utf16le_to_utf8(const void *src, size_t src_len, char *dst, size_t len);
extern GX_EXPORT char *search_string(const char *haystack, const char *needle,
    size_t haystacklen);
extern GX_EXPORT int wildcard_match(const char *data, const char *mask, BOOL icase);
extern GX_EXPORT void randstring(char *out, size_t len, const char *pool = nullptr);
extern GX_EXPORT int base64_encode_sized(std::string_view, char *out, size_t outmax, size_t *outlen);
extern GX_EXPORT int base64nl_encode_sized(std::string_view, char *out, size_t outmax, size_t *outlen);
#define base64_decode_sized base64nl_decode_sized /* indicates that caller does not strictly need NL decoding */
extern GX_EXPORT int base64nl_decode_sized(std::string_view, void *out, size_t outmax, size_t *outlen);
extern GX_EXPORT ssize_t qpnl_decode_sized(std::string_view, void *output, size_t outlen);
extern GX_EXPORT ssize_t qpnl_encode_sized(std::string_view, void *output, size_t outlen);
extern GX_EXPORT uint32_t eight_LE_hexchars_to_int(const char *in);
extern GX_EXPORT BOOL decode_hex_binary(const char *src, void *dst, int dstlen);

#ifdef COMPILE_DIAG
/* Compiler generates important -Wformat-truncation diagnostics */
#define gx_snprintf snprintf
#define gx_vsnprintf vsnprintf
#else
#define gx_snprintf(buf, size, fmt, ...) gx_snprintf1((buf), (size), __FILE__, __LINE__, (fmt), ## __VA_ARGS__)
#define gx_vsnprintf(buf, size, fmt, ...) gx_vsnprintf1((buf), (size), __FILE__, __LINE__, (fmt), ## __VA_ARGS__)
#endif
extern GX_EXPORT int gx_snprintf1(char *, size_t, const char *, unsigned int, const char *, ...) __attribute__((format(printf, 5, 6)));
extern GX_EXPORT int gx_vsnprintf1(char *, size_t, const char *, unsigned int, const char *, va_list);

struct BINARY;
struct TZDEF;

namespace gromox {

/**
 * %HEX2BIN_EMPTY:	return empty string on unrecognized input character
 * %HEX2BIN_STOP:	return partial string on unrecognized input character
 * %HEX2BIN_ZERO:	treat unrecognized input characters as '0'
 * %HEX2BIN_SKIP:	skip over unrecognized input characters
 */
enum hex2bin_mode {
	HEX2BIN_EMPTY, HEX2BIN_STOP, HEX2BIN_ZERO, HEX2BIN_SKIP,
};

/**
 * %UTF8FOLD_CASE:     fold the case of letters
 * %UTF8FOLD_NONSPACE: remove diacritics of Latin, Greek and Cyrillic letters
 */
enum {
	UTF8FOLD_CASE = 0x1U,
	UTF8FOLD_NONSPACE = 0x2U,
};

struct GX_EXPORT xpg_locale {
	xpg_locale() = default;
	xpg_locale(std::string_view);
	std::string generate() const;

	std::string language, territory, codeset, modifier;
};

extern GX_EXPORT void *zalloc(size_t);
extern GX_EXPORT uint32_t rand();
extern GX_EXPORT bool parse_bool(const char *s);
extern GX_EXPORT std::optional<bool> parse_bool_strict(const char *s);
extern GX_EXPORT std::string bin2cstr(std::string_view);
extern GX_EXPORT std::string bin2txt(std::string_view);
extern GX_EXPORT std::string txt2cstr(const char *);
extern GX_EXPORT std::string bin2hex(std::string_view);
inline std::string bin2hex(const std::string &s) { return bin2hex(std::string_view(s)); }
inline std::string bin2hex(const void *v, size_t z) { return v != nullptr ? bin2hex(std::string_view(static_cast<const char *>(v), z)) : std::string(); }
template<typename T> std::string bin2hex(const T &x) { return bin2hex(&x, sizeof(x)); }
extern GX_EXPORT std::string hex2bin(std::string_view, hex2bin_mode = HEX2BIN_EMPTY);
extern GX_EXPORT void make_rfc_date(char *, size_t, time_t = 0 /* now */);
extern GX_EXPORT void make_rfc_date(char *, size_t, const struct tm &);
extern GX_EXPORT size_t qp_encoded_size_estimate(const char *, size_t);
extern GX_EXPORT void safe_memset(void *, int, size_t);
extern GX_EXPORT unsigned int newline_size(const char *, size_t);
extern GX_EXPORT ec_error_t cu_validate_msgclass(const char *);
extern GX_EXPORT bool cpid_cstr_compatible(cpid_t);
extern GX_EXPORT bool cset_cstr_compatible(const char *);
extern GX_EXPORT bool setup_utf8_locale();
extern GX_EXPORT int iconv_validate();
extern GX_EXPORT const std::string_view *ianatz_to_tzdef(const char *);
extern GX_EXPORT const std::string_view *wintz_to_tzdef(const char *);
extern GX_EXPORT std::vector<std::string_view> wintz_all_tzdefs();
extern const std::string_view *lookup_tz_get_sv(const std::string &) = delete;
extern GX_EXPORT const std::string_view *lookup_tz_get_sv(const char *);
extern std::optional<TZDEF> lookup_tz_get_tzdef(const std::string &) = delete;
extern GX_EXPORT std::optional<TZDEF> lookup_tz_get_tzdef(const char *);
extern GX_EXPORT std::optional<TZDEF> binary_to_tzdef(const BINARY *);
extern GX_EXPORT bool parse_impersonation_address(const char *address, std::string &store_user, std::string &auth_user, bool &is_impersonation);
extern GX_EXPORT void mlog_init(const char *ident, const char *file, unsigned int level, const char *user = nullptr);
extern GX_EXPORT void mlog(unsigned int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
extern GX_EXPORT int ssllog(const char *s, size_t len, void *);
extern GX_EXPORT int class_match_prefix(const char *h, const char *n);
extern GX_EXPORT int class_match_suffix(const char *h, const char *n);
extern GX_EXPORT void replace_unsafe_basename(char *);
extern GX_EXPORT size_t utf8_printable_prefix(const void *, size_t);
extern GX_EXPORT std::string utf8_fold(std::string_view, unsigned int flags);
extern GX_EXPORT unsigned int utf8_fold_version();
extern GX_EXPORT uint64_t apptime_to_nttime_approx(double);
extern GX_EXPORT std::string gx_utf8_to_punycode(const char *);
extern GX_EXPORT bool str_isascii(const char *);
extern GX_EXPORT bool str_isasciipr(const char *);
extern GX_EXPORT int ece2nerrno(ec_error_t);
extern GX_EXPORT std::string iconvtext_csetforce(std::string_view, const char *from, const char *to, unsigned int flags = 0);
extern GX_EXPORT std::string iconvtext(std::string_view, const char *from, const char *to, unsigned int flags = 0);
extern GX_EXPORT std::vector<std::string> gx_split(std::string_view, char sep);
extern GX_EXPORT std::vector<std::string> gx_split_ws(std::string_view);
extern GX_EXPORT std::string resource_parse_stcode_line(const char *);
extern GX_EXPORT void startup_banner(const char *);
extern GX_EXPORT std::string base64_encode(std::string_view);
extern GX_EXPORT std::string base64_decode(std::string_view);
extern GX_EXPORT std::string base64url_encode(std::string_view);
extern GX_EXPORT std::string base64url_decode(std::string_view);
extern GX_EXPORT std::string sss_obf_reverse(std::string_view);
extern GX_EXPORT bool content_word_match(const char *lhs, const char *rhs, bool icase, bool whole_words);

/* _xlen - exact length (chars); _len - allocation size, i.e. \0-terminated */
/* All the classic 8-bit charsets map to within the Unicode Basic Multilingual Plane */
static inline size_t mb_to_utf8_xlen(size_t z) { return 3 * z; }
static inline size_t mb_to_utf8_xlen(const char *s) { return mb_to_utf8_xlen(strlen(s)); }
static inline size_t mb_to_utf8_len(const char *s) { return mb_to_utf8_xlen(s) + 1; }
/*
 * Shift states... yuck. Anyway, if you look at all values of @utf32,
 * @isojp and @utf7, @utf32 is always largest, which means we need not
 * calculate max(utf32,utf7,isojp).
 */
// auto isojp = (z + 1) / 4 * 9 - 1 + (z - 3) % 4;
// auto utf7  = (z + 1) / 2 * 6 - (z % 2);
static inline size_t utf8_to_mb_xlen(size_t z) { return 4 * z + 4; }
static inline size_t utf8_to_mb_xlen(const char *s) { return utf8_to_mb_xlen(strlen(s)); }
static inline size_t utf8_to_mb_len(const char *s) { return utf8_to_mb_xlen(s) + 1; }
static inline size_t utf8_to_utf16_xlen(size_t z) { return 2 * z; }
static inline size_t utf8_to_utf16_len(size_t z) { return utf8_to_utf16_xlen(z) + 2; }
static inline size_t utf8_to_utf16_len(const char *s) { return utf8_to_utf16_xlen(strlen(s)) + 2; }
static inline size_t utf16_to_utf8_xlen(size_t z) { return z / 2 * 3 + 1; }
static inline size_t utf16_to_utf8_len(size_t z) { return utf16_to_utf8_xlen(z) + 1; }

extern GX_EXPORT const uint8_t utf8_byte_num[256];
extern GX_EXPORT bool simple_zone_to_minwest(const char *s, int *west, char **end);
extern GX_EXPORT bool rfc822_zone_to_minwest(const char *s, int *west, char **end);
extern GX_EXPORT size_t mail_lwsp_len(const char *p, const char *end);
extern GX_EXPORT int icu_available();
extern GX_EXPORT int calc_subject_prefix_len(const char *);

}
