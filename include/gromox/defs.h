#pragma once
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#ifdef COMPILE_DIAG
#	include <cassert>
#	include <stdexcept>
#endif
#include <iterator>
#include <limits>
#include <string>
#include <type_traits>
#define FMODE_PRIVATE 0660U
#define FMODE_PUBLIC 0666U
#define SOCKET_TIMEOUT 60
#define SOCKET_TIMEOUT_MS 60000U
#define GX_EXPORT __attribute__((visibility("default")))
#define GX_WUR __attribute__((warn_unused_result))
#if __cplusplus >= 202300L && (defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 16))
#	define STATIC_IN_CXX23 static
#	define CONST_BEFORE_CXX23
#else
#	define STATIC_IN_CXX23
#	define CONST_BEFORE_CXX23 const
#endif
#define NOMOVE(K) \
	K(K &&) noexcept = delete; \
	void operator=(K &&) noexcept = delete;
#define I_BEGIN_END(memb, count) \
	public: \
	using value_type = std::remove_reference_t<decltype((memb)[0])>; \
	using iterator = std::add_pointer_t<value_type>; \
	using const_iterator = std::add_pointer_t<const value_type>; \
	inline iterator begin() { return (memb); } \
	inline const_iterator begin() const { return (memb); } \
	inline const_iterator cbegin() const { return (memb); } \
	inline iterator end() { return (memb) + (count); } \
	inline const_iterator end() const { return (memb) + (count); } \
	inline const_iterator cend() const { return (memb) + (count); } \
	inline value_type &front() { return (memb)[0]; } \
	inline const value_type &front() const { return (memb)[0]; } \
	inline value_type &back() { return (memb)[(count)-1]; } \
	inline const value_type &back() const { return (memb)[(count)-1]; } \
	inline const value_type &operator[](size_t i) const { return (memb)[i]; } \
	inline value_type &operator[](size_t i) { return (memb)[i]; } \
	inline size_t size() const { return (count); } \
	inline bool empty() const { return (count) == 0; }

#include <gromox/mapierr.hpp>

/*
 * The timezone column in the user database ought to be never empty. Having an
 * unusual fallback offset means that missing TZ problems will readily be
 * visible in UIs.
 */
#define GROMOX_FALLBACK_TIMEZONE "Pacific/Chatham"

#define EAG_BASE    "ou=Exchange Administrative Group (FYDIBOHF23SPDLT)"
#define EAG_RCPTS   EAG_BASE "/cn=Recipients"
#define EAG_SERVERS EAG_BASE "/cn=Configuration/cn=Servers"

enum gx_loglevel {
	LV_CRIT = 1,
	LV_ERR = 2,
	LV_WARN = 3,
	LV_NOTICE = 4,
	LV_INFO = 5,
	LV_DEBUG = 6,
	MLOG_DEFAULT_LEVEL = LV_NOTICE,
};

enum {
	/* cf. glossary.rst, plus a \0 for us */
	ULCLPART_SIZE = 65,
	UDOM_SIZE = 255,
	UADDR_SIZE = 320,

	/*
	 * The name of a namedprop can be at most 254 UTF-16 chars as per
	 * OXCPRPT v17 §4.1.1. Since Gromox operates in UTF-8, that's a few
	 * more octets. (TNEF uses a 32-bit field to encode the length, but
	 * that does not really change the limits imposed elsewhere.)
	 */
	GUIDSTR_SIZE = 37,
	NP_NAMEBUF_SIZE = 763,
	NP_STRBUF_SIZE = 36 + 11 + NP_NAMEBUF_SIZE, /* "GUID=<>,NAME=<>" */
};

/*
 * CP_ACP ("ANSI Code Page") is a magic value referring to the operating
 * system's charset.
 *
 * CP_OEMCP ("OEM Code Page") is a magic value referring to the DOS
 * environment's charset. (Before x86 EGA and thus user-defined glyph sets, the
 * manufacturer selected the font ROM.) Has no practical meaning in Unixy
 * environments.
 *
 * In Gromox, CP_OEMCP is used as a placeholder for "foreign" (emsmdb) or
 * arbitrary custom handling (exmdb).
 */
enum cpid_t : uint32_t {
	CP_ACP = 0,
	CP_OEMCP = 1,
	CP_MACCP = 2,
	CP_SYMBOL = 42,
	CP_UTF16 = 1200,
	CP_WINUNICODE = CP_UTF16,
	CP_UTF16BE = 1201,
	CP_UTF32 = 12000,
	CP_UTF32BE = 12001,
	CP_ASCII = 20127,
	CP_UTF7 = 65000,
	CP_UTF8 = 65001,
};

extern GX_EXPORT const char *mapi_errname_r(unsigned int, char *, size_t);
extern GX_EXPORT const char *mapi_strerror(ec_error_t);

template<typename T> constexpr T *deconst(const T *x) { return const_cast<T *>(x); }

/**
 * Capacity of an untracked array holding @count elements.
 *
 * std:: containers track their capacity and grow it geometrically. A number of
 * old-style data types in Gromox do not track. Instead, capacity is implicit
 * in the element count, and every producer and consumer of such an array
 * derives it with this function. Capacity starts at @step and doubles.
 */
template<typename T, typename U> constexpr auto gx_capacity(T count, U step) -> decltype(count / step)
{
	using R = decltype(count / step);
	auto c = static_cast<R>(count);
	if (c <= static_cast<R>(step))
		return step;
	if (c > std::numeric_limits<R>::max() / 2 - step)
		return std::numeric_limits<R>::max();
	return step * std::bit_ceil((c + step - 1) / step);
}
#define SR_GROW_ATTACHMENT_CONTENT 20U
#define SR_GROW_EID_ARRAY 100U
#define SR_GROW_PROPTAG_ARRAY 100U
#define SR_GROW_TAGGED_PROPVAL 100U
#define SR_GROW_TPROPVAL_ARRAY 100U

#ifdef COMPILE_DIAG
/* snprintf takes about 2.65x the time, but we get -Wformat-truncation diagnostics */
#define gx_strlcpy(dst, src, dsize) snprintf((dst), (dsize), "%s", (src))
#else
#define gx_strlcpy(dst, src, dsize) HX_strlcpy((dst), (src), (dsize))
#endif

#define ENVELOPE_FROM_NULL "no.envelope.from@invalid"
/* autoreply_tsquery peer that reports the age of the Out of Office settings */
#define OOF_STATE_CHANGE_PEER "oof-state-change@invalid"
#define ENVELOPE_RCPT_NULL "no.envelope.rcpt@invalid"

static inline constexpr bool is_nameprop_id(unsigned int i) { return i >= 0x8000 && i <= 0xFFFE; }

namespace gromox {

struct GX_EXPORT universal_base {
	virtual ~universal_base() = default;
};

static constexpr uint32_t SEQ_STAR = -1;

struct GX_EXPORT seq_node {
	using value_type = unsigned int;
	value_type min = SEQ_STAR, max = SEQ_STAR;
};

struct GX_EXPORT stdlib_delete {
	STATIC_IN_CXX23 inline void operator()(void *x) CONST_BEFORE_CXX23 { free(x); }
};
template<typename T> static inline T *me_alloc()
{
	static_assert(std::is_trivially_copyable_v<T> && std::is_trivially_destructible_v<T>);
	auto t = static_cast<T *>(malloc(sizeof(T)));
	if (t == nullptr)
		return nullptr;
	try {
		new(t) T;
	} catch (...) {
		free(t);
		throw;
	}
	return t;
}
template<typename T> static inline T *me_alloc(size_t elem)
{
	static_assert(std::is_trivially_copyable_v<T> && std::is_trivially_destructible_v<T>);
	auto t = static_cast<T *>(malloc(sizeof(T) * elem));
	if (t == nullptr)
		return nullptr;
	try {
		for (size_t i = 0; i < elem; ++i)
			new(&t[i]) T;
	} catch (...) {
		free(t);
		throw;
	}
	return t;
}
template<typename T> static inline T *re_alloc(void *x) {
	static_assert(std::is_trivially_default_constructible_v<T> && std::is_trivially_copyable_v<T> && std::is_trivially_destructible_v<T>);
	return static_cast<T *>(realloc(x, sizeof(T)));
}
template<typename T> static inline T *re_alloc(void *x, size_t elem) {
	static_assert(std::is_trivially_default_constructible_v<T> && std::is_trivially_copyable_v<T> && std::is_trivially_destructible_v<T>);
	return static_cast<T *>(realloc(x, sizeof(T) * elem));
}
static inline const char *znul(const char *s) { return s != nullptr ? s : ""; }
static inline bool zhasval(const char *s) { return s != nullptr && *s != '\0'; }
static inline bool znoval(const char *s) { return s == nullptr || *s == '\0'; }

/*
 * cov-scan exhibits the same problem as
 * <https://github.com/llvm/llvm-project/issues/204304>,
 * even though rumous have it cov-scan is based on EDG.
 */
#ifdef COVERITY
#	define cov_retake(obj) (obj).lock()
#else
#	define cov_retake(obj)
#endif

#if defined(COMPILE_DIAG) && !defined(__clang__)
struct GX_EXPORT errno_t {
	constexpr errno_t(int x) : m_value(x) {
#ifdef COVERITY
		assert(x >= 0);
#else
		if (x < 0)
			throw std::logic_error("errno_t value must be >=0");
#endif
	}
	constexpr operator int() const { return m_value; }
#ifndef COVERITY
	constexpr operator bool() const = delete;
	constexpr void operator!() const = delete;
#endif
	private:
	int m_value = 0;
};
#else
using errno_t = int;
#endif

constexpr inline bool pvb_disabled(const void *z)
{
	return z == nullptr || *static_cast<const uint8_t *>(z) == 0;
}

constexpr inline bool pvb_enabled(const void *z)
{
	return z != nullptr && *static_cast<const uint8_t *>(z) != 0;
}

template<typename T> struct deref_iterator {
	using iterator_category = std::forward_iterator_tag;
	using difference_type = std::ptrdiff_t;
	using value_type = std::remove_cv_t<T>;
	using pointer = T *;
	using reference = T &;
	T **ptr = nullptr;
	constexpr deref_iterator(T **p = nullptr) : ptr(p) {}
	constexpr T &operator*() { return **ptr; }
	constexpr bool operator==(const deref_iterator o) const { return ptr == o.ptr; }
	constexpr deref_iterator &operator--() { --ptr; return *this; }
	constexpr deref_iterator &operator++() { ++ptr; return *this; }
};

template<typename T> struct const_deref_iterator {
	using iterator_category = std::forward_iterator_tag;
	using difference_type = std::ptrdiff_t;
	using value_type = std::remove_cv_t<T>;
	using pointer = const T *;
	using reference = const T &;
	T **ptr = nullptr;
	constexpr const_deref_iterator(T **p = nullptr) : ptr(p) {}
	constexpr const T &operator*() { return **ptr; }
	constexpr bool operator==(const const_deref_iterator &o) const { return ptr == o.ptr; }
	constexpr const_deref_iterator &operator--() { --ptr; return *this; }
	constexpr const_deref_iterator &operator++() { ++ptr; return *this; }
};

extern GX_EXPORT const uint8_t byte_value_zero, byte_value_one;
extern GX_EXPORT const uint16_t ushort_value_zero;
extern GX_EXPORT const uint32_t uint_value_zero, uint_value_one;

}
