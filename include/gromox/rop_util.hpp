#pragma once
#include <chrono>
#include <cstdint>
#include <ctime>
#include <string>
#include <gromox/clock.hpp>
#include <gromox/mapi_types.hpp>

/*
 * Use unclear. Has something to do with notifications, and that, in sqlite3,
 * FIDs/MIDs seem to be stored 8:56 bits for replid:gcval, whereas in RPC
 * transport, it's 16:48. The eid_t(x>>48,y&56bits) is also
 * questionable (should be y&48bits?).
 */
#define NFID_UPPER_PART 0xFF00000000000000ULL
#define NFID_LOWER_PART 0x00FFFFFFFFFFFFFFULL

namespace gromox {
/* Unix time in mapitime_t units, which nanoseconds cannot hold past 2262 */
using mapitime_point = std::chrono::sys_time<std::chrono::duration<int64_t, std::ratio<1, 10'000'000>>>;
}

extern GX_EXPORT GLOBCNT rop_util_get_gc_array(eid_t);
extern GX_EXPORT GLOBCNT rop_util_value_to_gc(uint64_t);
extern GX_EXPORT uint64_t rop_util_gc_to_value(GLOBCNT);
extern GX_EXPORT eid_t rop_util_make_eid(uint16_t replid, GLOBCNT);
extern GX_EXPORT eid_t rop_util_make_eid_ex(uint16_t replid, uint64_t value);
extern GX_EXPORT eid_t rop_util_nfid_to_eid(uint64_t);
extern GX_EXPORT eid_t rop_util_nfid_to_eid2(uint64_t);
extern GX_EXPORT GUID rop_util_make_user_guid(int user_id);
extern GX_EXPORT GUID rop_util_make_domain_guid(int domain_id);
extern GX_EXPORT int rop_util_get_user_id(GUID);
extern GX_EXPORT int rop_util_get_domain_id(GUID);
extern GX_EXPORT uint64_t rop_util_unix_to_nttime(time_t unix_time);
extern GX_EXPORT uint64_t rop_util_unix_to_nttime(gromox::mapitime_point);
extern GX_EXPORT time_t rop_util_nttime_to_unix(uint64_t nt_time);
extern GX_EXPORT gromox::mapitime_point rop_util_nttime_to_unix2(uint64_t nt_time);
extern GX_EXPORT gromox::mapitime_point rop_util_rtime_to_unix2(uint32_t t);
inline uint32_t rop_util_nttime_to_rtime(uint64_t t) { return t / RTIME_FACTOR; }
inline uint64_t rop_util_rtime_to_nttime(uint32_t t) { return t * RTIME_FACTOR; }
extern GX_EXPORT uint32_t rop_util_unix_to_rtime(time_t);
extern GX_EXPORT time_t rop_util_rtime_to_unix(uint32_t);
extern GX_EXPORT uint64_t rop_util_current_nttime();
extern GX_EXPORT GUID rop_util_binary_to_guid(const BINARY *pbin);
extern GX_EXPORT void rop_util_free_binary(BINARY *pbin);

namespace gromox {

extern GX_EXPORT uint64_t apptime_to_nttime_approx(double);
extern GX_EXPORT bool cvidx_child(const BINARY *, mapitime_t nt_time, std::string &out);
extern GX_EXPORT ec_error_t make_fwd_notif_rcpt_row(TPROPVAL_ARRAY &, uint32_t rowid, uint32_t rcpt_type, const char *smtp, const char *name);
extern GX_EXPORT uint64_t props_to_defer_interval(const TPROPVAL_ARRAY &);
extern GX_EXPORT ec_error_t make_inet_msgid(char *, size_t, uint32_t);
extern GX_EXPORT time_t timegm_dststd_start(const int, const SYSTEMTIME *);
extern GX_EXPORT bool tz_to_offset(const TZDEF &, time_t, int32_t &);
extern GX_EXPORT bool tz_utc_to_offset(const TZDEF &, time_t, int32_t &);

}
