// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cctype>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <vector>
#include <unistd.h>
#include <libHX/endian.h>
#include <libHX/string.h>
#include <sys/stat.h>
#include <gromox/archive.hpp>
#include <gromox/cookie_parser.hpp>
#include <gromox/element_data.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/fileio.h>
#include <gromox/freebusy.hpp>
#include <gromox/ical.hpp>
#include <gromox/idset.hpp>
#include <gromox/mail_func.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/paths.h>
#include <gromox/propval.hpp>
#include <gromox/resource_pool.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/stream.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include "../tools/staticnpmap.cpp"
#undef assert
#define assert(x) do { if (!(x)) { printf("%s failed\n", #x); return EXIT_FAILURE; } } while (false)
using namespace gromox;

static int have_icu;

static int t_cookie_jar()
{
	cookie_jar jar;
	jar.add("a=1+; b=\"1+\"; d=1\"2\"3; e=%40+%4@%41%4; f= space ; g+ =5; g+ =6; Secure;");
	assert(jar.size() == 7);
	auto val = jar["a"];
	assert(val != nullptr && *val == "1+");
	val = jar["b"];
	assert(val != nullptr && *val == "1+");
	val = jar["d"];
	assert(val != nullptr && (*val == "1" || *val == "123" || *val == "1\"2\"3"));
	val = jar["e"];
	assert(val != nullptr && *val == "\x40+\x41");
	val = jar["f"];
	assert(val != nullptr && strstr(val->c_str(), "space") != nullptr);
	val = jar["g+"];
	if (val == nullptr)
		val = jar["g+ "];
	assert(val != nullptr && *val == "6");
	assert(jar["Secure"] != nullptr);
	return EXIT_SUCCESS;
}

static int t_utf7()
{
	auto a = "Gelöschte Elemente", b = "Gel&APY-schte Elemente";
	char buf[80];
	utf8_to_mutf7(a, strlen(a), buf, std::size(buf));
	assert(strcmp(buf, b) == 0);
	utf8_to_mutf7(b, strlen(b), buf, std::size(buf));
	assert(strcmp(buf, "Gel&-APY-schte Elemente") == 0);
	assert(mutf7_to_utf8("INBOX", 5, buf, 6) == 5);
	assert(mutf7_to_utf8("INBOX2", 6, buf, 6) < 0);
	assert(mutf7_to_utf8("", 0, buf, 6) == 0);
	return EXIT_SUCCESS;
}

static int t_extpp()
{
	std::string encid(reinterpret_cast<const char *>(EncodedGlobalId.ab), std::size(EncodedGlobalId.ab));
	auto s = encid + hex2bin("000000009b2dbdb2255659027cf33d2a183706db6bc9240adbd249557c96f6783dcc06d8f9c48b1f");
	EXT_PULL ep;
	ep.init(s.data(), s.size(), zalloc, 0);
	GLOBALOBJECTID goid;
	auto ret = ep.g_goid(&goid);
	assert(ret == pack_result::ok && goid.unparsed);
#define s_date "0000000066b5d6b711d901010000000000000000"
	s = encid + hex2bin(s_date "01000000ffff");
	ep.init(s.data(), s.size(), zalloc, 0);
	assert(ep.g_goid(&goid) == pack_result::ok);
	assert((!goid.unparsed && goid.data.cb == 1) ||
	       (goid.unparsed && goid.data.cb == 6));
	s = encid + hex2bin(s_date "02000000ff");
	ep.init(s.data(), s.size(), zalloc, 0);
	assert(ep.g_goid(&goid) == pack_result::ok);
	assert(goid.unparsed && goid.data.cb == 5);

	/*
	 * "vCal-Uid", 0x01000000, the UID and a NUL that Size counts: what
	 * Outlook and every spec-conformant client writes when wrapping a UID
	 * that did not originate in MAPI. Handing the terminator out puts a NUL
	 * inside an ical UID line and the payload stops parsing.
	 */
#define s_vcal "7643616c2d55696401000000"
#define s_uid "63653634633666352d653964362d346363392d383538382d613266623536326165346565"
	s = encid + hex2bin(s_date "31000000" s_vcal s_uid "00");
	ep.init(s.data(), s.size(), zalloc, 0);
	assert(ep.g_goid(&goid) == pack_result::ok);
	assert(goid.third_party_uid() == "ce64c6f5-e9d6-4cc9-8588-a2fb562ae4ee");
	/* Gromox itself omits the terminator, so both spellings must decode. */
	s = encid + hex2bin(s_date "30000000" s_vcal s_uid);
	ep.init(s.data(), s.size(), zalloc, 0);
	assert(ep.g_goid(&goid) == pack_result::ok);
	assert(goid.third_party_uid() == "ce64c6f5-e9d6-4cc9-8588-a2fb562ae4ee");
	/* Without the marker the caller must fall back to the hex-encoded blob. */
	s = encid + hex2bin(s_date "04000000deadbeef");
	ep.init(s.data(), s.size(), zalloc, 0);
	assert(ep.g_goid(&goid) == pack_result::ok);
	assert(goid.third_party_uid().empty());
#undef s_uid
#undef s_vcal
#undef s_date
	return EXIT_SUCCESS;
}

static int t_rcpt_stream()
{
	char name[] = "Ab";
	uint32_t type = MAPI_TO, flags = recipOriginal;
	uint8_t resp = 1;
	BINARY eid = {2, {deconst("\xde\xad")}};
	TAGGED_PROPVAL pv[] = {
		{PR_DISPLAY_NAME, name}, {PR_RECIPIENT_TYPE, &type},
		{PR_RECIPIENT_FLAGS, &flags}, {PR_RESPONSIBILITY, &resp},
		{PR_ENTRYID, &eid},
	};
	TPROPVAL_ARRAY row = {std::size(pv), pv};
	TPROPVAL_ARRAY *rows[] = {&row};
	TARRAY_SET set = {1, rows};
	EXT_PUSH ep;
	assert(ep.init(nullptr, 0, EXT_FLAG_UTF16));
	assert(ep.p_rcpt_stream(set) == pack_result::ok);
	assert(std::string_view(ep.m_cdata, ep.m_offset) == hex2bin(
	       "0100000001000000" "0500000000000000"
	       "1f0001300600410062000000" "0300150c01000000"
	       "0300fd5f00010000" "0b000f0e0100" "0201ff0f0200dead"));
	STRING_ARRAY mv{};
	TAGGED_PROPVAL bad = {PR_EMS_AB_PROXY_ADDRESSES, &mv};
	row = {1, &bad};
	assert(ep.init(nullptr, 0, 0));
	assert(ep.p_rcpt_stream(set) == pack_result::format);
	return EXIT_SUCCESS;
}

static int t_convert()
{
	char out[1];
	if (!string_mb_to_utf8("cp1252", "foo", out, std::size(out)))
		/* ignore */;
	if (!string_utf8_to_mb("cp1252", "foo", out, std::size(out)))
		/* ignore */;
	char largeout[1024] = "foo";
	if (!string_mb_to_utf8("utf-8", "utf-8", largeout, std::size(largeout)))
		return EXIT_FAILURE;
	gx_strlcpy(largeout, "\xef\xbb\xff foo \xef\xbb\xbf", std::size(largeout));
	if (utf8_valid(&largeout[0]))
		return EXIT_FAILURE;
	if (!utf8_valid(&largeout[3]))
		return EXIT_FAILURE;
	utf8_filter(largeout);
	if (strcmp(largeout, "??? foo \xef\xbb\xbf") != 0)
		return EXIT_FAILURE;

	/*
	 * Input: {U+0041 U+2603 U+FE0F U+0042}.
	 *
	 * Replacing valid input characters that have no representation in
	 * the target encoding is still conforming to POSIX. (musl-libc's
	 * iconv produces asterisks.)
	 */
	static constexpr char s1[] = "\x41\xe2\x98\x83\xef\xb8\x8f\x42";
	auto sout = iconvtext(s1, "utf-8", "iso-8859-1");
	assert(strcmp(sout.c_str(), "AB") == 0 ||
	       strcmp(sout.c_str(), "A**B") == 0);
	sout = iconvtext(s1, "utf-8", "iso-8859-1", ICONVTEXT_TRANSLIT);
	assert(strcmp(sout.c_str(), "A?B") == 0 ||
	       strcmp(sout.c_str(), "A**B") == 0);

	std::string s2(4095, 'A');
	s2 += "\xe4";
	sout = iconvtext(s2, "iso-8859-1", "utf-8");
	assert(sout.size() == 4097 && static_cast<unsigned char>(sout[4095]) == 0xC3 &&
	       static_cast<unsigned char>(sout[4096]) == 0xA4U);

	static constexpr char s3[] = "\x1B\x24\x42";
	sout = iconvtext(s3, "iso-2022-jp", "utf-8");
	assert(sout.size() == 0);

	assert(string_utf8_to_mb("windows-1252", "A┌B", largeout, std::size(largeout)));
	assert(strcmp(largeout, "AB") == 0 || strcmp(largeout, "A*B") == 0);
	assert(string_utf8_to_mb("windows-1252", "A\xed\xa0\x80""B", largeout, std::size(largeout)));
	assert(strcmp(largeout, "AB") == 0);
	assert(string_utf8_to_mb("windows-1252", "A\xff""B", largeout, std::size(largeout)));
	assert(strcmp(largeout, "AB") == 0);
	assert(string_mb_to_utf8("windows-1252", "A\x81""B", largeout, std::size(largeout)));
	assert(strcmp(largeout, "AB") == 0);

	assert(utf8_to_utf16le("A\xed\xa0\x80""B", largeout, std::size(largeout)) == 6);
	assert(memcmp(largeout, "A\x00""B\x00\x00\x00", 6) == 0);
	assert(utf16le_to_utf8("A\x00\x00\xd8""B\x00\x00\x00", 8, largeout, std::size(largeout)));
	assert(strcmp(largeout, "AB") == 0);
	assert(utf16le_to_utf8("A\x00""B", 3, largeout, std::size(largeout)));
	assert(strcmp(largeout, "A") == 0);

	sout = iconvtext("E", "windows-1258", "utf-8");
	assert(sout.size() == 1);
	assert(string_mb_to_utf8("windows-1258", "E", largeout, std::size(largeout)));
	assert(strcmp(largeout, "E") == 0);
	assert(string_utf8_to_mb("windows-1258", "\xc2", largeout, std::size(largeout)));
	assert(*largeout == '\0');
	return EXIT_SUCCESS;
}

static int t_emailaddr()
{
	for (const auto s : {"u@d.at", "<u@d.at>", "\"u@d.at\"", "U D <u@d.at>",
	     "\"U D\" <u@d.at>", "\"U\\\"D\" <u@d.at>",
	     "=?utf-8?Q?=C3=A5 D?= <u@d.at>", "\"U D\"", "\"U D\" <>"}) {
		printf("%s:\n", s);
		EMAIL_ADDR em(s);
		printf("\tmime: <%s> <%s> <%s>\n", em.display_name, em.local_part, em.domain);
	}
	EMAIL_ADDR em("<>");
	assert(!em.has_value() && *em.addr == '\0');
	em.parse("\"U D\" <>");
	assert(strcmp(em.display_name, "U D") == 0);
	assert(!em.has_addr() && *em.addr == '\0');
	return EXIT_SUCCESS;
}

static int t_mimefield()
{
	/* GXL-720 */
	static constexpr char hdr[] = "Subject: Drive K:\\\r\nThread-Topic: x\r\n";
	MIME_FIELD f;
	auto len = parse_mime_field(hdr, strlen(hdr), &f);
	assert(len == strlen("Subject: Drive K:\\\r\n"));
	assert(f.name == "Subject" && f.value == "Drive K:\\");
	return EXIT_SUCCESS;
}

static int t_id1()
{
	idset s(idset::type::id_loose);
	/* right-side half overlap */
	s.append_range(1, 1, 17);
	s.append_range(1, 14, 21);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 1);
	assert(l.front().lo == 1 && l.front().hi == 21);
	return EXIT_SUCCESS;
}

static int t_id2()
{
	idset s(idset::type::id_loose);
	/* left-side half overlap */
	s.append_range(1, 14, 21);
	s.append_range(1, 1, 17);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 1);
	assert(l.front().lo == 1 && l.front().hi == 21);
	return EXIT_SUCCESS;
}

static int t_id3()
{
	idset s(idset::type::id_loose);
	/* right-side adjacency */
	s.append_range(1, 1, 19);
	s.append_range(1, 20, 29);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 1);
	assert(l.front().lo == 1 && l.front().hi == 29);
	return EXIT_SUCCESS;
}

static int t_id4()
{
	idset s(idset::type::id_loose);
	/* left-side adjacency */
	s.append_range(1, 20, 29);
	s.append_range(1, 1, 19);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 1);
	assert(l.front().lo == 1 && l.front().hi == 29);
	return EXIT_SUCCESS;
}

static int t_id5()
{
	idset s(idset::type::id_loose);
	/* inner overlap */
	s.append_range(1, 1, 40);
	s.append_range(1, 15, 19);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 1);
	assert(l.front().lo == 1 && l.front().hi == 40);
	return EXIT_SUCCESS;
}

static int t_id6()
{
	idset s(idset::type::id_loose);
	/* outer overlap */
	s.append_range(1, 15, 19);
	s.append_range(1, 1, 40);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 1);
	assert(l.front().lo == 1 && l.front().hi == 40);
	return EXIT_SUCCESS;
}

static int t_id7()
{
	idset s(idset::type::id_loose);
	s.append_range(1, 11, 19);
	s.append_range(1, 71, 79);
	auto &l = s.get_repl_list().front().range_list;
	assert(l.size() == 2);
	assert(l.front().lo == 11 && l.front().hi == 19);
	assert(l.back().lo == 71 && l.back().hi == 79);
	s.append_range(1, 41, 49);
	assert(l.size() == 3);
	assert(l.front().lo == 11 && l.front().hi == 19);
	assert(std::next(l.begin())->lo == 41 && std::next(l.begin())->hi == 49);
	assert(l.back().lo == 71 && l.back().hi == 79);
	/* gap filler */
	s.append_range(1, 20, 40);
	assert(l.size() == 2);
	assert(l.front().lo == 11 && l.front().hi == 49);
	assert(l.back().lo == 71 && l.back().hi == 79);
	s.append_range(1, 50, 70);
	assert(l.size() == 1);
	assert(l.front().lo == 11 && l.front().hi == 79);
	return EXIT_SUCCESS;
}

static int t_id8()
{
	idset s(idset::type::id_loose);
	unsigned int cnt = 0;
	do {
		unsigned int lo = cnt += 0x10, hi = cnt += 0x10;
		s.append_range(1, lo, hi);
		cnt += 0x10;
	} while (s.get_repl_list().size() < s.get_repl_list().capacity());
	s.remove(eid_t(1, 0x12));
	s.dump();
	return EXIT_SUCCESS;
}

static int t_id9()
{
	printf("\n== t_id9: range_set\n");
	gromox::range_set<int> s;
	s.insert(20);
	assert(s.alloc_next_unused(0, 40) == 0);
	s.clear();

	s.insert(20);
	assert(s.alloc_next_unused(20, 40) == 21);
	s.clear();

	s.insert(61, 63);
	s.insert(51, 53);
	assert(!s.contains(50));
	assert(s.contains(51));
	assert(s.contains(52));
	assert(s.contains(53));
	assert(!s.contains(54));
	assert(!s.contains(60));
	assert(s.contains(61));
	assert(s.contains(62));
	assert(s.contains(63));
	assert(!s.contains(64));
	s.insert(100, INT_MAX);
	assert(!s.contains(50));
	assert(s.contains(51));
	assert(s.contains(52));
	assert(s.contains(53));
	assert(!s.contains(54));
	assert(!s.contains(60));
	assert(s.contains(61));
	assert(s.contains(62));
	assert(s.contains(63));
	assert(!s.contains(64));
	assert(!s.contains(99));
	assert(s.contains(100));
	assert(s.contains(INT_MAX));
	return EXIT_SUCCESS;
}

static int t_seq()
{
	imap_seq_list r;
	auto err = parse_imap_seq(r, "1,3:4,6:*,,");
	assert(err == 0);
	assert(r.size() == 3);
	err = parse_imap_seq(r, "4:3,*:6");
	assert(err == 0);
	assert(r.size() == 2);
	err = parse_imap_seq(r, "1,*");
	assert(err == 0);
	assert(r.size() == 2);
	return 0;
}

static int t_interval()
{
	const char *in = " 1 d 1 h 1 min 1 s ";
	unsigned int exp = 86400 + 3600 + 60 + 1;
	auto got = HX_strtoull_sec(in, nullptr);
	if (got != exp) {
		printf("IN \"%s\" EXP %u GOT %llu\n", in, exp, got);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static void t_respool()
{
	struct S {};
	struct M {
		M() = default;
		M(int z) : zz(z) {}
		~M() { printf("~M\n"); }
		NOMOVE(M);
		int zz = 21;
	};
	resource_pool<M> m;
	resource_pool<S> s;
	m.resize(5);
	auto mt3 = m.get_wait(45);
	{
		auto mt = m.get_wait(44);
		printf("%d\n", mt->zz);
		auto mt2 = m.get_wait(45);
		printf("%d\n", mt2->zz);
		/* mt, mt2 get returned to the pool... */
	}
	/* Pool now has capacity=4 available=2 (inflight=1), so two ~M are expected now */
	m.resize(0);
	printf("Pool shrinkage complete\n");
	/* Now the third ~M */
}

static int t_cmp_binary()
{
	char x[] = "X", xy[] = "XY";
	BINARY p = {1, {x}}, q = {2, {xy}};
	assert(p < q);
	assert(q > p);
	assert(p == p);
	assert(q == q);
	assert(p != q);
	return EXIT_SUCCESS;
}

static int t_cmp_guid()
{
	GUID g1 = {0x01}, g2 = {0x0100};
	assert(g1 < g2);
	assert(g2 > g1);
	assert(g1 == g1);
	assert(g2 == g2);
	assert(g1 != g2);

	char buf[sizeof(FLATUID)];
	EXT_PUSH ep;
	ep.init(buf, sizeof(buf), 0);
	if (ep.p_guid(PSETID_Address) != pack_result::success)
		return EXIT_FAILURE;
	assert(memcmp(ep.m_udata, "\x04\x20\x06\x00", 4) == 0);
	static_assert(std::is_same_v<decltype(PSETID_Address), const GUID>);

	ep.init(buf, sizeof(buf), 0);
	if (ep.p_guid(muidEMSAB) != pack_result::ok)
		return EXIT_FAILURE;
	assert(memcmp(ep.m_udata, "\xDC\xA7\x40\xC8", 4) == 0);
	static_assert(std::is_same_v<decltype(muidEMSAB), const FLATUID>);
	return EXIT_SUCCESS;
}

static int t_cmp_svreid()
{
	uint8_t eid1[] = "\x02\x00\x00\x01", eid2[] = "\x03\x00\x00\x00\x01";
	EXT_PULL ep;
	SVREID s1, s2;
	ep.init(eid1, sizeof(eid1), zalloc, 0);
	ep.g_svreid(&s1);
	ep.init(eid2, sizeof(eid2), zalloc, 0);
	ep.g_svreid(&s2);
	assert(s1 < s2);
	assert(s1 == s1);
	assert(s2 > s1);
	assert(s2 == s2);
	assert(s1 != s2);
	assert(SVREID_compare(nullptr, &s1) < 0);
	assert(SVREID_compare(nullptr, &s2) < 0);
	assert(SVREID_compare(nullptr, nullptr) == 0);
	assert(SVREID_compare(&s1, nullptr) > 0);
	assert(SVREID_compare(&s2, nullptr) > 0);
	return EXIT_SUCCESS;
}

static int t_base64()
{
	static constexpr char cpool[] = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
	char out[120];
	size_t outlen;
	if (base64_encode_sized({cpool, 60}, out, 80, &outlen) >= 0)
		return printf("TB-1 failed\n");
	if (base64_encode_sized({cpool, 60}, out, 81, &outlen) < 0)
		return printf("TB-2 failed\n");
	if (base64nl_encode_sized({cpool, 60}, out, 84, &outlen) >= 0)
		return printf("TB-3 failed\n");
	if (base64nl_encode_sized({cpool, 60}, out, 85, &outlen) < 0)
		return printf("TB-4 failed\n");

	if (base64_decode_sized({"MTIz", 4}, out, 3, &outlen) >= 0)
		return printf("TB-6 failed\n");
	if (base64_decode_sized({"MTIz", 4}, out, 4, &outlen) < 0)
		printf("TB-7 failed\n");
	if (base64_decode_sized({"", 0}, out, 0, &outlen) >= 0)
		return printf("TB-14 failed\n");
	if (base64_decode_sized({"", 0}, out, 1, &outlen) < 0)
		return printf("TB-15 failed\n");
	if (base64_decode_sized({"MTIz", 1}, out, 4, &outlen) >= 0 &&
	    outlen != 0)
		return printf("TB-17 failed\n");

	if (base64nl_decode_sized(cpool, out, std::size(out), &outlen) < 0)
		return printf("TB-8 failed\n");
	if (base64nl_decode_sized({"MTIz\nMTIz\nMTIz\n", 15}, out, std::size(out), &outlen) < 0)
		return printf("TB-9 failed\n");
	else if (memcmp(out, "123123123", 9) != 0)
		return printf("TB-10 failed\n");

	if (base64_decode_sized({"\xff\xff\xff\xff", 4}, out, std::size(out), &outlen) >= 0)
		return printf("TB-18 failed\n");
	if (base64_decode_sized({"====", 4}, out, std::size(out), &outlen) >= 0)
		return printf("TB-19 failed\n");

	if (base64_decode_sized({"/===", 4}, out, std::size(out), &outlen) >= 0)
		return printf("TB-20 failed\n");
	if (base64_decode_sized({"/==", 3}, out, std::size(out), &outlen) >= 0)
		return printf("TB-21 failed\n");
	if (base64_decode_sized({"/=", 2}, out, std::size(out), &outlen) >= 0)
		return printf("TB-22 failed\n");
	if (base64_decode_sized({"/", 1}, out, std::size(out), &outlen) >= 0)
		return printf("TB-23 failed\n");

	using UC = unsigned char;
	if (base64_decode_sized({"/w==", 4}, out, std::size(out), &outlen) < 0 ||
	    outlen != 1 || UC(out[0]) != 0xFF)
		return printf("TB-24 failed\n");
	if (base64_decode_sized({"/w=", 3}, out, std::size(out), &outlen) >= 0 &&
	    (outlen != 1 || UC(out[0]) != 0xFF))
		return printf("TB-25 failed\n");
	if (base64_decode_sized({"/w", 2}, out, std::size(out), &outlen) < 0 ||
	    outlen != 1 || UC(out[0]) != 0xFF)
		return printf("TB-26 failed\n");

	if (base64_decode_sized({"/x==", 4}, out, std::size(out), &outlen) >= 0)
		return printf("TB-27 failed\n");
	if (base64_decode_sized({"/x=", 3}, out, std::size(out), &outlen) >= 0 &&
	    (outlen != 1 || UC(out[0]) != 0xFF))
		return printf("TB-28 failed\n");
	if (base64_decode_sized({"/x", 2}, out, std::size(out), &outlen) >= 0)
		return printf("TB-29 failed\n");

	if (base64_decode_sized({"//8=", 4}, out, std::size(out), &outlen) < 0 ||
	    outlen != 2 || UC(out[0]) != 0xFF || UC(out[1]) != 0xFF)
		return printf("TB-30 failed\n");
	if (base64_decode_sized({"//8", 3}, out, std::size(out), &outlen) < 0 ||
	    outlen != 2 || UC(out[0]) != 0xFF || UC(out[1]) != 0xFF)
		return printf("TB-31 failed\n");
	if (base64_decode_sized({"//9=", 4}, out, std::size(out), &outlen) >= 0)
		return printf("TB-32 failed\n");
	if (base64_decode_sized({"//9", 3}, out, std::size(out), &outlen) >= 0)
		return printf("TB-33 failed\n");

	if (qpnl_encode_sized({"\x01", 1}, out, 3) >= 0)
		return printf("TQ-1 failed\n");
	if (qpnl_encode_sized({"\x01", 1}, out, 4) < 0)
		return printf("TQ-2 failed\n");
	if (qpnl_decode_sized({"=3D", 3}, out, 1) >= 0)
		return printf("TQ-3 failed\n");
	if (qpnl_decode_sized({"=3D", 3}, out, 2) < 0)
		return printf("TQ-4 failed\n");

	char thebuf[1];
	thebuf[0] = '=';
	if (qpnl_decode_sized({&thebuf[0], 1}, out, 4) > 0)
		return printf("TQ-5 failed\n");
	if (qpnl_decode_sized({&thebuf[0], 1}, out, 0) >= 0)
		return printf("TQ-6 failed\n");
	return 0;
}

static int t_base64url()
{
	using namespace std::string_view_literals;
	static constexpr std::pair<std::string_view, std::string_view> good[] = {
		{"f"sv, "Zg"sv}, {"fo"sv, "Zm8"sv}, {"foo"sv, "Zm9v"sv},
		{"foob"sv, "Zm9vYg"sv}, {"fooba"sv, "Zm9vYmE"sv},
		{"foobar"sv, "Zm9vYmFy"sv},
		{"\xfb\xff"sv, "-_8"sv}, {"\xff\xef"sv, "_-8"sv},
		{"\x00"sv, "AA"sv}, {"\x00\x00\x00"sv, "AAAA"sv},
	};
	for (const auto &[bin, txt] : good) {
		if (base64url_encode(bin) != txt)
			return printf("TU-1 failed for %s\n", txt.data());
		if (base64url_decode(txt) != bin)
			return printf("TU-2 failed for %s\n", txt.data());
	}
	if (!base64url_encode({}).empty())
		return printf("TU-3 failed\n");
	std::string all(256, '\0');
	for (size_t i = 0; i < all.size(); ++i)
		all[i] = i;
	for (size_t z = 1; z <= all.size(); ++z) {
		std::string_view bin(all.data(), z);
		auto txt = base64url_encode(bin);
		if (txt.size() != (z * 4 + 2) / 3 ||
		    txt.find_first_of("+/=") != txt.npos)
			return printf("TU-4 failed at %zu\n", z);
		if (base64url_decode(txt) != bin)
			return printf("TU-5 failed at %zu\n", z);
	}
	/*
	 * Empty input, impossible length, padding, standard alphabet,
	 * whitespace, embedded NUL, nonzero trailing bits.
	 */
	static constexpr std::string_view bad[] = {
		""sv, "Z"sv, "Zm9vY"sv, "Zg=="sv, "Zm8="sv, "+/8"sv, "-_8="sv,
		"Zm9v\n"sv, "Zm 9v"sv, "Zm\0v"sv, "Zh"sv, "Zm9"sv, "_x"sv,
		"__9"sv,
	};
	for (auto txt : bad)
		if (!base64url_decode(txt).empty())
			return printf("TU-6 failed for %s\n", txt.data());
	return 0;
}

static int t_cmp_icaltime()
{
	ical_time a{}, b{};
	a.second = b.second = 59;
	a.leap_second = 60;
	assert(a == a);
	assert(b == b);
	assert(a != b);
	assert(a > b);
	assert(b < a);
	return 0;
}

static int t_wildcard()
{
	return wildcard_match("[", "*", true) ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int t_utf8_prefix()
{
	static constexpr char s[] = "Aß\r\n";
	if (utf8_printable_prefix(s, std::size(s) - 1) != std::size(s) - 1)
		return EXIT_FAILURE;
	return EXIT_SUCCESS;
}

static int t_eidcvt()
{
	uint8_t network_input[] = {2,0,0,0,0,0x1,0xff,0xfe};
	EXT_PULL ep;
	ep.init(network_input, sizeof(network_input), malloc, 0);
	uint64_t eid = 0;
	ep.g_uint64(&eid);
	assert(eid_t(eid).replid() == 2);
	assert(eid_t(eid).gcv() == 0x1fffe);
	auto gc = rop_util_get_gc_array(eid);
	assert(memcmp(gc.ab, &network_input[2], 6) == 0);
	assert(rop_util_gc_to_value(gc) == 0x1fffe);
	assert(rop_util_make_eid(2, gc) == eid);
	assert(eid_t(2, 0x1fffe) == eid);

	XID xid{GUID_NULL, eid_t(1, 0x8877665544332211ULL)};
	assert(memcmp(xid.local_id, "\x66\x55\x44\x33\x22\x11", 6) == 0);
	return EXIT_SUCCESS;
}

static int t_cvidx()
{
	char raw[22] = {1, 0x01, static_cast<char>(0xd9), 0, 0, 0};
	BINARY parent{sizeof(raw), {raw}};
	uint64_t then = 0x01d9000000000000ULL;
	std::string c;
	assert(cvidx_child(&parent, then + (5ULL << 18), c));
	assert(c.size() == 27 && memcmp(c.data(), raw, 22) == 0);
	assert(memcmp(&c[22], "\0\0\0\5", 4) == 0);
	/* differences from 2^48 on drop 23 bits and set the top one */
	assert(cvidx_child(&parent, then + (1ULL << 48), c));
	assert(c.size() == 27 && memcmp(&c[22], "\x82\0\0\0", 4) == 0);
	parent.cb = 21;
	assert(!cvidx_child(&parent, then, c));
	assert(!cvidx_child(nullptr, then, c));
	return EXIT_SUCCESS;
}

static int t_fwd_notif_rcpt()
{
	/* PidLidForwardNotificationRecipients written by Exchange SE 15.2.2562 */
	auto exc = base64_decode(
		"AQAAAAEAAAARAAAAAAAAAB8AATAgAEoA/AByAGcAZQBuACAA1gBsAG0A/ABsAGwA"
		"ZQByAAAAHwACMAoAUwBNAFQAUAAAAB8AAzAqAGYAdwBkAHQAZQBzAHQAMwBAAGUA"
		"eABhAG0AcABsAGUALgBjAG8AbQAAAAMAADAAAAAAAgH2DwQAAAAAAAMAFQwBAAAA"
		"AgH/D0IAAAAAAIErH6S+oxAZnW4A3QEPVAIAAAEASvxyZ2VuINZsbfxsbGVyAFNN"
		"VFAAZndkdGVzdDNAZXhhbXBsZS5jb20AAgELMBoAU01UUDpGV0RURVNUM0BFWEFN"
		"UExFLkNPTQAfACA6IABKAPwAcgBnAGUAbgAgANYAbABtAPwAbABsAGUAcgAAAAsA"
		"Dw4BAAsAQDoAAAIB+Q9sAAAAAACBKx+kvqMQGZ1uAN0BD1QCAAABgEoA/AByAGcA"
		"ZQBuACAA1gBsAG0A/ABsAGwAZQByAAAAUwBNAFQAUAAAAGYAdwBkAHQAZQBzAHQA"
		"MwBAAGUAeABhAG0AcABsAGUALgBjAG8AbQAAAAIB919sAAAAAACBKx+kvqMQGZ1u"
		"AN0BD1QCAAABgEoA/AByAGcAZQBuACAA1gBsAG0A/ABsAGwAZQByAAAAUwBNAFQA"
		"UAAAAGYAdwBkAHQAZQBzAHQAMwBAAGUAeABhAG0AcABsAGUALgBjAG8AbQAAAAMA"
		"ADkAAAAAAwD+DwYAAAAfAP45KgBmAHcAZAB0AGUAcwB0ADMAQABlAHgAYQBtAHAA"
		"bABlAC4AYwBvAG0AAAADAP1fAQAAAA==");
	tpropval_array_ptr row(tpropval_array_init());
	assert(row != nullptr);
	assert(make_fwd_notif_rcpt_row(*row, 0, MAPI_TO, "fwdtest3@example.com",
	       "J\u00fcrgen \u00d6lm\u00fcller") == ecSuccess);
	/* Exchange has PR_ENTRYID as an 8-bit one-off */
	ONEOFF_ENTRYID_view oneoff;
	oneoff.ctrl_flags    = MAPI_ONE_OFF_NO_RICH_INFO;
	oneoff.pdisplay_name = "J\xfcrgen \xd6lm\xfcller";
	oneoff.paddress_type = "SMTP";
	oneoff.pmail_address = "fwdtest3@example.com";
	EXT_PUSH ep;
	assert(ep.init(nullptr, 0, 0) && ep.p_oneoff_eid(oneoff) == pack_result::ok);
	BINARY eid;
	eid.cb = ep.m_offset;
	eid.pv = ep.m_vdata;
	assert(row->set(PR_ENTRYID, &eid) == ecSuccess);
	TPROPVAL_ARRAY *rows[] = {row.get()};
	TARRAY_SET set = {1, rows};
	EXT_PUSH out;
	assert(out.init(nullptr, 0, EXT_FLAG_UTF16));
	assert(out.p_rcpt_stream(set) == pack_result::ok);
	assert(std::string_view(out.m_cdata, out.m_offset) == exc);
	return EXIT_SUCCESS;
}

static int t_bin2cstr()
{
	static constexpr char input[] = "\1""0\10""0\100""0";
	static constexpr char exp[] = "\\0010\\b0@0";
	auto got = bin2cstr(input);
	if (strcmp(got.c_str(), exp) != 0) {
		fprintf(stderr, "bin2cstr: expected %s, got %s\n", exp, got.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int t_log_escape()
{
	static constexpr char exp[] = "a\\\"b\\\\\\x0a\\x0dgromox-audit \xc3\xa4";
	auto got = txt2cstr("a\"b\\\n\rgromox-audit \xc3\xa4");
	if (strcmp(got.c_str(), exp) != 0) {
		fprintf(stderr, "txt2cstr: expected %s, got %s\n", exp, got.c_str());
		return EXIT_FAILURE;
	}
	if (!txt2cstr(nullptr).empty())
		return EXIT_FAILURE;
	return EXIT_SUCCESS;
}

static int t_string()
{
	auto p = search_string("foobar", "oba", 3);
	assert(p == nullptr);
	p = search_string("foobar", "foo", 3);
	assert(p != nullptr);
	p = search_string("", "foo", 0);
	assert(p == nullptr);

	for (auto &s : gx_split_ws(" foo bar  baz "))
		printf("<%s>,", s.c_str());
	printf("\n");
	for (auto &s : gx_split_ws(" foo bar \t baz"))
		printf("<%s>,", s.c_str());
	printf("\n");
	return EXIT_SUCCESS;
}

static int t_midstr()
{
	using namespace std::string_view_literals;
	for (auto s : {"R-ab/0123456789abcdef0123456789abcdef"sv,
	     "1653903210.4.midb"sv, "1753630532.n1.mail.example.com"sv,
	     "1700000000.g0123456789abcdef0123456789abcdef"sv,
	     "1700000000.5.h\xc3\xb6st"sv, "a/b.c/d..e"sv})
		assert(midstr_ok(s));
	for (auto s : {""sv, "."sv, ".."sv, "../x"sv, "a/../b"sv, "a/./b"sv,
	     "a/.b"sv, "a/.."sv, ".hidden"sv, "/abs"sv, "a//b"sv, "a/"sv, "/"sv,
	     "a b"sv, " a"sv, "a\nb"sv, "a\r"sv, "a\tb"sv, "a\x7f"sv, "a\0b"sv})
		assert(!midstr_ok(s));
	return EXIT_SUCCESS;
}

static int t_unfold()
{
	static constexpr std::pair<const char *, const char *> tbl[] = {
		{"plain", "plain"},
		{" \t lead", "lead"},
		{"a@b.c,\r\n d@e.f", "a@b.c, d@e.f"},
		{"a@b.c, \r\n d@e.f", "a@b.c,  d@e.f"},
		{"\r\n a@b.c", "a@b.c"},
		{"=?utf-8?Q?a?=\r\n =?utf-8?Q?b?=", "=?utf-8?Q?a?= =?utf-8?Q?b?="},
		{"x\r\n\t\t y", "x y"},
		{"x \r\n  y", "x  y"},
		{"x\n y", "x y"},
		{"x\r y", "x y"},
		{"a\\\r\n b", "a\\ b"},
		{"a\\\r\nb", "a\\"},
		{"x\\\r\n\t\ty", "x\\ y"},
		{"x\\\\\r\n y", "x\\\\ y"},
		{"a\r\nb", "a"},
	};
	for (const auto &[in, exp] : tbl) {
		auto buf = std::string("K: ") + in + "\r\nX: y\r\n";
		MIME_FIELD f;
		assert(parse_mime_field(buf.c_str(), buf.size(), &f) > 0);
		assert(mime_unfold(in) == exp);
		assert(mime_unfold(f.value) == exp);
	}
	return EXIT_SUCCESS;
}

static bool negative_time_possible()
{
	time_t spot = -1;
	return gmtime(&spot) != nullptr;
}

static int t_time()
{
/*
 * The top end of what glibc will accept for calls like gmtime(),
 * 2147485547-12-31T23:59:59Z (+1s)
 */
#define UNIXSECONDS_LIMIT 0xf0c2ab7c54a980LL

/* 30827-31-12 23:59:59Z */
#define SYSTEMTIME_MAX 0x7fff35f4f06c7fffLL

	printf("It is now approximately %lld (mapitime_t)\n",
		static_cast<long long>(rop_util_unix_to_nttime(std::chrono::time_point_cast<mapitime_point::duration>(std::chrono::system_clock::now()))));

	assert(rop_util_unix_to_nttime(INT_MAX) > 0);

	if constexpr (sizeof(time_t) >= sizeof(int64_t)) {
		/* this libc supports 64-bit time */
		auto r = rop_util_unix_to_nttime(SYSTEMTIME_MAX / 10000000 - TIME_FIXUP_CONSTANT_INT);
		assert(r < SYSTEMTIME_MAX);
		r = rop_util_unix_to_nttime((SYSTEMTIME_MAX + 1) / 10000000 - TIME_FIXUP_CONSTANT_INT);
		assert(r > SYSTEMTIME_MAX);
		r = rop_util_unix_to_nttime(INT64_MAX / 10000000 - TIME_FIXUP_CONSTANT_INT - 1);
		assert(r > 0);
		r = rop_util_unix_to_nttime(INT64_MAX / 10000000 - TIME_FIXUP_CONSTANT_INT);
		assert(r > 0);
		r = rop_util_unix_to_nttime(INT64_MAX / 10000000 - TIME_FIXUP_CONSTANT_INT + 1);
		assert(r > SYSTEMTIME_MAX);
	}
	if (negative_time_possible()) {
		assert(rop_util_unix_to_nttime(-1) > 0);
		assert(rop_util_unix_to_nttime(INT32_MIN) > 0);
		if constexpr (sizeof(time_t) >= sizeof(int64_t)) {
			assert(rop_util_unix_to_nttime(-TIME_FIXUP_CONSTANT_INT) == 0);
			assert(rop_util_unix_to_nttime(INT64_MIN) > SYSTEMTIME_MAX);
		}

		assert(rop_util_nttime_to_unix((TIME_FIXUP_CONSTANT_INT * 10000000) - 1) < 0);
		assert(rop_util_nttime_to_unix(0) <= INT32_MIN);
	}
	assert(rop_util_nttime_to_unix(TIME_FIXUP_CONSTANT_INT * 10000000) == 0);
	assert(rop_util_nttime_to_unix(INT64_MAX) >= INT32_MAX);

	/* PidLidClipEnd of a series without end, 4500-08-31 23:59 */
	auto tp = rop_util_nttime_to_unix2(915045983400000000ULL);
	assert(std::chrono::floor<std::chrono::seconds>(tp).time_since_epoch().count() == 79860124740);
	assert(rop_util_unix_to_nttime(tp) == 915045983400000000ULL);
	assert(rop_util_rtime_to_unix2(1525076639) == tp);
	assert(rop_util_nttime_to_unix2(0).time_since_epoch() == -std::chrono::seconds(TIME_FIXUP_CONSTANT_INT));
	assert(rop_util_unix_to_nttime(rop_util_nttime_to_unix2(0)) == 0);
	assert(rop_util_unix_to_nttime(rop_util_nttime_to_unix2(0) - std::chrono::hours(24)) == 0);
	assert(rop_util_unix_to_nttime(mapitime_point::max()) == INT64_MAX);

	/* 4501-01-01, MS-OXORMDR v16 §3.1.4.6.2 */
	static constexpr uint64_t nt4501 = 0x0CB34557A3DD4000;
	tp = rop_util_nttime_to_unix2(nt4501);
	assert(tp.time_since_epoch() == std::chrono::seconds(79870665600));
	assert(rop_util_unix_to_nttime(tp) == nt4501);
	return EXIT_SUCCESS;
}

static int t_tzdef()
{
	TZDEF d;
	d.rules.emplace_back();
	d.rules.emplace_back();
	d.rules[0].year = 1971;
	d.rules[1].year = 1972;
	int32_t ofs = 0;
	if (!tz_to_offset(d, 369 * 86400, ofs))
		return EXIT_FAILURE;

	/* UTC instants around the changes, north and south of the equator */
	TZDEF ny, syd;
	auto &n = ny.rules.emplace_back();
	n.flags = TZRULE_FLAG_EFFECTIVE_TZREG;
	n.year  = 2007;
	n.bias  = 300;
	n.daylightbias       = -60;
	n.daylightdate.month = 3;
	n.daylightdate.day   = 2;
	n.daylightdate.hour  = 2;
	n.standarddate.month = 11;
	n.standarddate.day   = 1;
	n.standarddate.hour  = 2;
	auto &s = syd.rules.emplace_back();
	s.flags = TZRULE_FLAG_EFFECTIVE_TZREG;
	s.year = 2008;
	s.bias = -600;
	s.daylightbias = -60;
	s.daylightdate.month = 10;
	s.daylightdate.day   = 1;
	s.daylightdate.hour  = 2;
	s.standarddate.month = 4;
	s.standarddate.day   = 1;
	s.standarddate.hour  = 3;
	static constexpr struct {
		bool south;
		time_t utc;
		int32_t bias;
	} cases[] = {
		{false, 1772951400, 300}, /* 2026-03-08T06:30Z, 01:30 EST */
		{false, 1772953199, 300},
		{false, 1772953200, 240}, /* 07:00Z, 03:00 EDT */
		{false, 1793511000, 240}, /* 2026-11-01T05:30Z, 01:30 EDT */
		{false, 1793512800, 300}, /* 06:00Z, 01:00 EST */
		{false, 1793514600, 300},
		{false, 1767232800, 300}, /* 2026-01-01T02:00Z, still 2025 */
		{true, 1775318399, -660}, /* 2026-04-04T15:59:59Z */
		{true, 1775318400, -600}, /* 16:00Z, 02:00 AEST */
		{true, 1791043199, -600}, /* 2026-10-03T15:59:59Z */
		{true, 1791043200, -660}, /* 16:00Z, 03:00 AEDT */
		{true, 1767189600, -660}, /* 2025-12-31T14:00Z, 2026 there */
	};
	for (const auto &c : cases) {
		if (!tz_utc_to_offset(c.south ? syd : ny, c.utc, ofs) ||
		    ofs != c.bias) {
			printf("tzdef: bias %d at %lld, expected %d\n", ofs,
			       static_cast<long long>(c.utc), c.bias);
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

/* Wall-clock fields encoded as a UTC time_t, matching tz_to_offset's input. */
static time_t ca_civil(int year, int month, int day, int hour, int minute)
{
	struct tm tm{};
	tm.tm_year = year - 1900;
	tm.tm_mon = month - 1;
	tm.tm_mday = day;
	tm.tm_hour = hour;
	tm.tm_min = minute;
	return timegm(&tm);
}

static int ca_expect(const char *what, const TZDEF &def, time_t local, int32_t bias)
{
	int32_t ofs = 0;
	if (!tz_to_offset(def, local, ofs) || ofs != bias) {
		printf("%s: local offset %d at %lld, expected %d\n", what, ofs,
		       static_cast<long long>(local), bias);
		return EXIT_FAILURE;
	}
	auto utc = local + static_cast<time_t>(bias) * 60;
	ofs = 0;
	if (!tz_utc_to_offset(def, utc, ofs) || ofs != bias) {
		printf("%s: utc offset %d at %lld, expected %d\n", what, ofs,
		       static_cast<long long>(utc), bias);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static std::string_view ca_attr(std::string_view line, std::string_view key)
{
	auto pos = line.find(key);
	if (pos == std::string_view::npos)
		return {};
	pos += key.size();
	auto end = line.find('"', pos);
	if (end == std::string_view::npos)
		return {};
	return line.substr(pos, end - pos);
}

/* First matching IANA name wins, matching wintz_load_namemap. */
static std::string ca_windows_name(std::string_view xml, std::string iana)
{
	for (auto &c : iana)
		c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	for (size_t pos = 0; (pos = xml.find("<mapZone ", pos)) != std::string_view::npos; ) {
		auto end = xml.find("/>", pos);
		if (end == std::string_view::npos)
			break;
		auto line = xml.substr(pos, end - pos);
		pos = end + 2;
		auto other = ca_attr(line, "other=\"");
		auto type = ca_attr(line, "type=\"");
		size_t start = 0;
		while (start < type.size()) {
			auto stop = type.find(' ', start);
			if (stop == std::string_view::npos)
				stop = type.size();
			std::string name(type.substr(start, stop - start));
			for (auto &c : name)
				c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
			if (name == iana)
				return std::string(other);
			start = stop + 1;
		}
	}
	return {};
}

static int ca_mapped_member(const archive &arc, std::string_view xml,
    const char *iana, const char *windows, const char *member)
{
	auto mapped = ca_windows_name(xml, iana);
	if (mapped != windows) {
		printf("%s maps to %s, expected %s\n", iana,
		       mapped.empty() ? "(missing)" : mapped.c_str(), windows);
		return EXIT_FAILURE;
	}
	if (arc.find(member) == nullptr) {
		printf("timezone.pak missing %s\n", member);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

/*
 * Alberta, British Columbia and Manitoba already ship as .tzd files. This
 * checks that timezone.pak contains them, that Edmonton, Vancouver and
 * Winnipeg resolve to those definitions, and that unrelated mappings stay put.
 * America/Inuvik remains on Mountain Standard Time.
 * Offsets are minutes west of UTC. The March 02:00 transition second is omitted.
 */
static int t_ca_provincial_tz()
{
	archive arc;
	auto err = arc.open("data/timezone.pak");
	if (err != 0) {
		printf("timezone.pak: %s\n", strerror(err));
		return EXIT_FAILURE;
	}
	auto xml = arc.find("windowsZones.xml");
	if (xml == nullptr) {
		printf("timezone.pak missing windowsZones.xml\n");
		return EXIT_FAILURE;
	}

	struct zone {
		const char *iana, *windows, *member;
		int32_t winter, daylight;
	};
	static constexpr zone zones[] = {
		{"America/Edmonton", "Alberta Standard Time", "Alberta.tzd", 420, 360},
		{"America/Vancouver", "British Columbia Standard Time", "British_Columbia.tzd", 480, 420},
		{"America/Winnipeg", "Manitoba Standard Time", "Manitoba.tzd", 360, 300},
	};
	struct when {
		int year, month, day, hour, minute;
		bool daylight;
	};
	static constexpr when samples[] = {
		{2025, 1, 15, 12, 0, false},
		{2025, 7, 15, 12, 0, true},
		{2026, 1, 1, 0, 0, false},
		{2026, 3, 8, 3, 30, true},
		{2026, 11, 15, 12, 0, true},
		{2027, 1, 1, 0, 0, true},
		{2027, 7, 15, 12, 0, true},
	};
	for (const auto &z : zones) {
		if (ca_mapped_member(arc, *xml, z.iana, z.windows, z.member) != 0)
			return EXIT_FAILURE;
		auto def = EXT_PULL::bin_to_tzdef(*arc.find(z.member));
		if (!def.has_value() || def->keyname != z.windows) {
			printf("%s: key %s\n", z.member,
			       def.has_value() ? def->keyname.c_str() : "(undecodable)");
			return EXIT_FAILURE;
		}
		for (const auto &s : samples) {
			auto bias = s.daylight ? z.daylight : z.winter;
			char what[80];
			snprintf(what, sizeof(what), "%s %04d-%02d-%02d %02d:%02d",
			         z.iana, s.year, s.month, s.day, s.hour, s.minute);
			if (ca_expect(what, *def, ca_civil(s.year, s.month, s.day, s.hour, s.minute), bias) != 0)
				return EXIT_FAILURE;
		}
	}

	struct kept {
		const char *iana, *windows, *member;
		int year, month, day, hour, minute;
		int32_t bias;
	};
	static constexpr kept unchanged[] = {
		{"America/Los_Angeles", "Pacific Standard Time", "Pacific.tzd", 2026, 11, 15, 12, 0, 480},
		{"America/Denver", "Mountain Standard Time", "Mountain.tzd", 2026, 11, 15, 12, 0, 420},
		{"America/Cambridge_Bay", "Mountain Standard Time", "Mountain.tzd", 2026, 11, 15, 12, 0, 420},
		{"America/Inuvik", "Mountain Standard Time", "Mountain.tzd", 2026, 11, 15, 12, 0, 420},
		{"America/Chicago", "Central Standard Time", "Central.tzd", 2026, 11, 15, 12, 0, 360},
		{"America/Rankin_Inlet", "Central Standard Time", "Central.tzd", 2026, 11, 15, 12, 0, 360},
		{"America/Resolute", "Central Standard Time", "Central.tzd", 2026, 11, 15, 12, 0, 360},
		{"America/Creston", "US Mountain Standard Time", "US_Mountain.tzd", 2026, 7, 15, 12, 0, 420},
		{"America/Regina", "Canada Central Standard Time", "Canada_Central.tzd", 2026, 7, 15, 12, 0, 360},
		{"America/Whitehorse", "Yukon Standard Time", "Yukon.tzd", 2025, 1, 15, 12, 0, 420},
	};
	for (const auto &k : unchanged) {
		if (ca_mapped_member(arc, *xml, k.iana, k.windows, k.member) != 0)
			return EXIT_FAILURE;
		auto def = EXT_PULL::bin_to_tzdef(*arc.find(k.member));
		if (!def.has_value()) {
			printf("%s did not decode\n", k.member);
			return EXIT_FAILURE;
		}
		char what[80];
		snprintf(what, sizeof(what), "%s unchanged", k.iana);
		if (ca_expect(what, *def, ca_civil(k.year, k.month, k.day, k.hour, k.minute), k.bias) != 0)
			return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static std::vector<time_t> fb_starts(const APPOINTMENT_RECUR_PAT &apr,
    time_t start_whole, time_t start, time_t end)
{
	std::vector<fb_instance> ev;
	std::vector<time_t> out;
	if (!fb_recur_times(nullptr, start_whole, apr, start, end, ev))
		return {-1};
	for (const auto &e : ev)
		out.emplace_back(e.start_time);
	std::sort(out.begin(), out.end());
	return out;
}

static int t_fb_recur()
{
	/* Daily 08:00 to 09:00 UTC from 2026-11-02 */
	static constexpr time_t day = 86400, nov2 = 1793577600, h8 = nov2 + 8 * 3600;
	APPOINTMENT_RECUR_PAT apr;
	auto &rp = apr.recur_pat;
	rp.recurfrequency = IDC_RCEV_PAT_ORB_DAILY;
	rp.patterntype = rptMinute;
	rp.period = 1440;
	rp.endtype = IDC_RCEV_PAT_ERB_NOEND;
	rp.startdate = rop_util_unix_to_rtime(nov2);
	apr.starttimeoffset = 480;
	apr.endtimeoffset = 540;

	/* Nothing that starts after the window */
	auto v = fb_starts(apr, h8, nov2 + 3 * day, nov2 + 5 * day);
	if (v != std::vector<time_t>{h8 + 3 * day, h8 + 4 * day}) {
		printf("fb_recur: window end not honored\n");
		return EXIT_FAILURE;
	}
	/* An occurrence that began before the window still overlaps it */
	v = fb_starts(apr, h8, h8 + 3 * day + 1800, h8 + 3 * day + 3600);
	if (v != std::vector<time_t>{h8 + 3 * day}) {
		printf("fb_recur: overlapping occurrence missing\n");
		return EXIT_FAILURE;
	}
	/* Touching the window start counts, touching its end does not */
	v = fb_starts(apr, h8, h8 + 3 * day + 3600, h8 + 4 * day);
	if (v != std::vector<time_t>{h8 + 3 * day}) {
		printf("fb_recur: touching occurrences mishandled\n");
		return EXIT_FAILURE;
	}
	v = fb_starts(apr, h8, h8 + 3 * day, h8 + 3 * day);
	if (v != std::vector<time_t>{h8 + 3 * day}) {
		printf("fb_recur: zero-length window mishandled\n");
		return EXIT_FAILURE;
	}
	v = fb_starts(apr, h8, h8 + 3 * day, h8 + 3 * day - 1800);
	if (!v.empty()) {
		printf("fb_recur: inverted window mishandled\n");
		return EXIT_FAILURE;
	}

	/* The 11-06 occurrence moved to 10:00 to 11:00 */
	auto nov6 = rop_util_unix_to_rtime(nov2 + 4 * day);
	rp.pdeletedinstancedates.emplace_back(nov6);
	rp.pmodifiedinstancedates.emplace_back(nov6);
	auto &ei = apr.pexceptioninfo.emplace_back();
	ei.startdatetime = nov6 + 600;
	ei.enddatetime = nov6 + 660;
	ei.originalstartdate = nov6 + 480;
	auto &xe = apr.pextendedexception.emplace_back();
	xe.startdatetime = ei.startdatetime;
	xe.enddatetime = ei.enddatetime;
	xe.originalstartdate = ei.originalstartdate;
	v = fb_starts(apr, h8, h8 + 4 * day + 9000, h8 + 4 * day + 9900);
	if (v != std::vector<time_t>{h8 + 4 * day + 7200}) {
		printf("fb_recur: overlapping exception missing\n");
		return EXIT_FAILURE;
	}
	v = fb_starts(apr, h8, h8 + 4 * day + 10800, h8 + 4 * day + 14400);
	if (v != std::vector<time_t>{h8 + 4 * day + 7200}) {
		printf("fb_recur: exception ending at window start missing\n");
		return EXIT_FAILURE;
	}
	v = fb_starts(apr, h8, h8 + 4 * day + 3600, h8 + 4 * day + 7200);
	if (!v.empty()) {
		printf("fb_recur: exception starting at window end reported\n");
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int t_fb_merged()
{
	/* Six slots of 30 minutes; any other state covers working elsewhere */
	static constexpr time_t t0 = 1793577600, slot = 1800;
	static constexpr struct {
		int from, to;
		uint32_t status;
	} rows[] = {
		{0, 6, olWorkingElsewhere}, {1, 2, olTentative}, {2, 3, olBusy},
		{3, 4, olOutOfOffice}, {3, 4, olBusy}, {4, 5, olFree},
	};
	std::vector<freebusy_event> events;
	for (const auto &r : rows) {
		auto &ev = events.emplace_back();
		ev.start_time  = t0 + r.from * slot;
		ev.end_time    = t0 + r.to * slot;
		ev.busy_status = r.status;
	}
	auto v = fb_merged_view(events, t0, t0 + 6 * slot, slot, true);
	if (v != "412344") {
		printf("fb_merged: have %s, want 412344\n", v.c_str());
		return EXIT_FAILURE;
	}
	/* The default is the view of EWS, where that state counts as free */
	v = fb_merged_view(events, t0, t0 + 6 * slot, slot);
	if (v != "012300") {
		printf("fb_merged: have %s, want 012300\n", v.c_str());
		return EXIT_FAILURE;
	}
	std::reverse(events.begin(), events.end());
	v = fb_merged_view(events, t0, t0 + 6 * slot, slot);
	if (v != "012300") {
		printf("fb_merged: order of events matters (%s)\n", v.c_str());
		return EXIT_FAILURE;
	}
	v = fb_merged_view(events, t0, t0 + 6 * slot, slot, true);
	if (v != "412344") {
		printf("fb_merged: order of events matters (%s)\n", v.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static alloc_context t_alloc_mgr;
static void *t_alloc(size_t z) { return t_alloc_mgr.alloc(z); }

/*
 * A DTSTART with neither a TZID parameter nor a Z designator is floating time
 * (RFC 5545 §3.3.5 form #1). It is read by declaring the wall clock to be UTC,
 * which is what Exchange does; the reading is pinned here rather than changed.
 * What it must not do is happen quietly: nothing in the resulting object
 * records the hour that was meant, so W-2746 is the only thing that can
 * attribute the shift afterwards.
 */
static int t_floating_dt()
{
	char input[] =
		"BEGIN:VCALENDAR\r\n"
		"VERSION:2.0\r\n"
		"PRODID:-//Gromox//utiltest//EN\r\n"
		"BEGIN:VEVENT\r\n"
		"UID:floating-no-zone\r\n"
		"DTSTAMP:20260909T120000Z\r\n"
		"SUMMARY:floating DTSTART\r\n"
		"DTSTART:20260811T103000\r\n"
		"DTEND:20260811T110000\r\n"
		"END:VEVENT\r\n"
		"END:VCALENDAR\r\n";
	ical ic;
	assert(ic.load_from_str(std::string(input)));

	char logfile[] = "/tmp/gromox-utiltest-XXXXXX";
	auto fd = mkstemp(logfile);
	assert(fd >= 0);
	close(fd);
	mlog_init(nullptr, logfile, LV_WARN);
	oxcical_converter cvt;
	cvt.alloc = t_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.log_id = "u@d.at";
	std::vector<std::unique_ptr<message_content, mc_delete>> vec;
	std::string errstr;
	auto err = cvt.ical_to_mapi_multi(ic, vec, errstr);
	mlog_init(nullptr, "-", LV_NOTICE);

	std::string log;
	auto fp = fopen(logfile, "r");
	if (fp != nullptr) {
		char buf[512];
		size_t rd;
		while ((rd = fread(buf, 1, sizeof(buf), fp)) > 0)
			log.append(buf, rd);
		fclose(fp);
	}
	unlink(logfile);

	assert(err == ecSuccess);
	assert(vec.size() == 1);
	auto start = vec[0]->proplist.get<const uint64_t>(PR_START_DATE);
	assert(start != nullptr);
	/* 2026-08-11T10:30:00Z, i.e. the reading taken verbatim as UTC */
	assert(rop_util_nttime_to_unix(*start) == 1786444200);
	assert(log.find("W-2746") != std::string::npos);
	assert(log.find("u@d.at") != std::string::npos);
	assert(log.find("20260811T103000") != std::string::npos);
	return EXIT_SUCCESS;
}

/**
 * Test a yearly pattern with a period over twelve months. It has its
 * FirstDateTime past 1601. The month comes from it all the same.
 */
static int t_yearly_period()
{
	/* 1601-01, 1601-06, 1602-01, 1602-06, 1604-02-29, 1604-03 */
	static constexpr std::pair<uint32_t, unsigned int> months[] = {
		{0, 1}, {151, 6}, {365, 1}, {516, 6}, {1154, 2}, {1155, 3},
	};
	for (const auto &[days, month] : months) {
		if (ical_firstdatetime_month(days * 1440) == month)
			continue;
		printf("yearly: day %u is not in month %u\n",
			static_cast<unsigned int>(days), month);
		return EXIT_FAILURE;
	}

	/* Every two years on 1 June, from 2028 */
	static constexpr time_t jun28 = 1843430400, jun30 = 1906502400,
		jun32 = 1969660800, jun34 = 2032732800,
		jan28 = 1830297600, jan35 = 2051222400;
	APPOINTMENT_RECUR_PAT apr;
	auto &rp = apr.recur_pat;
	rp.recurfrequency = IDC_RCEV_PAT_ORB_YEARLY;
	rp.patterntype = rptMonth;
	rp.period = 24;
	rp.pts.dayofmonth = 1;
	rp.firstdatetime = 516 * 1440;
	rp.endtype = IDC_RCEV_PAT_ERB_NOEND;
	rp.startdate = rop_util_unix_to_rtime(jun28);
	apr.starttimeoffset = 480;
	apr.endtimeoffset = 540;
	static constexpr time_t h8 = 8 * 3600;
	auto v = fb_starts(apr, jun28 + h8, jan28, jan35);
	if (v != std::vector<time_t>{jun28 + h8, jun30 + h8, jun32 + h8,
	    jun34 + h8}) {
		printf("yearly: %zu occurrences of a two-year series\n", v.size());
		return EXIT_FAILURE;
	}

	/* First Monday of June, every year from 2028 */
	static constexpr time_t mon28 = 1843776000, mon29 = 1875225600,
		mon30 = 1906675200, jan31 = 1924992000;
	rp.patterntype = rptMonthNth;
	rp.period = 12;
	rp.pts.monthnth.weekrecur = 1 << 1;
	rp.pts.monthnth.recurnum = 1;
	rp.firstdatetime = 151 * 1440;
	rp.startdate = rop_util_unix_to_rtime(mon28);
	v = fb_starts(apr, mon28 + h8, jan28, jan31);
	if (v != std::vector<time_t>{mon28 + h8, mon29 + h8, mon30 + h8}) {
		printf("yearly: %zu occurrences of a relative series\n", v.size());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

/* Test that the same month goes into the RRULE of an exported object */
static int t_yearly_export()
{
	char input[] =
		"BEGIN:VCALENDAR\r\n"
		"VERSION:2.0\r\n"
		"PRODID:-//Gromox//utiltest//EN\r\n"
		"BEGIN:VEVENT\r\n"
		"UID:two-year-series\r\n"
		"DTSTAMP:20260909T120000Z\r\n"
		"SUMMARY:every two years\r\n"
		"DTSTART:20280601T080000Z\r\n"
		"DTEND:20280601T090000Z\r\n"
		"RRULE:FREQ=YEARLY;INTERVAL=2;BYMONTHDAY=1;BYMONTH=6\r\n"
		"END:VEVENT\r\n"
		"END:VCALENDAR\r\n";
	ical ic;
	if (!ic.load_from_str(std::string(input)))
		return EXIT_FAILURE;
	oxcical_converter cvt;
	cvt.alloc = t_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.id2user = [](unsigned int, std::string &) -> ec_error_t { return ecNotFound; };
	auto mc = cvt.ical_to_mapi_single(ic);
	if (mc == nullptr) {
		printf("yearly: import failed\n");
		return EXIT_FAILURE;
	}

	/* Move FirstDateTime to 1602-06, as a start in an even year has it */
	const property_name name = {MNID_ID, PSETID_Appointment, PidLidAppointmentRecur};
	PROPID_ARRAY ids;
	if (!ee_get_propids({&name, 1}, &ids) || ids.size() != 1)
		return EXIT_FAILURE;
	auto tag = PROP_TAG(PT_BINARY, ids[0]);
	auto bin = mc->proplist.get<const BINARY>(tag);
	APPOINTMENT_RECUR_PAT apr;
	EXT_PULL ep;
	if (bin == nullptr)
		return EXIT_FAILURE;
	ep.init(bin->pb, bin->cb, t_alloc, EXT_FLAG_UTF16);
	if (ep.g_apptrecpat(&apr) != pack_result::ok ||
	    apr.recur_pat.period != 24) {
		printf("yearly: imported pattern is not a two-year one\n");
		return EXIT_FAILURE;
	}
	apr.recur_pat.firstdatetime = 516 * 1440;
	EXT_PUSH push;
	if (!push.init(nullptr, 0, EXT_FLAG_UTF16) ||
	    push.p_apptrecpat(apr) != pack_result::ok)
		return EXIT_FAILURE;
	BINARY nb;
	nb.cb = push.m_offset;
	nb.pb = push.m_udata;
	if (mc->proplist.set(tag, &nb) != ecSuccess)
		return EXIT_FAILURE;

	ic = {};
	std::string out;
	if (!cvt.mapi_to_ical(*mc, ic) || ic.serialize(out) != ecSuccess) {
		printf("yearly: export failed\n");
		return EXIT_FAILURE;
	}
	if (out.find("INTERVAL=2") == std::string::npos ||
	    out.find("BYMONTH=6") == std::string::npos) {
		printf("yearly: wrong month in %s\n", out.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static ec_error_t essdn_id2user(unsigned int, std::string &out)
{
	out = "sender@example.org";
	return ecSuccess;
}

static int t_essdn()
{
	/*
	 * cvt_username_to_essdn splits the address itself, so a caller hands
	 * over the whole thing. A bare local part selects the public-store
	 * branch instead, and the ESSDN then names no mailbox at all.
	 */
	std::string essdn, back;
	assert(cvt_username_to_essdn("sender@example.org", "example",
	       0x11, 0x22, essdn) == ecSuccess);
	assert(essdn.find("-sender") != essdn.npos);
	assert(cvt_essdn_to_username(essdn.c_str(), "example",
	       essdn_id2user, back) == ecSuccess);
	assert(back == "sender@example.org");
	assert(cvt_username_to_essdn("sender", "example",
	       0x11, 0x22, essdn) == ecSuccess);
	assert(essdn.find("-public.folder.root") != essdn.npos);
	return EXIT_SUCCESS;
}

static int t_res_mvprop()
{
	char x[] = "X", y[] = "Y";
	char *a1[] = {x}, *a2[] = {y}, *a3[] = {x, y};
	STRING_ARRAY s1{1, a1}, s2{1, a2}, s3{2, a3}, s0{0, nullptr};
	RESTRICTION_PROPERTY r{};
	r.relop = RELOP_EQ;
	r.proptag = PROP_TAG(PT_MV_UNICODE, 0x8000);
	r.propval = {PROP_TAG(PT_UNICODE, 0x8000), x};
	assert(r.comparable());
	assert(r.eval(&s1) && !r.eval(&s2) && r.eval(&s3) && !r.eval(&s0));
	r.relop = RELOP_NE;
	assert(!r.eval(&s1) && r.eval(&s2) && !r.eval(&s3) && r.eval(&s0));
	return EXIT_SUCCESS;
}

#define softassert(x) \
	do { \
		if (!(x)) { \
			printf("%s failed\n", #x); \
			if (have_icu) \
				return EXIT_FAILURE; \
		} \
	} while (false)
static int t_utf8_fold()
{
	static constexpr unsigned int both = UTF8FOLD_CASE | UTF8FOLD_NONSPACE;

	softassert(utf8_fold("Ångström", UTF8FOLD_CASE) == "ångström");
	softassert(utf8_fold("Ångström", UTF8FOLD_NONSPACE) == "Angstrom");
	softassert(utf8_fold("ΟΔΥΣΣΕΥΣ", UTF8FOLD_CASE) == "οδυσσευσ");
	softassert(utf8_fold("Ёлка", both) == "елка");
	/* U+212B ANGSTROM SIGN */
	softassert(utf8_fold("\xe2\x84\xab", both) == "a");
	/* U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE */
	softassert(utf8_fold("\xc4\xb0", both) == "i");
	/* Unicode does not decompose a letter with a stroke. */
	softassert(utf8_fold("Łódź", both) == "łodz");
	/* Marks are removed from Latin, Greek and Cyrillic letters only. */
	softassert(utf8_fold("が", both) == "が");
	/* Bytes that are not UTF-8 stay, and so does an overlong form. */
	softassert(utf8_fold("a\xff" "B", UTF8FOLD_CASE) == "a\xff" "b");
	softassert(utf8_fold("\xc1\x81", UTF8FOLD_CASE) == "\xc1\x81");
	/* The characters next to A to Z and a to z have no case. */
	softassert(utf8_fold("@AZ[`az{", UTF8FOLD_CASE) == "@az[`az{");
	softassert(utf8_fold("@AZ[`az{", UTF8FOLD_NONSPACE) == "@AZ[`az{");
	/* ASCII ends at U+007F. */
	softassert(utf8_fold("\x7f\xc2\x80", both) == "\x7f\xc2\x80");

	/*
	 * Text that is the same when folded with one flag must also be the
	 * same when folded with both. Whoever keeps text folded with both
	 * flags, to find candidates for a search that folds with one, relies
	 * on it. It holds for every code point and thus for well-formed text.
	 */
	for (char32_t c = 1; c <= 0x10FFFF; ++c) {
		if (c >= 0xD800 && c <= 0xDFFF)
			continue;
		auto s = uchar_to_utf8(c);
		auto full = utf8_fold(s, both);
		softassert(utf8_fold(utf8_fold(s, UTF8FOLD_CASE), both) == full);
		softassert(utf8_fold(utf8_fold(s, UTF8FOLD_NONSPACE), both) == full);
		softassert(utf8_fold(full, both) == full);
	}
	/*
	 * It does not hold for other text. Here a mark goes away between two
	 * bytes that are not UTF-8, and they form a capital sigma that was not
	 * folded.
	 */
	softassert(utf8_fold("\xce\xcc\x80\xa3", both) == "\xce\xa3");
	/* The Unicode version is part of the number. */
	assert(utf8_fold_version() >> 24 != 0);
	return EXIT_SUCCESS;
}

static bool res_content_eval(const char *hay, const char *needle,
    uint32_t fuzzy)
{
	RESTRICTION_CONTENT rc{};
	rc.fuzzy_level = fuzzy;
	rc.proptag = PR_SUBJECT;
	rc.propval = {PR_SUBJECT, deconst(needle)};
	return rc.eval(hay);
}

static int t_res_content_words()
{
	auto test = res_content_eval;

	assert(test("Quarterly report draft", "rep", FL_SUBSTRING | FL_PREFIX_ON_ANY_WORD));
	assert(test("Quarterly report draft", "REP", FL_SUBSTRING | FL_PREFIX_ON_ANY_WORD | FL_IGNORECASE));
	assert(!test("Quarterly report draft", "REP", FL_SUBSTRING | FL_PREFIX_ON_ANY_WORD));
	assert(!test("Quarterly report draft", "port", FL_SUBSTRING | FL_PREFIX_ON_ANY_WORD));
	assert(test("re:report", "rep", FL_PREFIX_ON_ANY_WORD));
	assert(test("Quarterly", "quart", FL_PREFIX_ON_ANY_WORD | FL_IGNORECASE));

	assert(test("the report draft", "report draft", FL_PHRASE_MATCH));
	assert(!test("the reports draft", "report draft", FL_PHRASE_MATCH));
	assert(!test("the report drafts", "report draft", FL_PHRASE_MATCH));
	assert(test("Report, draft and more", "report", FL_PHRASE_MATCH | FL_IGNORECASE));

	assert(test("unreported report", "report", FL_PHRASE_MATCH));
	/* Quotation marks and a no-break space are not part of a word. */
	softassert(test("the \xc2\xabreport\xc2\xbb", "report", FL_PHRASE_MATCH));
	softassert(test("the\xc2\xa0report", "rep", FL_PREFIX_ON_ANY_WORD));
	softassert(!test("the r\xc3\xa9port", "port", FL_PREFIX_ON_ANY_WORD));
	softassert(!test("report\xc3\xa9", "report", FL_PHRASE_MATCH));
	/* An end of the needle that is not part of a word needs no boundary. */
	assert(test("re:report", "re:", FL_PHRASE_MATCH));
	assert(test("report draft", "report ", FL_PHRASE_MATCH));
	assert(test("c++11", "c++", FL_PHRASE_MATCH));
	assert(test("the report", " report", FL_PREFIX_ON_ANY_WORD));
	assert(test("report(draft)", "(draft", FL_PREFIX_ON_ANY_WORD));
	/* Chinese, Japanese and Thai have no spaces between words. */
	softassert(test("東京都庁舎", "都庁", FL_PREFIX_ON_ANY_WORD));
	softassert(test("東京都庁舎は新宿区にあります", "新宿区", FL_PHRASE_MATCH));
	softassert(test("サーバー2台", "サーバー", FL_PHRASE_MATCH));
	softassert(test("ฉันรักภาษาไทย", "ภาษา", FL_PREFIX_ON_ANY_WORD));
	/* Korean has them. */
	assert(!test("한국어 사전", "국어", FL_PREFIX_ON_ANY_WORD));
	/* A stray byte, '_' and a combining mark are parts of a word. */
	assert(!test("a\xffreport", "report", FL_PREFIX_ON_ANY_WORD));
	assert(!test("my_report", "report", FL_PREFIX_ON_ANY_WORD));
	assert(!test("re\xcc\x81port", "port", FL_PREFIX_ON_ANY_WORD));
	/* The start of the text is a boundary whatever is in front of it. */
	assert(test(&"xreport"[1], "rep", FL_PREFIX_ON_ANY_WORD));

	assert(test("unreported", "report", FL_SUBSTRING));
	assert(!test("unreported", "report", FL_PREFIX));
	return EXIT_SUCCESS;
}

static int t_res_content_unicode()
{
	auto test = res_content_eval;
	auto ci = FL_SUBSTRING | FL_IGNORECASE;
	auto loose = ci | FL_IGNORENONSPACE;
	assert(test("Herr MÜLLER", "müller", ci));
	assert(!test("Herr MÜLLER", "müller", FL_SUBSTRING));
	softassert(!test("Herr Müller", "muller", ci));
	softassert(test("Herr Müller", "muller", loose));
	/* The ü is decomposed here. */
	softassert(test("Herr Mu\xcc\x88ller", "MÜLLER", loose));
	softassert(test("ΟΔΥΣΣΕΥΣ", "οδυσσευς", ci));
	assert(test("Привет", "ПРИВЕТ", ci));
	/* Unicode does not decompose a letter with a stroke. */
	softassert(test("Łódź", "łodz", loose));
	softassert(!test("Łódź", "lodz", loose));
	assert(test("Straße", "STRAẞE", ci));
	assert(!test("Straße", "strasse", loose));
	softassert(test("Café Crème", "cafe", FL_PREFIX | FL_LOOSE));
	softassert(test("Crème brûlée", "BRULEE", FL_PHRASE_MATCH | FL_LOOSE));
	assert(test("ÉTÉ", "été", FL_FULLSTRING | FL_IGNORECASE));
	/* Marks are removed from Latin, Greek and Cyrillic letters only. */
	assert(!test("が", "か", loose));
	return EXIT_SUCCESS;
}

static int t_srchkey_words()
{
	std::string essdn;
	assert(cvt_username_to_essdn("sender@example.org", "example",
	       0x11, 0x22, essdn) == ecSuccess);
	std::string exkey = "EX:" + essdn;
	HX_strupper(exkey.data());
	BINARY lhs;
	lhs.cb = exkey.size() + 1;
	lhs.pc = exkey.data();
	auto test = [&](const char *needle, uint32_t fuzzy, proptag_t tag = PR_SENDER_SEARCH_KEY) {
		BINARY rhs;
		rhs.cb = strlen(needle);
		rhs.pc = deconst(needle);
		RESTRICTION_CONTENT rc{};
		rc.fuzzy_level = fuzzy;
		rc.proptag = tag;
		rc.propval = {tag, &rhs};
		return rcont_srchkey_eval(rc, &lhs, "example", essdn_id2user);
	};
	assert(test("@EXAMPLE.ORG", FL_SUBSTRING));
	assert(test("@example.org", FL_SUBSTRING));
	assert(test("/o=example", FL_SUBSTRING));
	assert(!test("@example.com", FL_SUBSTRING));
	assert(test("SMTP:SENDER@EXAMPLE.ORG", FL_FULLSTRING));
	assert(test("smtp:sen", FL_PREFIX));
	assert(!test("SENDER", FL_PREFIX));
	/* not a search key: bytewise as before */
	assert(!test("@example.org", FL_SUBSTRING, PR_ENTRYID));
	return EXIT_SUCCESS;
}

static int t_array_growth()
{
	/* Append across several capacity doublings and read everything back */
	tpropval_array_ptr pa(tpropval_array_init());
	assert(pa != nullptr);
	for (uint32_t i = 1; i <= 1500; ++i) {
		assert(pa->set(PROP_TAG(PT_LONG, 0x1000 + i), &i) == ecSuccess);
		assert(pa->count == i);
	}
	for (uint32_t i = 1; i <= 1500; ++i) {
		auto v = pa->get<const uint32_t>(PROP_TAG(PT_LONG, 0x1000 + i));
		assert(v != nullptr && *v == i);
	}
	pa->erase(PROP_TAG(PT_LONG, 0x1001));
	tpropval_array_ptr pd(pa->dup());
	assert(pd != nullptr && pd->count == 1499);

	/* Deserialized arrays must take appends */
	EXT_PUSH ep;
	assert(ep.init(nullptr, 0, 0));
	assert(ep.p_tpropval_a({pa->ppropval, pa->count}) == pack_result::ok);
	EXT_PULL ex;
	ex.init(ep.m_udata, ep.m_offset, malloc, 0);
	TPROPVAL_ARRAY da{};
	assert(ex.g_tpropval_a(&da) == pack_result::ok && da.count == 1499);
	for (uint32_t i = 1; i <= 2000; ++i) {
		uint32_t v = ~i;
		assert(da.set(PROP_TAG(PT_LONG, 0x4000 + i), &v) == ecSuccess);
	}
	assert(da.count == 3499);
	assert(*da.get<const uint32_t>(PROP_TAG(PT_LONG, 0x1002)) == 2);
	assert(*da.get<const uint32_t>(PROP_TAG(PT_LONG, 0x4000 + 2000)) == ~2000U);
	tpropval_array_free_internal(&da);

	tarray_set_ptr ts(tarray_set_init());
	assert(ts != nullptr);
	for (uint32_t i = 0; i < 3000; ++i) {
		auto row = ts->emplace();
		assert(row != nullptr && row->set(PR_ROWID, &i) == ecSuccess);
	}
	assert(ts->count == 3000);
	for (uint32_t i = 0; i < 3000; ++i) {
		auto v = ts->pparray[i]->get<const uint32_t>(PR_ROWID);
		assert(v != nullptr && *v == i);
	}
	assert(ep.init(nullptr, 0, 0));
	assert(ep.p_tarray_set(*ts) == pack_result::ok);
	ex.init(ep.m_udata, ep.m_offset, malloc, 0);
	TARRAY_SET ds{};
	assert(ex.g_tarray_set(&ds) == pack_result::ok && ds.count == 3000);
	for (uint32_t i = 0; i < 500; ++i) {
		tpropval_array_ptr row(tpropval_array_init());
		assert(row != nullptr && ds.append_move(std::move(row)) == ecSuccess);
	}
	assert(ds.count == 3500);
	assert(*ds.pparray[2999]->get<const uint32_t>(PR_ROWID) == 2999);
	for (size_t i = 0; i < ds.count; ++i)
		tpropval_array_free(ds.pparray[i]);
	free(ds.pparray);

	message_content_ptr mc(message_content_init());
	assert(mc != nullptr);
	mc->set_attachments_internal(attachment_list_init());
	assert(mc->children.pattachments != nullptr);
	for (uint32_t i = 0; i < 70; ++i) {
		attachment_content_ptr ac(attachment_content_init());
		assert(ac != nullptr && ac->proplist.set(PR_ATTACH_NUM, &i) == ecSuccess);
		assert(mc->children.pattachments->append_internal(ac.release()));
	}
	assert(ep.init(nullptr, 0, 0));
	assert(ep.p_msgctnt(*mc) == pack_result::ok);
	ex.init(ep.m_udata, ep.m_offset, malloc, 0);
	MESSAGE_CONTENT dm{};
	assert(ex.g_msgctnt(&dm) == pack_result::ok);
	auto dl = dm.children.pattachments;
	assert(dl != nullptr && dl->count == 70);
	for (uint32_t i = 70; i < 120; ++i) {
		attachment_content_ptr ac(attachment_content_init());
		assert(ac != nullptr && ac->proplist.set(PR_ATTACH_NUM, &i) == ecSuccess);
		assert(dl->append_internal(ac.release()));
	}
	assert(dl->count == 120);
	assert(*dl->pplist[69]->proplist.get<const uint32_t>(PR_ATTACH_NUM) == 69);
	message_content_free_internal(&dm);

	/* idset serialization grows its buffer beyond the initial 4K */
	idset s(idset::type::id_loose);
	for (uint64_t i = 1; i <= 30000; ++i)
		assert(s.append_range(1, 20 * i, 20 * i));
	binary_ptr bin(s.serialize());
	assert(bin != nullptr && bin->cb > 8192);
	idset d(idset::type::id_packed);
	assert(d.deserialize(*bin));
	assert(d.get_repl_list().size() == 1);
	assert(d.get_repl_list().front().range_list.size() == 30000);
	return EXIT_SUCCESS;
}

static int t_stream_skip()
{
	/* Skip and peek past the first block, see http request bodies over 64 KiB */
	STREAM st;
	std::string data(4 * STREAM_BLOCK_SIZE + 100, '\0');
	for (size_t i = 0; i < data.size(); ++i)
		data[i] = 'a' + i % 23;
	assert(st.write(data.data(), data.size()) == STREAM_WRITE_OK);
	size_t pos = 0;
	for (unsigned int skip : {68885U, 1U, STREAM_BLOCK_SIZE - 1U, STREAM_BLOCK_SIZE + 0U}) {
		assert(st.fwd_read_ptr(skip) == skip);
		pos += skip;
		unsigned int len = 1;
		auto p = static_cast<const char *>(st.get_read_buf(&len));
		assert(p != nullptr && len == 1 && *p == data[pos]);
		++pos;
		char peek[8];
		assert(st.peek_buffer(peek, sizeof(peek)) == sizeof(peek));
		assert(memcmp(peek, &data[pos], sizeof(peek)) == 0);
	}
	assert(st.fwd_read_ptr(UINT_MAX) == data.size() - pos);
	unsigned int len = 1;
	assert(st.get_read_buf(&len) == nullptr);
	return EXIT_SUCCESS;
}

static int t_rfc822_years()
{
	/* RFC 5322 4.3 obsolete years */
	static constexpr struct {
		const char *in;
		time_t out;
	} cases[] = {
		{"Thu, 12 Dec 2024 23:40:02 +0100", 1734043202},
		{"12 Dec 24 23:40:02 +0100", 1734043202},
		{"Thu, 12 Dec 124 23:40:02 +0100", 1734043202},
		{"12 Dec 99 23:40:02 +0100", 945038402},
		{"1 Jan 49 00:00:00 +0000", static_cast<time_t>(2493072000)},
		{"1 Jan 50 00:00:00 +0000", -631152000},
	};
	for (const auto &c : cases) {
		time_t t = 0;
		assert(parse_rfc822_timestamp(c.in, &t));
		if (t != c.out) {
			fprintf(stderr, "%s: got %lld, expected %lld\n", c.in,
			        static_cast<long long>(t), static_cast<long long>(c.out));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}


static int t_legacy_recur_3007()
{
    /* Historical recurrence pattern, without reserved block lengths. */
    uint8_t data[80] = {
        0x04, 0x30, 0x04, 0x30, 0x0b, 0x20, 0x01, 0x00,
        0x00, 0x00, 0x80, 0x70, 0x00, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x23, 0x20, 0x00, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x90,
        0x9d, 0x0c, 0xdf, 0x80, 0xe9, 0x5a, 0x06, 0x30,
        0x00, 0x00, 0x07, 0x30, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xa0, 0x05, 0x00, 0x00, 0x00, 0x00,
    };

    auto parse = [&](uint32_t len, bool expected) {
        APPOINTMENT_RECUR_PAT apr{};
        EXT_PULL ep;
        ep.init(data, len, t_alloc, EXT_FLAG_UTF16);
        bool ok = ep.g_apptrecpat(&apr) == pack_result::ok;

        if (ok != expected) {
            fprintf(stderr,
                "legacy recur: unexpected result at length %u\n",
                len);
            return false;
        }

        if (ok && (apr.recur_pat.period != 3 ||
                   apr.starttimeoffset != 0 ||
                   apr.endtimeoffset != 1440 ||
                   !apr.pexceptioninfo.empty())) {
            fprintf(stderr, "legacy recur: incorrect decoded data\n");
            return false;
        }

        return true;
    };

    /* Legacy format: accept only the narrow compatibility case. */
    if (!parse(72, true) || !parse(71, false) ||
        !parse(76, false) || !parse(80, true))
        return EXIT_FAILURE;

    /* Modern formats still require the reserved lengths. */
    for (uint8_t version : {0x08, 0x09}) {
        data[58] = version;
        if (!parse(72, false) || !parse(80, true))
            return EXIT_FAILURE;
    }

    /* A legacy pattern with missing exception data must fail. */
    data[58] = 0x07;
    data[70] = 0x01;

    if (!parse(72, false))
        return EXIT_FAILURE;

    return EXIT_SUCCESS;
}

static int runner()
{
	if (t_cookie_jar() != 0)
		return EXIT_FAILURE;
	if (t_utf7() != 0)
		return EXIT_FAILURE;
	char buf[2];
	randstring(buf + 2, 0, "A");
	randstring(buf, 1, "");

	using fpt = decltype(&t_interval);
	static constexpr fpt fct[] = {
		t_extpp, t_rcpt_stream, t_convert, t_emailaddr, t_mimefield, t_base64, t_base64url,
		t_interval, t_id1, t_id2, t_id3, t_id4, t_id5, t_id6,
		t_id7, t_id8, t_id9, t_seq,
		t_cmp_binary, t_cmp_guid, t_cmp_svreid, t_cmp_icaltime,
		t_wildcard, t_utf8_prefix, t_eidcvt, t_cvidx, t_fwd_notif_rcpt, t_bin2cstr, t_log_escape,
		t_string, t_midstr, t_unfold, t_time, t_tzdef, t_ca_provincial_tz, t_floating_dt, t_essdn, t_fb_recur,
		t_fb_merged, t_yearly_period, t_yearly_export,
		t_legacy_recur_3007,
		t_utf8_fold, t_res_content_words, t_res_content_unicode,
		t_res_mvprop, t_srchkey_words, t_array_growth, t_rfc822_years, t_stream_skip,
	};
	for (auto f : fct) {
		auto ret = f();
		if (ret != EXIT_SUCCESS)
			return ret;
	}
	t_respool();
	return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
	umask(077);
	static_assert(sizeof(cpu_to_le16(0)) == sizeof(uint16_t));
	static_assert(sizeof(cpu_to_le32(0)) == sizeof(uint32_t));
	static_assert(sizeof(cpu_to_le64(0)) == sizeof(uint64_t));
	static_assert(sizeof(cpu_to_be16(0)) == sizeof(uint16_t));
	static_assert(sizeof(cpu_to_be32(0)) == sizeof(uint32_t));
	static_assert(sizeof(cpu_to_be64(0)) == sizeof(uint64_t));
	static_assert(sizeof(le16_to_cpu(0)) == sizeof(uint16_t));
	static_assert(sizeof(le32_to_cpu(0)) == sizeof(uint32_t));
	static_assert(sizeof(le64_to_cpu(0)) == sizeof(uint64_t));
	static_assert(sizeof(be16_to_cpu(0)) == sizeof(uint16_t));
	static_assert(sizeof(be32_to_cpu(0)) == sizeof(uint32_t));
	static_assert(sizeof(be64_to_cpu(0)) == sizeof(uint64_t));
	setup_utf8_locale();
	have_icu = icu_available();
	auto ret = runner();
	if (ret != EXIT_SUCCESS)
		printf("FAILED\n");
	return ret;
}
