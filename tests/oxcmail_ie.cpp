// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2024–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <deque>
#include <string>
#include <utility>
#include <libHX/string.h>
#include <vmime/contentTypeField.hpp>
#include <vmime/mailboxList.hpp>
#include <vmime/messageIdSequence.hpp>
#include <vmime/relay.hpp>
#include <vmime/utility/outputStreamStringAdapter.hpp>
#include <gromox/element_data.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/ical.hpp>
#include <gromox/mail_func.hpp>
#include <gromox/mjson.hpp>
#include <gromox/oxcmail.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>
#include <gromox/vcard.hpp>
#include "../tools/staticnpmap.cpp"
#undef assert
#define assert(x) do { if (!(x)) { printf("%s failed\n", #x); return EXIT_FAILURE; } } while (false)

namespace {
struct ie_name_entry {
	uint16_t proptag;
	PROPERTY_NAME pn;
};
}

using namespace gromox;
using namespace gi_dump;
using mptr = std::unique_ptr<message_content, mc_delete>;

static alloc_context g_alloc_mgr;

static void *g_alloc(size_t z) { return g_alloc_mgr.alloc(z); }

static constexpr char appl_header[] =
	"Content-Type: multipart/alternative;\r\n"
	"	boundary=\"Apple-Mail=_DB070322-3ADF-45C2-BA0A-580CF7CD6ACA\"\r\n"
	"Mime-Version: 1.0 (Mac OS X Mail 16.0 (3696.120.41.1.8))\r\n"
	"X-Mailer: Apple Mail (2.3696.120.41.1.8)\r\n"
	"\r\n"
	"\r\n";
static constexpr char appl_plain[] =
	"--Apple-Mail=_DB070322-3ADF-45C2-BA0A-580CF7CD6ACA\r\n"
	"Content-Type: text/plain\r\n"
	"\r\n"
	"ZplainZ\r\n";
static constexpr char appl_mixed[] =
	"--Apple-Mail=_DB070322-3ADF-45C2-BA0A-580CF7CD6ACA\r\n"
	"Content-Type: multipart/mixed;\r\n"
	"	boundary=\"Apple-Mail=_1D3088EC-33DB-413D-B7F8-D50FC6A5658E\"\r\n"
	"\r\n"
	"\r\n";
static constexpr char appl_html1[] =
	"--Apple-Mail=_1D3088EC-33DB-413D-B7F8-D50FC6A5658E\r\n"
	"Content-Type: text/html;\r\n"
	"\r\n"
	"Zhtml1Z\r\n";
static constexpr char appl_zip[] =
	"--Apple-Mail=_1D3088EC-33DB-413D-B7F8-D50FC6A5658E\r\n"
	"Content-Disposition: attachment; filename=text.txt.zip\r\n"
	"Content-Type: application/zip; x-unix-mode=0644; name=\"text.txt.zip\"\r\n"
	"\r\n"
	"PKCD\r\n";
static constexpr char appl_png[] =
	"--Apple-Mail=_1D3088EC-33DB-413D-B7F8-D50FC6A5658E\r\n"
	"Content-Disposition: inline\r\n"
	"Content-Type: image/png\r\n"
	"\r\n"
	"iPNG\r\n";
static constexpr char appl_html2[] =
	"--Apple-Mail=_1D3088EC-33DB-413D-B7F8-D50FC6A5658E\r\n"
	"Content-Type: text/html\r\n"
	"\r\n"
	"Zhtml2Z\r\n";
static constexpr char appl_mixed_footer[] =
	"--Apple-Mail=_1D3088EC-33DB-413D-B7F8-D50FC6A5658E--\r\n"
	"\r\n";
static constexpr char appl_alt_footer[] =
	"--Apple-Mail=_DB070322-3ADF-45C2-BA0A-580CF7CD6ACA--\r\n";
static char data_4[] =
	"Content-Type: multipart/alternative; boundary=\"0\"\r\n"
	"MIME-Version: 1.0\r\n"
	"\r\n"
	"--0\r\n"
	"Content-Type: multipart/mixed; boundary=\"1\";\r\n"
	"\r\n"
	"--1\r\n"
	"Content-Type: text/plain\r\n"
	"\r\n"
	"Zplain1Z\r\n"
	"--1\r\n"
	"Content-Type: image/png\r\n"
	"\r\n"
	"///1\r\n"
	"--1--\r\n"
	"--0\r\n"
	"Content-Type: multipart/mixed; boundary=\"1\";\r\n"
	"\r\n"
	"--1\r\n"
	"Content-Type: text/plain\r\n"
	"\r\n"
	"Zplain2Z\r\n"
	"--1\r\n"
	"Content-Type: image/png\r\n"
	"\r\n"
	"///2\r\n"
	"--1--\r\n"
	"--0\r\n"
	"Content-Type: multipart/mixed; boundary=\"1\";\r\n"
	"\r\n"
	"--1\r\n"
	"Content-Type: text/html\r\n"
	"\r\n"
	"Zhtml3Z\r\n"
	"--1\r\n"
	"Content-Type: text/html\r\n"
	"Content-Disposition: attachment\r\n"
	"\r\n"
	"dontjoin\r\n"
	"--1\r\n"
	"Content-Type: image/png\r\n"
	"\r\n"
	"///3\r\n"
	"--1--\r\n"
	"--0--\r\n";
static char data_5[] =
	"Content-Type: multipart/related; boundary=\"0\"\r\n"
	"\r\n"
	"--0\r\n"
	"Content-Type: multipart/alternative; boundary=\"--=1\"\r\n"
	"\r\n"
	"----=1\r\n"
	"Content-Transfer-Encoding: quoted-printable\r\n"
	"Content-Type: text/plain; charset=\"iso-8859-1\"\r\n"
	"\r\n"
	"ZplainZ\r\n"
	"----=1\r\n"
	"Content-Transfer-Encoding: quoted-printable\r\n"
	"Content-Type: text/html; charset=\"iso-8859-1\"\r\n"
	"\r\n"
	"ZhtmlZ=E4\r\n"
	"----=1--\r\n"
	"--0\r\n"
	"Content-Disposition: inline\r\n"
	"Content-ID: <image001.png@01DB05E8.3DF68800>\r\n"
	"Content-Transfer-Encoding: base64\r\n"
	"Content-Type: image/png\r\n"
	"\r\n"
	"///1\r\n"
	"--0\r\n"
	"Content-Disposition: inline\r\n"
	"Content-ID: <image002.png@01DB05E8.3DF68800>\r\n"
	"Content-Transfer-Encoding: base64\r\n"
	"Content-Type: image/png\r\n"
	"\r\n"
	"///2\r\n"
	"--0--\r\n";

static bool ie_get_propids(const ie_name_entry *map, size_t mapsize,
    const PROPNAME_ARRAY *pna, PROPID_ARRAY *idp)
{
	auto &id = *idp;
	id.resize(pna->size());
	for (size_t i = 0; i < pna->size(); ++i) {
		auto row = std::find_if(&map[0], &map[mapsize],
		           [&](const ie_name_entry &r) -> bool { return r.pn == (*pna)[i]; });
		id[i] = row != &map[mapsize] ? row->proptag : 0;
	}
	return TRUE;
}

static int excess_attachment()
{
	static char data[] = "Content-Type: message/rfc822\n";
	MAIL m;
	assert(m.refonly_parse(data, strlen(data)));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	assert(atl->count == 1);
	auto atx = atl->pplist[0];
	assert(atx != nullptr);
	assert(atx->pembedded != nullptr);
	atl = atx->pembedded->children.pattachments;
	assert(atl == nullptr || atl->count == 0);
	return 0;
}

static int nested_boundary_prefix()
{
	/* GXL-714 */
	static char data[] =
		"Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n"
		"--B\r\nContent-Type: multipart/alternative; boundary=\"B-1\"\r\n\r\n"
		"--B-1\r\nContent-Type: text/plain\r\n\r\nplain\r\n"
		"--B-1\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n"
		"--B-1--\r\n"
		"--B\r\nContent-Type: application/octet-stream\r\n"
		"Content-Disposition: attachment; filename=\"a.bin\"\r\n\r\nx\r\n"
		"--B--\r\n";
	MAIL m;
	assert(m.refonly_parse(data, strlen(data)));
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr && atl->count == 1);
	return EXIT_SUCCESS;
}

static int select_parts_1()
{
	/*
	 * Apple's generation of mails is just messed up. Non-inline
	 * attachments are _not_ an alternative to a text part. It also splits
	 * the HTML body into multiple parts.
	 */
	fprintf(stderr, "== T1\n");
	auto data = std::string(appl_header) + appl_plain + appl_mixed +
	            appl_html1 + appl_zip + appl_html2 +
	            appl_mixed_footer + appl_alt_footer;
	MAIL m;
	assert(m.refonly_parse(data.data(), data.size()));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	if (atl->count != 1)
		gi_print(0, *mc);
	assert(atl->count == 1);
	auto v = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "application/zip") == 0);
	v = atl->pplist[0]->proplist.get<char>(PR_ATTACH_LONG_FILENAME);
	assert(v != nullptr && strcasecmp(v, "text.txt.zip") == 0);
	v = mc->proplist.get<const char>(PR_BODY);
	assert(v != nullptr && strcmp(v, "ZplainZ") == 0);
	auto bin = mc->proplist.get<BINARY>(PR_HTML);
	if (bin != nullptr)
		assert(HX_memmem(bin->pv, bin->cb, "Zhtml2Z", 7) != nullptr);
	return 0;
}

/*
 * A raw UTF-8 attachment name (RFC 6532) keeps its characters. Raw bytes
 * that are not UTF-8 are read as windows-1252, like Exchange does.
 */
static int raw_8bit_filename()
{
	static constexpr struct {
		const char *raw, *want;
	} cases[] = {
		{"\xd0\xbe\xd1\x82\xd1\x87\xd1\x91\xd1\x82.pdf",
		 "\xd0\xbe\xd1\x82\xd1\x87\xd1\x91\xd1\x82.pdf"},
		{"\xcf\xd4\xde\xa3\xd4.pdf",
		 "\xc3\x8f\xc3\x94\xc3\x9e\xc2\xa3\xc3\x94.pdf"},
		{"\x81\x8d\x80.pdf", "\xc2\x81\xc2\x8d\xe2\x82\xac.pdf"},
	};
	fprintf(stderr, "=== raw_8bit_filename\n");
	for (const auto &c : cases) {
		auto data = std::string("From: a@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
			"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n"
			"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n"
			"--b\r\nContent-Type: application/pdf; name=\"") + c.raw + "\"\r\n"
			"Content-Disposition: attachment\r\n"
			"Content-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--b--\r\n";
		MAIL m;
		assert(m.refonly_parse(data.data(), data.size()));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		auto mc = cvt.inet_to_mapi(m);
		assert(mc != nullptr);
		auto atl = mc->children.pattachments;
		assert(atl != nullptr && atl->count == 1);
		auto v = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_LONG_FILENAME);
		if (v == nullptr || strcmp(v, c.want) != 0) {
			fprintf(stderr, "PR_ATTACH_LONG_FILENAME: %s\n", znul(v));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int select_parts_1a()
{
	fprintf(stderr, "== T1a\n");
	auto data = std::string(appl_header) + appl_plain + appl_mixed +
	            appl_html1 + appl_png + appl_html2 +
	            appl_mixed_footer + appl_alt_footer;
	MAIL m;
	assert(m.refonly_parse(data.data(), data.size()));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	if (atl->count != 1)
		gi_print(0, *mc);
	assert(atl->count == 1);
	auto v = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "image/png") == 0);
	auto bin = mc->proplist.get<BINARY>(PR_HTML);
	if (bin != nullptr)
		assert(HX_memmem(bin->pv, bin->cb, "cid:", 4) != nullptr);
	return 0;
}

static int select_parts_2()
{
	fprintf(stderr, "== T2\n");
	auto data = std::string(appl_header) + appl_plain + appl_mixed +
	            appl_html1 + appl_zip + appl_mixed_footer + appl_alt_footer;
	MAIL m;
	assert(m.refonly_parse(data.data(), data.size()));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	if (atl->count != 1)
		gi_print(0, *mc);
	assert(atl->count == 1);
	auto v = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "application/zip") == 0);
	v = mc->proplist.get<const char>(PR_BODY);
	assert(v != nullptr && strcmp(v, "ZplainZ") == 0);
	auto bin = mc->proplist.get<BINARY>(PR_HTML);
	if (bin != nullptr)
		assert(HX_memmem(bin->pv, bin->cb, "Zhtml1Z", 7) != nullptr);
	return 0;
}

static int select_parts_3()
{
	fprintf(stderr, "== T3\n");
	/* Exchange V6 and M365 generate weird alternative containers. */
	char data[] =
		"Content-Type: multipart/mixed;\r\n"
		"	boundary=\"_007D\"\r\n"
		"MIME-Version: 1.0\r\n"
		"\r\n"
		"--_007D\r\n"
		"Content-Type: multipart/related;\r\n"
		"	boundary=\"_006D\";\r\n"
		"	type=\"multipart/alternative\"\r\n"
		"\r\n"
		"--_006D\r\n"
		"Content-Type: multipart/alternative;\r\n"
		"	boundary=\"_000D\"\r\n"
		"\r\n"
		"--_000D\r\n"
		"Content-Type: text/plain; charset=\"utf-8\"\r\n"
		"\r\n"
		"ZplainZ\r\n"
		"--_000D\r\n"
		"Content-Type: text/html; charset=\"utf-8\"\r\n"
		"\r\n"
		"Zhtml1Z\r\n"
		"--_000D--\r\n"
		"\r\n"
		"--_006D\r\n"
		"Content-Type: image/png; name=\"image001.png\"\r\n"
		"\r\n"
		"PNG\r\n"
		"--_006D\r\n"
		"Content-Type: image/gif; name=\"image001.gif\"\r\n"
		"\r\n"
		"GIF\r\n"
		"--_006D--\r\n"
		"\r\n"
		"--_007D\r\n"
		"Content-Type: application/pdf; name=\"RE-20249303.pdf\"\r\n"
		"\r\n"
		"PDF\r\n"
		"--_007D--\r\n";

	MAIL m;
	assert(m.refonly_parse(data, std::size(data)));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	if (atl->count != 3)
		gi_print(0, *mc);
	assert(atl->count == 3);
	auto v = atl->pplist[2]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "application/pdf") == 0);
	v = mc->proplist.get<const char>(PR_BODY);
	assert(v != nullptr && strcmp(v, "ZplainZ") == 0);
	auto bin = mc->proplist.get<BINARY>(PR_HTML);
	if (bin != nullptr)
		assert(HX_memmem(bin->pv, bin->cb, "Zhtml1Z", 7) != nullptr);
	return 0;
}

/* Test retention of alternative-discarded attachments */
static int select_parts_4()
{
	fprintf(stderr, "== T4\n");
	MAIL m;
	assert(m.refonly_parse(data_4, std::size(data_4)));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	if (atl->count != 5)
		gi_print(0, *mc);
	assert(atl->count == 5);
	auto v = atl->pplist[1]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "image/png") == 0);
	v = atl->pplist[2]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "image/png") == 0);
	v = atl->pplist[3]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "text/html") == 0);
	v = atl->pplist[4]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "image/png") == 0);
	v = mc->proplist.get<const char>(PR_BODY);
	assert(v != nullptr && strcmp(v, "Zplain2Z") == 0);
	auto bin = mc->proplist.get<const BINARY>(PR_HTML);
	assert(bin != nullptr && HX_memmem(bin->pv, bin->cb, "Zhtml3Z", 7) != nullptr);
	assert(HX_memmem(bin->pv, bin->cb, "dontjoin", 8) == nullptr);
	return 0;
}

/**
 * Ensure high bytes are properly handled by hjoin;
 * Ensure Content-ID angled brackets are stripped when spliced into img src="".
 */
static int select_parts_5()
{
	fprintf(stderr, "== T5\n");
	MAIL m;
	assert(m.refonly_parse(data_5, std::size(data_5)));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr);
	if (atl->count != 2)
		gi_print(0, *mc);
	assert(atl->count == 2);
	auto bin = mc->proplist.get<const BINARY>(PR_HTML);
	assert(bin != nullptr);
	assert(HX_memmem(bin->pv, bin->cb, "ZhtmlZ", 6) != nullptr);
	return 0;
}

static char data_6[] =
	"Content-Type: multipart/mixed; boundary=\"0\"\r\n"
	"MIME-Version: 1.0\r\n"
	"\r\n"
	"--0\r\n"
	"Content-Type: application/pdf; name=\"a.pdf\"\r\n"
	"Content-Disposition: attachment; filename=\"a.pdf\"\r\n"
	"\r\n"
	"PDF\r\n"
	"--0\r\n"
	"Content-Type: multipart/alternative; boundary=\"1\"\r\n"
	"\r\n"
	"--1\r\n"
	"Content-Type: text/plain; charset=\"utf-8\"\r\n"
	"\r\n"
	"ZplainZ\r\n"
	"--1\r\n"
	"Content-Type: text/html; charset=\"utf-8\"\r\n"
	"\r\n"
	"Zhtml1Z\r\n"
	"--1--\r\n"
	"--0--\r\n";
static char data_7[] =
	"Content-Type: multipart/mixed; boundary=\"0\"\r\n"
	"MIME-Version: 1.0\r\n"
	"\r\n"
	"--0\r\n"
	"Content-Type: application/pdf; name=\"a.pdf\"\r\n"
	"Content-Disposition: attachment; filename=\"a.pdf\"\r\n"
	"\r\n"
	"PDF\r\n"
	"--0\r\n"
	"Content-Type: text/html; charset=\"utf-8\"\r\n"
	"\r\n"
	"Zhtml1Z\r\n"
	"--0--\r\n";

/**
 * The HTML body may be preceded by other parts. Ensure it is still used as
 * the body.
 */
static int select_parts_6()
{
	fprintf(stderr, "== T6\n");
	MAIL m;
	assert(m.refonly_parse(data_6, std::size(data_6)));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	if (atl == nullptr || atl->count != 1)
		gi_print(0, *mc);
	assert(atl != nullptr && atl->count == 1);
	auto v = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "application/pdf") == 0);
	v = mc->proplist.get<const char>(PR_BODY);
	assert(v != nullptr && strcmp(v, "ZplainZ") == 0);
	auto bin = mc->proplist.get<const BINARY>(PR_HTML);
	assert(bin != nullptr);
	assert(HX_memmem(bin->pv, bin->cb, "Zhtml1Z", 7) != nullptr);
	return 0;
}

/* Same as _6, but without any text/plain alternative to fall back to. */
static int select_parts_7()
{
	fprintf(stderr, "== T7\n");
	MAIL m;
	assert(m.refonly_parse(data_7, std::size(data_7)));

	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	if (atl == nullptr || atl->count != 1)
		gi_print(0, *mc);
	assert(atl != nullptr && atl->count == 1);
	auto v = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(v != nullptr && strcasecmp(v, "application/pdf") == 0);
	auto bin = mc->proplist.get<const BINARY>(PR_HTML);
	assert(bin != nullptr);
	assert(HX_memmem(bin->pv, bin->cb, "Zhtml1Z", 7) != nullptr);
	return 0;
}

static int ical_meeting_attendees()
{
	static constexpr char data[] =
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\n"
		"UID:mtg\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:meeting\r\n"
		"ORGANIZER;CN=Org:mailto:org@example.org\r\n"
		"ATTENDEE;CN=Org;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:org@example.org\r\n"
		"ATTENDEE;CN=Two;PARTSTAT=TENTATIVE;ROLE=REQ-PARTICIPANT:mailto:two@example.org\r\n"
		"ATTENDEE;CN=Three;PARTSTAT=NEEDS-ACTION;ROLE=OPT-PARTICIPANT:mailto:three@example.org\r\n"
		"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
	static constexpr char plain[] =
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\n"
		"UID:plain\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:plain\r\n"
		"ATTENDEE:mailto:two@example.org\r\n"
		"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
	fprintf(stderr, "=== ical_meeting_attendees\n");
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.username_to_entryid = [](const char *, const char *, BINARY *bin, enum display_type *dt) -> BOOL {
		bin->cb = 0;
		if (dt != nullptr)
			*dt = DT_MAILUSER;
		return TRUE;
	};
	std::string str = data;
	ical ic;
	assert(ic.load_from_str(std::move(str)));
	auto msg = cvt.ical_to_mapi_single(ic);
	assert(msg != nullptr);
	auto rcpts = msg->children.prcpts;
	/* organizer once, plus two attendees */
	if (rcpts == nullptr || rcpts->count != 3) {
		fprintf(stderr, "%u recipients\n", rcpts != nullptr ? rcpts->count : 0);
		return EXIT_FAILURE;
	}
	ical icalout;
	assert(cvt.mapi_to_ical(*msg, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	for (size_t pos; (pos = icstr.find("\r\n ")) != icstr.npos; )
		icstr.erase(pos, 3);
	if (icstr.find("ORGANIZER;CN=Org:MAILTO:org@example.org") == icstr.npos ||
	    icstr.find("PARTSTAT=TENTATIVE;RSVP=TRUE;CN=Two:MAILTO:two@example.org") == icstr.npos ||
	    icstr.find("ROLE=OPT-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=Three") == icstr.npos ||
	    icstr.find("MAILTO:org@example.org", icstr.find("ATTENDEE")) != icstr.npos) {
		fprintf(stderr, "%s", icstr.c_str());
		return EXIT_FAILURE;
	}

	/* no organizer: not a meeting, nothing changes */
	str = plain;
	ical ic2;
	assert(ic2.load_from_str(std::move(str)));
	msg = cvt.ical_to_mapi_single(ic2);
	assert(msg != nullptr);
	if (msg->children.prcpts != nullptr && msg->children.prcpts->count != 0)
		return EXIT_FAILURE;
	return EXIT_SUCCESS;
}

static int ical_export_1()
{
	/*
	 * DESK-2104: Old Zarafa imports (which lack some TZ fields) shifted by
	 * one day in some MUA, attributed to DTSTART not containing any TZID
	 * but just UTC.
	 */
	const ie_name_entry ie_map[] = {
		{0x809d, {MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole}},
		{0x809e, {MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole}},
		{0x80b8, {MNID_ID, PSETID_Appointment, PidLidTimeZoneStruct}},
		{0x80b9, {MNID_ID, PSETID_Appointment, PidLidTimeZoneDescription}},
	};
	auto get_propids = [&](const PROPNAME_ARRAY *a, PROPID_ARRAY *i) {
		return ie_get_propids(ie_map, std::size(ie_map), a, i);
	};
	static constexpr uint64_t v_time = 0x1dabd02f773da00;
	const BINARY bin_48{48, {deconst("\304\377\377\377\0\0\0\0\304\377\377\377\0\0\0\0\n\0\0\0\5\0\3\0\0\0\0\0\0\0\0\0\0\0\3\0\0\0\5\0\2\0\0\0\0\0\0\0")}};
	const TAGGED_PROPVAL props[] = {
		{PR_MESSAGE_CLASS, deconst("IPM.Appointment")},
		{PR_START_DATE, deconst(&v_time)},
		{PR_END_DATE, deconst(&v_time)},
		{0x809d0040, deconst(&v_time)},
		{0x809e0040, deconst(&v_time)},
		{0x80b80102, deconst(&bin_48)},
		{0x80b9001f, deconst("Europe/Vienna")},
	};
	const MESSAGE_CONTENT msgctnt = {{std::size(props), deconst(props)}};
	ical icalout;
	fprintf(stderr, "=== ical_export_1\n");
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = malloc;
	cvt.get_propids = get_propids;
	if (!cvt.mapi_to_ical(msgctnt, icalout)) {
		fprintf(stderr, "oxcical_export failed\n");
		return EXIT_FAILURE;
	}
	std::string icstr;
	if (icalout.serialize(icstr) != ecSuccess) {
		fprintf(stderr, "ical_serialize failed\n");
		return EXIT_FAILURE;
	}
	constexpr char needle[] = "DTSTART;TZID=Europe/Vienna:20240612T215900";
	auto ptr = strstr(icstr.c_str(), needle);
	if (ptr == nullptr) {
		printf("%s\n", icstr.c_str());
		fprintf(stderr, "FAILED. Substrings Europe/215900 not found.\n");
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int ical_export_2()
{
	/* GXF-1819 */
	const ie_name_entry ie_map[] = {
		{0x809d, {MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole}},
		{0x809e, {MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole}},
		{0x80a5, {MNID_ID, PSETID_Appointment, PidLidAppointmentSubType}},
		{0x80d2, {MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionStartDisplay}},
		{0x80d3, {MNID_ID, PSETID_Appointment, PidLidAppointmentTimeZoneDefinitionEndDisplay}},
	};
	auto get_propids = [&](const PROPNAME_ARRAY *a, PROPID_ARRAY *i) {
		return ie_get_propids(ie_map, std::size(ie_map), a, i);
	};
	static constexpr uint64_t v_start = 0x1db0f96441fb000, v_end = 0x1db105f6e897000;
	static const BINARY v_122 = {122, {deconst("\x02\x01\x34\x00\x02\x00\x17\x00\x57\x00\x2e\x00\x20\x00\x45\x00\x75\x00\x72\x00\x6f\x00\x70\x00\x65\x00\x20\x00\x53\x00\x74\x00\x61\x00\x6e\x00\x64\x00\x61\x00\x72\x00\x64\x00\x20\x00\x54\x00\x69\x00\x6d\x00\x65\x00\x01\x00\x02\x01\x3e\x00\x02\x00\x41\x06\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\xc4\xff\xff\xff\x00\x00\x00\x00\xc4\xff\xff\xff\x00\x00\x0a\x00\x00\x00\x05\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x05\x00\x02\x00\x00\x00\x00\x00\x00\x00")}};
	const TAGGED_PROPVAL props[] = {
		{PR_MESSAGE_CLASS, deconst("IPM.Appointment")},
		{0x809d0040, deconst(&v_start)},
		{0x809e0040, deconst(&v_end)},
		{0x80a5000b, deconst(&byte_value_one)},
		{0x80d20102, deconst(&v_122)},
		{0x80d30102, deconst(&v_122)},
	};
	fprintf(stderr, "=== ical_export_2\n");
	const MESSAGE_CONTENT msgctnt = {{std::size(props), deconst(props)}};
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = malloc;
	cvt.get_propids = get_propids;
	ical icalout;
	if (!cvt.mapi_to_ical(msgctnt, icalout)) {
		fprintf(stderr, "oxcical_export failed\n");
		return EXIT_FAILURE;
	}
	std::string icstr;
	if (icalout.serialize(icstr) != ecSuccess) {
		fprintf(stderr, "ical_serialize failed\n");
		return EXIT_FAILURE;
	}
	if (strstr(icstr.c_str(), "DTSTART;VALUE=DATE:20240926") == nullptr ||
	    strstr(icstr.c_str(), "DTEND;VALUE=DATE:20240927") == nullptr) {
		printf("%s\n", icstr.c_str());
		fprintf(stderr, "FAILED. Substrings DTSTART/20240926 and DTEND/20240927 not found.\n");
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static std::unique_ptr<message_content, mc_delete> ical_load(std::string &&str)
{
	ical ic;
	if (!ic.load_from_str(std::move(str)))
		return nullptr;
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	return cvt.ical_to_mapi_single(ic);
}

static bool ical_recur(const message_content &msg, APPOINTMENT_RECUR_PAT &apr)
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentRecur},
	};
	PROPNAME_ARRAY na = {1, deconst(namelist)};
	PROPID_ARRAY pids;
	if (!ee_get_propids(&na, &pids))
		return false;
	auto bin = msg.proplist.get<const BINARY>(PROP_TAG(PT_BINARY, pids[0]));
	if (bin == nullptr)
		return false;
	EXT_PULL ep;
	ep.init(bin->pb, bin->cb, g_alloc, EXT_FLAG_UTF16);
	return ep.g_apptrecpat(&apr) == pack_result::ok;
}

static int ical_exception_roundtrip()
{
	static constexpr char data[] =
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
		"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
		"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
		"DTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
		"BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
		"DTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
		"END:VTIMEZONE\r\n"
		"BEGIN:VEVENT\r\nUID:exc-rt\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:daily\r\n"
		"RRULE:FREQ=DAILY;COUNT=5\r\nEXDATE;TZID=Europe/Berlin:20261021T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261020T100000\r\nDTEND;TZID=Europe/Berlin:20261020T110000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-rt\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:moved\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261022T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261022T140000\r\nDTEND;TZID=Europe/Berlin:20261022T150000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	fprintf(stderr, "=== ical_exception_roundtrip\n");
	auto msg1 = ical_load(data);
	assert(msg1 != nullptr);
	APPOINTMENT_RECUR_PAT apr1{};
	assert(ical_recur(*msg1, apr1));
	assert(apr1.pexceptioninfo.size() == 1);

	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	ical icalout;
	assert(cvt.mapi_to_ical(*msg1, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	/* only the real deletion, given in local time; the moved one is a VEVENT */
	if (icstr.find("EXDATE;TZID=Europe/Berlin:20261021T100000\r\n") == std::string::npos ||
	    icstr.find("EXDATE;TZID=Europe/Berlin:\r\n") != std::string::npos ||
	    icstr.find("RDATE") != std::string::npos ||
	    icstr.find("RECURRENCE-ID;TZID=Europe/Berlin:20261022T100000\r\n") == std::string::npos ||
	    icstr.find("DTSTART;TZID=Europe/Berlin:20261022T140000\r\n") == std::string::npos) {
		fprintf(stderr, "%s", icstr.c_str());
		return EXIT_FAILURE;
	}

	/* the local time of the exception must survive */
	auto msg2 = ical_load(std::move(icstr));
	assert(msg2 != nullptr);
	APPOINTMENT_RECUR_PAT apr2{};
	assert(ical_recur(*msg2, apr2));
	assert(apr2.pexceptioninfo.size() == 1);
	if (apr2.pexceptioninfo[0].startdatetime != apr1.pexceptioninfo[0].startdatetime ||
	    apr2.pexceptioninfo[0].enddatetime != apr1.pexceptioninfo[0].enddatetime) {
		fprintf(stderr, "exception moved from %u to %u\n",
		        apr1.pexceptioninfo[0].startdatetime, apr2.pexceptioninfo[0].startdatetime);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static constexpr char ical_berlin[] =
	"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
	"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
	"DTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
	"BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
	"DTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
	"END:VTIMEZONE\r\n";

static size_t count_of(const std::string &hay, const char *needle)
{
	size_t n = 0;
	for (auto p = hay.find(needle); p != hay.npos; p = hay.find(needle, p + 1))
		++n;
	return n;
}

static int ical_exception_inherit()
{
	auto data = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n") +
		ical_berlin +
		"BEGIN:VEVENT\r\nUID:exc-inh\r\nDTSTAMP:20261005T100000Z\r\n"
		"SUMMARY:daily\r\nLOCATION:Room A\r\nRRULE:FREQ=DAILY;COUNT=5\r\n"
		"DTSTART;TZID=Europe/Berlin:20261020T100000\r\nDTEND;TZID=Europe/Berlin:20261020T110000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-inh\r\nDTSTAMP:20261005T100000Z\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261022T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261022T140000\r\nDTEND;TZID=Europe/Berlin:20261022T150000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-inh\r\nDTSTAMP:20261005T100000Z\r\n"
		"SUMMARY:moved\r\nLOCATION:Room B\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261023T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261023T140000\r\nDTEND;TZID=Europe/Berlin:20261023T150000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	fprintf(stderr, "=== ical_exception_inherit\n");
	auto msg = ical_load(std::move(data));
	assert(msg != nullptr);
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	ical icalout;
	assert(cvt.mapi_to_ical(*msg, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	/* the bare override shows the series values, the other keeps its own */
	if (count_of(icstr, "SUMMARY:daily\r\n") != 2 ||
	    count_of(icstr, "LOCATION:Room A\r\n") != 2 ||
	    count_of(icstr, "SUMMARY:moved\r\n") != 1 ||
	    count_of(icstr, "LOCATION:Room B\r\n") != 1) {
		fprintf(stderr, "%s", icstr.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int ical_exception_overrides()
{
	auto data = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n") +
		ical_berlin +
		"BEGIN:VEVENT\r\nUID:exc-ovr\r\nDTSTAMP:20261005T100000Z\r\n"
		"SUMMARY:daily\r\nLOCATION:Room A\r\nRRULE:FREQ=DAILY;COUNT=5\r\n"
		"DTSTART;TZID=Europe/Berlin:20261020T100000\r\nDTEND;TZID=Europe/Berlin:20261020T110000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-ovr\r\nDTSTAMP:20261005T100000Z\r\n"
		"SUMMARY:daily\r\nLOCATION:Room A\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261021T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261021T140000\r\nDTEND;TZID=Europe/Berlin:20261021T150000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-ovr\r\nDTSTAMP:20261005T100000Z\r\n"
		"SUMMARY:\r\nLOCATION:\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261022T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261022T140000\r\nDTEND;TZID=Europe/Berlin:20261022T150000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-ovr\r\nDTSTAMP:20261005T100000Z\r\n"
		"SUMMARY:moved\r\nLOCATION:Room B\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261023T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261023T140000\r\nDTEND;TZID=Europe/Berlin:20261023T150000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	fprintf(stderr, "=== ical_exception_overrides\n");
	auto msg = ical_load(std::move(data));
	assert(msg != nullptr);
	APPOINTMENT_RECUR_PAT apr{};
	assert(ical_recur(*msg, apr));
	assert(apr.pexceptioninfo.size() == 3);
	/*
	 * Measured on Exchange: a SUMMARY equal to the series is inherited,
	 * a LOCATION is an override even when equal, empty values blank.
	 */
	static constexpr struct {
		uint16_t flags;
		const char *subject, *location;
	} want[] = {
		{ARO_LOCATION, "", "Room A"},
		{ARO_SUBJECT | ARO_LOCATION, "", ""},
		{ARO_SUBJECT | ARO_LOCATION, "moved", "Room B"},
	};
	for (size_t i = 0; i < std::size(want); ++i) {
		auto &e = apr.pexceptioninfo[i];
		auto f = e.overrideflags & (ARO_SUBJECT | ARO_LOCATION);
		if (f != want[i].flags || e.subject != want[i].subject ||
		    e.location != want[i].location) {
			fprintf(stderr, "exception %zu: flags %x subject \"%s\" location \"%s\"\n",
			        i, f, e.subject.c_str(), e.location.c_str());
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int ical_exception_origdate()
{
	static constexpr char data[] =
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
		"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
		"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
		"DTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
		"BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
		"DTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
		"END:VTIMEZONE\r\n"
		"BEGIN:VEVENT\r\nUID:exc-od\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:daily\r\n"
		"RRULE:FREQ=DAILY;COUNT=5\r\n"
		"DTSTART;TZID=Europe/Berlin:20261020T003000\r\nDTEND;TZID=Europe/Berlin:20261020T013000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-od\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:moved\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261022T003000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261022T143000\r\nDTEND;TZID=Europe/Berlin:20261022T153000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	fprintf(stderr, "=== ical_exception_origdate\n");
	auto msg = ical_load(data);
	assert(msg != nullptr);
	APPOINTMENT_RECUR_PAT apr{};
	assert(ical_recur(*msg, apr));
	assert(apr.pexceptioninfo.size() == 1);
	/* 2026-10-22 00:30 local, not 2026-10-21 22:30 UTC */
	auto want = rop_util_unix_to_rtime(1792629000);
	if (apr.pexceptioninfo[0].originalstartdate != want ||
	    apr.pextendedexception[0].originalstartdate != want ||
	    !apr.recur_pat.contains_del(want - 30)) {
		fprintf(stderr, "originalstartdate %u, want %u\n",
		        apr.pexceptioninfo[0].originalstartdate, want);
		return EXIT_FAILURE;
	}

	/* an EXDATE for the same day must not swallow the exception */
	std::string d2 = data;
	d2.insert(d2.find("DTSTART;TZID=Europe/Berlin:20261020"),
		"EXDATE;TZID=Europe/Berlin:20261022T003000\r\n");
	msg = ical_load(std::move(d2));
	assert(msg != nullptr);
	apr = {};
	assert(ical_recur(*msg, apr));
	if (apr.pexceptioninfo.size() != 1 ||
	    apr.recur_pat.pdeletedinstancedates.size() != 1) {
		fprintf(stderr, "%zu exceptions, %zu deletions\n",
		        apr.pexceptioninfo.size(),
		        apr.recur_pat.pdeletedinstancedates.size());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

/*
 * An occurrence moved to another day. MS-OXOCAL wants its new day in
 * ModifiedInstanceDates. EWS used to store the original day there, and the
 * export then had an RDATE without EXDATE, which the import rejects.
 */
static int ical_moved_exception_dates()
{
	static constexpr char data[] =
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
		"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
		"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
		"DTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
		"BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
		"DTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
		"END:VTIMEZONE\r\n"
		"BEGIN:VEVENT\r\nUID:exc-moved\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:daily\r\n"
		"RRULE:FREQ=WEEKLY;COUNT=3\r\n"
		"DTSTART;TZID=Europe/Berlin:20261102T100000\r\nDTEND;TZID=Europe/Berlin:20261102T110000\r\n"
		"END:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc-moved\r\nDTSTAMP:20261005T100000Z\r\nSUMMARY:moved\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261109T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261110T140000\r\nDTEND;TZID=Europe/Berlin:20261110T150000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentRecur},
	};
	PROPNAME_ARRAY na = {1, deconst(namelist)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	fprintf(stderr, "=== ical_moved_exception_dates\n");
	for (bool legacy : {false, true}) {
		auto msg1 = ical_load(data);
		assert(msg1 != nullptr);
		APPOINTMENT_RECUR_PAT apr{};
		assert(ical_recur(*msg1, apr));
		assert(apr.pexceptioninfo.size() == 1);
		assert(apr.recur_pat.pmodifiedinstancedates.size() == 1);
		auto &ei = apr.pexceptioninfo[0];
		/* The import stores the day of the new start */
		auto &mod = apr.recur_pat.pmodifiedinstancedates[0];
		if (mod != ei.startdatetime / 1440 * 1440) {
			fprintf(stderr, "modified date %u, expected %u\n",
			        mod, ei.startdatetime / 1440 * 1440);
			return EXIT_FAILURE;
		}
		if (legacy)
			mod = ei.originalstartdate / 1440 * 1440;
		EXT_PUSH ep;
		assert(ep.init(nullptr, 0, EXT_FLAG_UTF16) &&
		       ep.p_apptrecpat(apr) == pack_result::ok);
		BINARY bin;
		bin.cb = ep.m_offset;
		bin.pv = ep.m_udata;
		assert(msg1->proplist.set(PROP_TAG(PT_BINARY, pids[0]), &bin) == ecSuccess);

		oxcical_converter cvt;
		cvt.log_id = "-";
		cvt.org_name = "x500org";
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		ical icalout;
		assert(cvt.mapi_to_ical(*msg1, icalout));
		std::string icstr;
		assert(icalout.serialize(icstr) == ecSuccess);
		if (icstr.find("RDATE") != std::string::npos ||
		    icstr.find("EXDATE") != std::string::npos) {
			fprintf(stderr, "%s", icstr.c_str());
			return EXIT_FAILURE;
		}
		auto msg2 = ical_load(std::move(icstr));
		assert(msg2 != nullptr);
		APPOINTMENT_RECUR_PAT apr2{};
		assert(ical_recur(*msg2, apr2));
		assert(apr2.pexceptioninfo.size() == 1);
		assert(apr2.pexceptioninfo[0].startdatetime == ei.startdatetime);
		assert(apr2.recur_pat.pdeletedinstancedates.size() == 1);
		assert(apr2.recur_pat.pmodifiedinstancedates.size() == 1);
		assert(apr2.recur_pat.pmodifiedinstancedates[0] ==
		       ei.startdatetime / 1440 * 1440);
	}
	return EXIT_SUCCESS;
}

static constexpr char tz_berlin_ny[] =
	"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
	"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
	"DTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
	"BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
	"DTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
	"END:VTIMEZONE\r\n"
	"BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
	"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\n"
	"DTSTART:19700308T020000\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
	"BEGIN:STANDARD\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\n"
	"DTSTART:19701101T020000\r\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\nEND:STANDARD\r\n"
	"END:VTIMEZONE\r\n";

/* The instance day stored in a GlobalObjectId */
static unsigned int goid_day(const message_content &msg)
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Meeting, PidLidGlobalObjectId},
	};
	PROPNAME_ARRAY na = {1, deconst(namelist)};
	PROPID_ARRAY pids;
	if (!ee_get_propids(&na, &pids))
		return 0;
	auto bin = msg.proplist.get<const BINARY>(PROP_TAG(PT_BINARY, pids[0]));
	if (bin == nullptr || bin->cb < 20)
		return 0;
	return (bin->pb[16] << 8 | bin->pb[17]) * 10000 + bin->pb[18] * 100 +
	       bin->pb[19];
}

/*
 * RECURRENCE-ID may name a zone other than DTSTART. Exchange keeps the
 * exception times, the original start and the instance day in the zone
 * of the series.
 */
static int ical_rid_other_zone()
{
	fprintf(stderr, "=== ical_rid_other_zone\n");
	/* Daily 10:00 Berlin, one exception per direction */
	auto series = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n") +
		tz_berlin_ny +
		"BEGIN:VEVENT\r\nUID:rid-zone\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:daily\r\n"
		"DTSTART;TZID=Europe/Berlin:20261207T100000\r\nDTEND;TZID=Europe/Berlin:20261207T110000\r\n"
		"RRULE:FREQ=DAILY;COUNT=5\r\nEND:VEVENT\r\n"
		/* 04:00 New York is 10:00 Berlin */
		"BEGIN:VEVENT\r\nUID:rid-zone\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:a\r\n"
		"RECURRENCE-ID;TZID=America/New_York:20261209T040000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261209T140000\r\nDTEND;TZID=Europe/Berlin:20261209T150000\r\n"
		"END:VEVENT\r\n"
		/* 08:00 New York is 14:00 Berlin */
		"BEGIN:VEVENT\r\nUID:rid-zone\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:b\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261210T100000\r\n"
		"DTSTART;TZID=America/New_York:20261210T080000\r\nDTEND;TZID=America/New_York:20261210T090000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	auto msg = ical_load(std::move(series));
	assert(msg != nullptr);
	APPOINTMENT_RECUR_PAT apr{};
	assert(ical_recur(*msg, apr));
	assert(apr.pexceptioninfo.size() == 2);
	static constexpr uint32_t want[][2] = {
		{224021400, 224021640}, /* 12-09 10:00, 14:00 */
		{224022840, 224023080}, /* 12-10 10:00, 14:00 */
	};
	for (size_t i = 0; i < 2; ++i) {
		auto &ei = apr.pexceptioninfo[i];
		if (ei.originalstartdate != want[i][0] ||
		    ei.startdatetime != want[i][1] ||
		    apr.recur_pat.pdeletedinstancedates[i] != want[i][0] / 1440 * 1440) {
			fprintf(stderr, "exception %zu: original %u start %u\n",
			        i, ei.originalstartdate, ei.startdatetime);
			return EXIT_FAILURE;
		}
	}
	auto atl = msg->children.pattachments;
	assert(atl != nullptr && atl->count == 2);
	for (unsigned int i = 0; i < 2; ++i) {
		auto day = goid_day(*atl->pplist[i]->pembedded);
		if (day != 20261209 + i) {
			fprintf(stderr, "embedded exception %u: GOID day %u\n", i, day);
			return EXIT_FAILURE;
		}
	}

	/*
	 * A lone occurrence update: 20:00 New York is the next day in
	 * Berlin, where the series takes place. The GlobalObjectId keeps
	 * the New York day like Exchange, ruleproc maps the UTC
	 * PidLidExceptionReplaceTime into the series zone.
	 */
	auto upd = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n") +
		tz_berlin_ny +
		"BEGIN:VEVENT\r\nUID:rid-zone-upd\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:upd\r\n"
		"SEQUENCE:1\r\n"
		"RECURRENCE-ID;TZID=America/New_York:20261208T200000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261209T050000\r\nDTEND;TZID=Europe/Berlin:20261209T060000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	msg = ical_load(std::move(upd));
	assert(msg != nullptr);
	static const PROPERTY_NAME rtname[] = {
		{MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime},
	};
	PROPNAME_ARRAY na = {1, deconst(rtname)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	auto rt = msg->proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, pids[0]));
	if (goid_day(*msg) != 20261208 || rt == nullptr ||
	    *rt != rop_util_unix_to_nttime(1796778000)) {
		fprintf(stderr, "update: GOID day %u\n", goid_day(*msg));
		return EXIT_FAILURE;
	}

	/* An undeclared zone is refused when DTSTART names one */
	auto bad = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n") +
		tz_berlin_ny +
		"BEGIN:VEVENT\r\nUID:rid-zone-bad\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:bad\r\n"
		"RECURRENCE-ID;TZID=Asia/Tokyo:20261209T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261209T050000\r\nDTEND;TZID=Europe/Berlin:20261209T060000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	assert(ical_load(std::move(bad)) == nullptr);

	/* ... and read like DTSTART when DTSTART names none, as before */
	auto flt = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
		"BEGIN:VEVENT\r\nUID:rid-zone-flt\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:flt\r\n"
		"RECURRENCE-ID;TZID=Asia/Tokyo:20261209T100000\r\n"
		"DTSTART:20261209T050000\r\nDTEND:20261209T060000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n");
	assert(ical_load(std::move(flt)) != nullptr);
	return EXIT_SUCCESS;
}

/* PidLidAppointmentEndWhole as Unix time and PidLidAppointmentDuration */
static bool appt_end(const message_content &msg, time_t &end, int32_t &dur)
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentDuration},
	};
	PROPNAME_ARRAY na = {2, deconst(namelist)};
	PROPID_ARRAY pids;
	if (!ee_get_propids(&na, &pids))
		return false;
	auto e = msg.proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, pids[0]));
	auto d = msg.proplist.get<const int32_t>(PROP_TAG(PT_LONG, pids[1]));
	if (e == nullptr || d == nullptr)
		return false;
	end = rop_util_nttime_to_unix(*e);
	dur = *d;
	return true;
}

/*
 * DTEND may name a zone other than DTSTART. Exchange takes the end
 * instant from it and keeps the end in the zone of the start.
 */
static int ical_dtend_other_zone()
{
	fprintf(stderr, "=== ical_dtend_other_zone\n");
	auto mk = [](const char *uid, const char *body) {
		return std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n") +
		       tz_berlin_ny + "BEGIN:VEVENT\r\nUID:" + uid +
		       "\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:x\r\n" + body +
		       "END:VEVENT\r\nEND:VCALENDAR\r\n";
	};
	static constexpr char start[] = "DTSTART;TZID=Europe/Berlin:20261201T100000\r\n";
	static const struct {
		const char *uid, *end;
		time_t want_end;
		int32_t want_dur;
	} cases[] = {
		/* 12:00 New York is 17:00Z, 18:00 Berlin */
		{"single", "DTEND;TZID=America/New_York:20261201T120000\r\n", 1796144400, 480},
		{"weekly", "DTEND;TZID=America/New_York:20261201T120000\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\n", 1796144400, 480},
		{"msrule", "DTEND;TZID=America/New_York:20261201T120000\r\nX-MICROSOFT-RRULE:FREQ=WEEKLY;COUNT=4\r\n", 1796144400, 480},
		{"utc", "DTEND:20261201T170000Z\r\n", 1796144400, 480},
		/* A DTEND without zone is read in the zone of DTSTART */
		{"floating", "DTEND:20261201T170000\r\n", 1796140800, 420},
	};
	for (const auto &c : cases) {
		auto msg = ical_load(mk(c.uid, (std::string(start) + c.end).c_str()));
		time_t end = 0;
		int32_t dur = 0;
		if (msg == nullptr || !appt_end(*msg, end, dur) ||
		    end != c.want_end || dur != c.want_dur) {
			fprintf(stderr, "%s: end %lld duration %d\n", c.uid,
			        static_cast<long long>(end), dur);
			return EXIT_FAILURE;
		}
	}

	/* An exception ending in New York keeps its end in the series zone */
	auto exc = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n") +
		tz_berlin_ny +
		"BEGIN:VEVENT\r\nUID:exc\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:x\r\n"
		"DTSTART;TZID=Europe/Berlin:20261201T100000\r\nDTEND;TZID=Europe/Berlin:20261201T180000\r\n"
		"RRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\n"
		"BEGIN:VEVENT\r\nUID:exc\r\nDTSTAMP:20261114T120000Z\r\nSUMMARY:x\r\n"
		"RECURRENCE-ID;TZID=Europe/Berlin:20261208T100000\r\n"
		"DTSTART;TZID=Europe/Berlin:20261208T100000\r\nDTEND;TZID=America/New_York:20261208T130000\r\n"
		"END:VEVENT\r\nEND:VCALENDAR\r\n";
	auto msg = ical_load(std::move(exc));
	assert(msg != nullptr);
	APPOINTMENT_RECUR_PAT apr{};
	assert(ical_recur(*msg, apr));
	assert(apr.pexceptioninfo.size() == 1);
	if (apr.pexceptioninfo[0].enddatetime != 224020500) {
		fprintf(stderr, "exception end %u\n", apr.pexceptioninfo[0].enddatetime);
		return EXIT_FAILURE;
	}

	/* A zone that is not declared is refused */
	assert(ical_load(mk("undecl", "DTSTART;TZID=Europe/Berlin:20261201T100000\r\n"
	       "DTEND;TZID=Asia/Tokyo:20261202T030000\r\n")) == nullptr);
	/* So is a declared end next to a start whose zone is not */
	assert(ical_load(mk("synth", "DTSTART;TZID=Europe/Paris:20261201T100000\r\n"
	       "DTEND;TZID=America/New_York:20261201T120000\r\n")) == nullptr);
	/* A DATE carries no zone, RFC 5545 3.2.19 */
	msg = ical_load(mk("date", "DTSTART;VALUE=DATE:20261201\r\n"
	      "DTEND;VALUE=DATE;TZID=America/New_York:20261202\r\n"));
	time_t end = 0;
	int32_t dur = 0;
	if (msg == nullptr || !appt_end(*msg, end, dur) || dur != 1440) {
		fprintf(stderr, "date: duration %d\n", dur);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

/*
 * A meeting response identifies the responder through
 * PR_SENT_REPRESENTING_SMTP_ADDRESS (the iCalendar ATTENDEE) and through
 * PR_SENDER_* (the From: header, which a scheduling mail takes from the sender
 * tags). RFC 5546 §3.2.3 requires the ATTENDEE: it is the whole content of a
 * REPLY. Anything that generates a response -- lib/ruleproc.cpp does -- has to
 * put both on the message, so pin what the export needs.
 */
static int ical_reply_identity()
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
	};
	PROPNAME_ARRAY na = {static_cast<uint16_t>(std::size(namelist)), deconst(namelist)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	static constexpr uint64_t v_time = 0x1dabd02f773da00;
	static constexpr uint32_t v_rcpttype = MAPI_TO;
	fprintf(stderr, "=== ical_reply_identity\n");

	TAGGED_PROPVAL rcpt_props[] = {
		{PR_ADDRTYPE, deconst("SMTP")},
		{PR_EMAIL_ADDRESS, deconst("sender@example.org")},
		{PR_SMTP_ADDRESS, deconst("sender@example.org")},
		{PR_RECIPIENT_TYPE, deconst(&v_rcpttype)},
	};
	TPROPVAL_ARRAY rcpt_row = {static_cast<uint16_t>(std::size(rcpt_props)), rcpt_props};
	TPROPVAL_ARRAY *rows[] = {&rcpt_row};
	TARRAY_SET rcpts = {1, rows};
	const TAGGED_PROPVAL props[] = {
		{PR_MESSAGE_CLASS, deconst("IPM.Schedule.Meeting.Resp.Pos")},
		{PR_SUBJECT_PREFIX, deconst("Accepted: ")},
		{PR_NORMALIZED_SUBJECT, deconst("appointment")},
		{PR_START_DATE, deconst(&v_time)},
		{PR_END_DATE, deconst(&v_time)},
		{PROP_TAG(PT_SYSTIME, pids[0]), deconst(&v_time)},
		{PROP_TAG(PT_SYSTIME, pids[1]), deconst(&v_time)},
		{PR_SENT_REPRESENTING_ADDRTYPE, deconst("SMTP")},
		{PR_SENT_REPRESENTING_EMAIL_ADDRESS, deconst("u@d.at")},
		{PR_SENT_REPRESENTING_SMTP_ADDRESS, deconst("u@d.at")},
		{PR_SENDER_ADDRTYPE, deconst("SMTP")},
		{PR_SENDER_EMAIL_ADDRESS, deconst("u@d.at")},
		{PR_SENDER_SMTP_ADDRESS, deconst("u@d.at")},
	};
	MESSAGE_CONTENT msgctnt{};
	msgctnt.proplist = {static_cast<uint16_t>(std::size(props)), deconst(props)};
	msgctnt.children.prcpts = &rcpts;

	ical icalout;
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	assert(cvt.mapi_to_ical(msgctnt, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	assert(icstr.find("METHOD:REPLY") != std::string::npos);
	assert(icstr.find("ATTENDEE;PARTSTAT=ACCEPTED:MAILTO:u@d.at") != std::string::npos);

	oxcmail_converter mcvt;
	mcvt.alloc = g_alloc;
	mcvt.get_propids = ee_get_propids;
	mcvt.get_propname = [](uint16_t id, PROPERTY_NAME **out) -> BOOL {
		auto entry = static_namedprop_map.fwd.find(PROP_TAG(PT_UNSPECIFIED, id));
		if (entry == static_namedprop_map.fwd.end())
			return false;
		*out = static_cast<PROPERTY_NAME *>(g_alloc(sizeof(PROPERTY_NAME)));
		if (*out == nullptr)
			return false;
		**out = static_cast<PROPERTY_NAME>(entry->second);
		return true;
	};
	auto out = vmime::make_shared<vmime::message>();
	assert(mcvt.mapi_to_inet(msgctnt, out) == ecSuccess);
	auto head = out->getHeader();
	assert(head != nullptr);
	auto from = head->findField(vmime::fields::FROM);
	assert(from != nullptr && from->getValue()->generate().find("u@d.at") != std::string::npos);
	return EXIT_SUCCESS;
}

/*
 * Validated on Exchange: a received REPLY names its responder after From
 * and Sender, whatever ATTENDEE and SENT-BY of the iCal part say.
 */
static int ical_reply_mail_identity()
{
	static constexpr struct {
		const char *hdr, *attendee, *repr, *repr_name, *sender;
	} cases[] = {
		{"From: \"Nice Name\" <att1@example.com>\r\n",
		 "ATTENDEE;PARTSTAT=ACCEPTED:mailto:att1@example.com",
		 "att1@example.com", "Nice Name", "att1@example.com"},
		{"From: att1@example.com\r\n",
		 "ATTENDEE;CN=Two;PARTSTAT=DECLINED:mailto:att2@example.com",
		 "att1@example.com", "att1@example.com", "att1@example.com"},
		{"From: att1@example.com\r\n",
		 "ATTENDEE;PARTSTAT=TENTATIVE;SENT-BY=\"mailto:att3@example.com\":mailto:att1@example.com",
		 "att1@example.com", "att1@example.com", "att1@example.com"},
		{"From: att1@example.com\r\nSender: att3@example.com\r\n",
		 "ATTENDEE;PARTSTAT=ACCEPTED:mailto:att1@example.com",
		 "att1@example.com", "att1@example.com", "att3@example.com"},
	};
	fprintf(stderr, "=== ical_reply_mail_identity\n");
	for (const auto &c : cases) {
		auto data = std::string(c.hdr) +
			"To: org@example.com\r\nSubject: reply\r\nMIME-Version: 1.0\r\n"
			"Content-Type: text/calendar; method=REPLY; charset=utf-8\r\n\r\n"
			"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REPLY\r\n"
			"BEGIN:VEVENT\r\nUID:rpl\r\nDTSTAMP:20261005T100000Z\r\nSEQUENCE:0\r\n"
			"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\n"
			"ORGANIZER;CN=Org:mailto:org@example.com\r\n" +
			c.attendee + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		MAIL m;
		assert(m.refonly_parse(data.data(), data.size()));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		auto mc = cvt.inet_to_mapi(m);
		assert(mc != nullptr);
		auto cls = mc->proplist.get<const char>(PR_MESSAGE_CLASS);
		auto repr = mc->proplist.get<const char>(PR_SENT_REPRESENTING_SMTP_ADDRESS);
		auto name = mc->proplist.get<const char>(PR_SENT_REPRESENTING_NAME);
		auto sndr = mc->proplist.get<const char>(PR_SENDER_SMTP_ADDRESS);
		if (cls == nullptr || strncmp(cls, "IPM.Schedule.Meeting.Resp.", 26) != 0 ||
		    repr == nullptr || strcmp(repr, c.repr) != 0 ||
		    name == nullptr || strcmp(name, c.repr_name) != 0 ||
		    sndr == nullptr || strcmp(sndr, c.sender) != 0) {
			fprintf(stderr, "%s: class %s repr %s name %s sender %s\n",
			        c.attendee, znul(cls), znul(repr), znul(name), znul(sndr));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int envelope_from_fallback()
{
	static constexpr struct {
		const char *hdr, *env, *repr;
	} cases[] = {
		{"", "env@example.com", "env@example.com"},
		{"Sender: snd@example.com\r\n", "env@example.com",
		 "snd@example.com"},
		{"From: frm@example.com\r\n", "env@example.com",
		 "frm@example.com"},
		{"From: \r\n", "env@example.com", nullptr},
		{"From: <>\r\n", "env@example.com", nullptr},
		{"", "", nullptr},
	};
	fprintf(stderr, "=== envelope_from_fallback\n");
	for (const auto &c : cases) {
		auto data = std::string(c.hdr) + "To: rcpt@example.com\r\n"
			"Subject: s\r\nContent-Type: text/plain\r\n\r\n"
			"body\r\n";
		MAIL m;
		assert(m.refonly_parse(data.data(), data.size()));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		cvt.envelope_from = c.env;
		auto mc = cvt.inet_to_mapi(m);
		assert(mc != nullptr);
		auto repr = mc->proplist.get<const char>(
		            PR_SENT_REPRESENTING_SMTP_ADDRESS);
		auto sndr = mc->proplist.get<const char>(
		            PR_SENDER_SMTP_ADDRESS);
		if (c.repr == nullptr ? repr != nullptr || sndr != nullptr :
		    repr == nullptr || strcmp(repr, c.repr) != 0 ||
		    sndr == nullptr) {
			fprintf(stderr, "%s/%s: repr %s\n", c.hdr, c.env,
			        znul(repr));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int ical_reply_partstat_from()
{
	using namespace std::string_literals;
	static constexpr struct {
		const char *method, *hdr, *att1, *att2, *cls;
	} cases[] = {
		{"REPLY", "From: a1@example.com\r\n",
		 "PARTSTAT=DECLINED:mailto:a2", "PARTSTAT=ACCEPTED:mailto:a1",
		 "Pos"},
		{"REPLY", "From: a1@example.com\r\n",
		 "PARTSTAT=TENTATIVE:mailto:a1", "PARTSTAT=DECLINED:mailto:a2",
		 "Tent"},
		{"REPLY", "From: a1@example.com\r\n",
		 "PARTSTAT=ACCEPTED:mailto:a2", "PARTSTAT=DECLINED:mailto:a1",
		 "Neg"},
		{"REPLY", "From: a1@example.com\r\n",
		 "PARTSTAT=DECLINED:mailto:a2", nullptr, "Tent"},
		{"REPLY", "From: a1@example.com\r\nSender: a3@example.com\r\n",
		 "PARTSTAT=DECLINED:mailto:a3", "PARTSTAT=ACCEPTED:mailto:a1",
		 "Pos"},
		{"REPLY", "From: a3@example.com\r\n",
		 "PARTSTAT=DECLINED:mailto:a2",
		 "PARTSTAT=ACCEPTED;SENT-BY=\"mailto:a3@example.com\""
		 ":mailto:a1",
		 "Tent"},
		{"REPLY", "From: A1@EXAMPLE.COM\r\n",
		 "PARTSTAT=DECLINED:mailto:a2", "PARTSTAT=ACCEPTED:MAILTO:A1",
		 "Pos"},
		{"REPLY", "From: a1@example.com\r\n",
		 "PARTSTAT=DECLINED:mailto:a2",
		 "PARTSTAT=NEEDS-ACTION:mailto:a1",
		 "Tent"},
		{"COUNTER", "From: a1@example.com\r\n",
		 "PARTSTAT=TENTATIVE:mailto:a2", "PARTSTAT=DECLINED:mailto:a1",
		 "Neg"},
		{"COUNTER", "From: a1@example.com\r\n",
		 "PARTSTAT=DECLINED:mailto:a2", "PARTSTAT=ACCEPTED:mailto:a1",
		 "Pos"},
		{"REPLY", "From: <>\r\n",
		 "PARTSTAT=ACCEPTED:mailto:a1", "PARTSTAT=DECLINED:mailto:a2",
		 "Pos"},
		{"REPLY", "From: \"Foo\" <>\r\n",
		 "PARTSTAT=ACCEPTED:mailto:a1", "PARTSTAT=DECLINED:mailto:a2",
		 "Tent"},
	};
	fprintf(stderr, "=== ical_reply_partstat_from\n");
	for (const auto &c : cases) {
		auto att = "ATTENDEE;"s + c.att1 + "@example.com\r\n";
		if (c.att2 != nullptr)
			att += "ATTENDEE;"s + c.att2 + "@example.com\r\n";
		auto data = c.hdr + "To: org@example.com\r\nSubject: reply\r\n"
			"MIME-Version: 1.0\r\nContent-Type: text/calendar; "
			"method="s + c.method + "; charset=utf-8\r\n\r\n"
			"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
			"PRODID:-//test//EN\r\nMETHOD:" + c.method +
			"\r\nBEGIN:VEVENT\r\nUID:rpl\r\n"
			"DTSTAMP:20261005T100000Z\r\nSEQUENCE:0\r\n"
			"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\n"
			"ORGANIZER:mailto:org@example.com\r\n" + att +
			"END:VEVENT\r\nEND:VCALENDAR\r\n";
		MAIL m;
		assert(m.refonly_parse(data.data(), data.size()));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		auto mc = cvt.inet_to_mapi(m);
		assert(mc != nullptr);
		auto cls = mc->proplist.get<const char>(PR_MESSAGE_CLASS);
		auto want = "IPM.Schedule.Meeting.Resp."s + c.cls;
		if (cls == nullptr || want != cls) {
			fprintf(stderr, "%s %s %s: class %s\n", c.hdr, c.att1,
			        znul(c.att2), znul(cls));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int ical_reply_no_from()
{
	using namespace std::string_literals;
	/* Local parts at example.com, @snd "": no Sender header */
	static constexpr struct {
		const char *snd, *env, *att1, *att2, *cls, *repr, *sender;
	} cases[] = {
		{"a1", "a1", "DECLINED:mailto:a2", "ACCEPTED:mailto:a1",
		 "Neg", "a2", "a1"},
		{"a2", "a1", "ACCEPTED:mailto:a1", "DECLINED:mailto:a2",
		 "Pos", "a1", "a2"},
		{"a3", "a1", "DECLINED:mailto:a2", "ACCEPTED:mailto:a1",
		 "Neg", "a2", "a3"},
		{"", "a1", "DECLINED:mailto:a2", "ACCEPTED:mailto:a1",
		 "Pos", "a1", "a1"},
		{"", "a2", "ACCEPTED:mailto:a1", "DECLINED:mailto:a2",
		 "Neg", "a2", "a2"},
		{"", "a3", "ACCEPTED:mailto:a1", "DECLINED:mailto:a2",
		 "Tent", "a3", "a3"},
	};
	fprintf(stderr, "=== ical_reply_no_from\n");
	for (const auto &c : cases) {
		auto dom = "@example.com"s;
		auto data = (*c.snd != '\0' ? "Sender: "s + c.snd + dom +
			"\r\n" : ""s) + "To: org@example.com\r\n"
			"Subject: reply\r\nMIME-Version: 1.0\r\n"
			"Content-Type: text/calendar; method=REPLY; "
			"charset=utf-8\r\n\r\n"
			"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
			"PRODID:-//test//EN\r\nMETHOD:REPLY\r\n"
			"BEGIN:VEVENT\r\nUID:rpl\r\n"
			"DTSTAMP:20261005T100000Z\r\nSEQUENCE:0\r\n"
			"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\n"
			"ORGANIZER:mailto:org@example.com\r\n"
			"ATTENDEE;PARTSTAT=" + c.att1 + dom + "\r\n"
			"ATTENDEE;PARTSTAT=" + c.att2 + dom + "\r\n"
			"END:VEVENT\r\nEND:VCALENDAR\r\n";
		auto env = c.env + dom;
		MAIL m;
		assert(m.refonly_parse(data.data(), data.size()));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		cvt.envelope_from = env.c_str();
		auto mc = cvt.inet_to_mapi(m);
		assert(mc != nullptr);
		auto cls = mc->proplist.get<const char>(PR_MESSAGE_CLASS);
		auto repr = mc->proplist.get<const char>(
		            PR_SENT_REPRESENTING_SMTP_ADDRESS);
		auto sndr = mc->proplist.get<const char>(
		            PR_SENDER_SMTP_ADDRESS);
		auto want = "IPM.Schedule.Meeting.Resp."s + c.cls;
		if (cls == nullptr || want != cls ||
		    repr == nullptr || repr != c.repr + dom ||
		    sndr == nullptr || sndr != c.sender + dom) {
			fprintf(stderr, "%s/%s: class %s repr %s sender %s\n",
			        c.snd, c.env, znul(cls), znul(repr),
			        znul(sndr));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static bool counter_proposal(const message_content &msg)
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentCounterProposal},
	};
	PROPNAME_ARRAY na = {1, deconst(namelist)};
	PROPID_ARRAY pids;
	if (!ee_get_propids(&na, &pids))
		return false;
	auto v = msg.proplist.get<const uint8_t>(PROP_TAG(PT_BOOLEAN, pids[0]));
	return v != nullptr && *v != 0;
}

/* Without mail headers, the first ATTENDEE answers */
static int ical_response_class()
{
	using namespace std::string_literals;
	/* @ps nullptr: no ATTENDEE, "": no PARTSTAT */
	static constexpr struct {
		const char *method, *ps, *cls;
		bool decline_first;
	} cases[] = {
		{"REPLY", "ACCEPTED", "Pos"}, {"REPLY", "DECLINED", "Neg"},
		{"REPLY", "TENTATIVE", "Tent"},
		{"REPLY", "NEEDS-ACTION", "Tent"},
		{"REPLY", "DELEGATED", "Tent"}, {"REPLY", "", "Tent"},
		{"REPLY", nullptr, "Tent"}, {"REPLY", "ACCEPTED", "Neg", true},
		{"COUNTER", "ACCEPTED", "Pos"}, {"COUNTER", "DECLINED", "Neg"},
		{"COUNTER", "TENTATIVE", "Tent"},
		{"COUNTER", "NEEDS-ACTION", "Tent"}, {"COUNTER", "", "Tent"},
	};
	fprintf(stderr, "=== ical_response_class\n");
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.username_to_entryid = [](const char *, const char *, BINARY *bin,
	                          enum display_type *) -> BOOL {
		bin->cb = 0;
		return TRUE;
	};
	for (const auto &c : cases) {
		std::string att;
		if (c.decline_first)
			att = "ATTENDEE;PARTSTAT=DECLINED:"
			      "mailto:a2@example.com\r\n";
		if (c.ps != nullptr && *c.ps == '\0')
			att += "ATTENDEE:mailto:a1@example.com\r\n";
		else if (c.ps != nullptr)
			att += "ATTENDEE;PARTSTAT="s + c.ps +
			       ":mailto:a1@example.com\r\n";
		auto data = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
			"PRODID:-//test//EN\r\nMETHOD:"s + c.method +
			"\r\nBEGIN:VEVENT\r\nUID:rc\r\n"
			"DTSTAMP:20261005T100000Z\r\n"
			"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\n"
			"ORGANIZER:mailto:org@example.com\r\n" + att +
			"END:VEVENT\r\nEND:VCALENDAR\r\n";
		ical ic;
		assert(ic.load_from_str(std::move(data)));
		auto msg = cvt.ical_to_mapi_single(ic);
		assert(msg != nullptr);
		auto cls = msg->proplist.get<const char>(PR_MESSAGE_CLASS);
		auto want = "IPM.Schedule.Meeting.Resp."s + c.cls;
		bool counter = strcmp(c.method, "COUNTER") == 0;
		if (cls == nullptr || want != cls ||
		    counter_proposal(*msg) != counter) {
			fprintf(stderr, "%s %s: class %s, proposal %d\n",
			        c.method, znul(c.ps), znul(cls),
			        counter_proposal(*msg));
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

/* Validated on Exchange: a stored proposal exports as COUNTER */
static int ical_counter_export()
{
	using namespace std::string_literals;
	fprintf(stderr, "=== ical_counter_export\n");
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.username_to_entryid = [](const char *, const char *, BINARY *bin,
	                          enum display_type *) -> BOOL {
		bin->cb = 0;
		return TRUE;
	};
	for (auto ps : {"ACCEPTED", "DECLINED", "TENTATIVE"}) {
		auto data = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
			"PRODID:-//test//EN\r\nMETHOD:COUNTER\r\n"
			"BEGIN:VEVENT\r\nUID:ce\r\nDTSTAMP:20261005T100000Z\r\n"
			"DTSTART:20261030T130000Z\r\nDTEND:20261030T140000Z\r\n"
			"X-MS-OLK-ORIGINALSTART:20261030T090000Z\r\n"
			"X-MS-OLK-ORIGINALEND:20261030T100000Z\r\n"
			"ORGANIZER:mailto:org@example.com\r\n"
			"ATTENDEE;PARTSTAT="s + ps +
			":mailto:a1@example.com\r\n"
			"END:VEVENT\r\nEND:VCALENDAR\r\n";
		ical ic;
		assert(ic.load_from_str(std::move(data)));
		auto msg = cvt.ical_to_mapi_single(ic);
		assert(msg != nullptr);
		ical out;
		assert(cvt.mapi_to_ical(*msg, out));
		std::string str;
		assert(out.serialize(str) == ecSuccess);
		if (str.find("METHOD:COUNTER\r\n") == str.npos ||
		    str.find("DTSTART:20261030T130000Z\r\n") == str.npos) {
			fprintf(stderr, "%s: %s\n", ps, str.c_str());
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

/*
 * Validated on Exchange with a bare iCal REPLY: the ATTENDEE is the
 * representing identity, SENT-BY the sender, else the attendee.
 */
static int ical_reply_ical_identity()
{
	static constexpr struct {
		const char *attendee, *sender;
		bool attendee_first;
	} cases[] = {
		{"ATTENDEE;CN=Att One;PARTSTAT=ACCEPTED:mailto:att1@example.com", "att1@example.com", false},
		{"ATTENDEE;CN=Att One;PARTSTAT=ACCEPTED;SENT-BY=\"mailto:dlg@example.com\":mailto:att1@example.com", "dlg@example.com", false},
		{"ATTENDEE;CN=Att One;PARTSTAT=ACCEPTED:mailto:att1@example.com", "att1@example.com", true},
	};
	fprintf(stderr, "=== ical_reply_ical_identity\n");
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.username_to_entryid = [](const char *, const char *, BINARY *bin, enum display_type *dt) -> BOOL {
		bin->cb = 0;
		if (dt != nullptr)
			*dt = DT_MAILUSER;
		return TRUE;
	};
	for (const auto &c : cases) {
		std::string org = "ORGANIZER;CN=Org:mailto:org@example.com\r\n";
		auto att = std::string(c.attendee) + "\r\n";
		auto data = std::string("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REPLY\r\n"
			"BEGIN:VEVENT\r\nUID:rpl\r\nDTSTAMP:20261005T100000Z\r\nSEQUENCE:0\r\n"
			"DTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\n") +
			(c.attendee_first ? att + org : org + att) +
			"END:VEVENT\r\nEND:VCALENDAR\r\n";
		ical ic;
		assert(ic.load_from_str(std::move(data)));
		auto msg = cvt.ical_to_mapi_single(ic);
		assert(msg != nullptr);
		auto cls  = msg->proplist.get<const char>(PR_MESSAGE_CLASS);
		auto repr = msg->proplist.get<const char>(PR_SENT_REPRESENTING_SMTP_ADDRESS);
		auto name = msg->proplist.get<const char>(PR_SENT_REPRESENTING_NAME);
		auto sndr = msg->proplist.get<const char>(PR_SENDER_SMTP_ADDRESS);
		if (cls == nullptr || strcmp(cls, "IPM.Schedule.Meeting.Resp.Pos") != 0 ||
		    repr == nullptr || strcmp(repr, "att1@example.com") != 0 ||
		    name == nullptr || strcmp(name, "Att One") != 0 ||
		    sndr == nullptr || strcmp(sndr, c.sender) != 0) {
			fprintf(stderr, "%s: class %s repr %s name %s sender %s\n",
			        c.attendee, znul(cls), znul(repr), znul(name), znul(sndr));
			return EXIT_FAILURE;
		}
		/* like Exchange, the organizer is the only recipient */
		auto rcpts = msg->children.prcpts;
		if (rcpts == nullptr || rcpts->count != 1) {
			fprintf(stderr, "%u recipients\n", rcpts != nullptr ? rcpts->count : 0);
			return EXIT_FAILURE;
		}
		ical icalout;
		assert(cvt.mapi_to_ical(*msg, icalout));
		std::string icstr;
		assert(icalout.serialize(icstr) == ecSuccess);
		for (size_t pos; (pos = icstr.find("\r\n ")) != icstr.npos; )
			icstr.erase(pos, 3);
		auto sb = strcmp(c.sender, "att1@example.com") == 0 ? "" :
		          ";SENT-BY=\"MAILTO:dlg@example.com\"";
		auto want = std::string("ATTENDEE;PARTSTAT=ACCEPTED") + sb +
		            ";CN=Att One:MAILTO:att1@example.com\r\n";
		if (icstr.find(want) == icstr.npos ||
		    icstr.find("ORGANIZER;CN=Org:MAILTO:org@example.com\r\n") == icstr.npos) {
			fprintf(stderr, "%s", icstr.c_str());
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int ical_export_exception()
{
	/* GXL-796 */
	const ie_name_entry ie_map[] = {
		{0x809d, {MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole}},
		{0x809e, {MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole}},
		{0x8228, {MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime}},
	};
	auto get_propids = [&](const PROPNAME_ARRAY *a, PROPID_ARRAY *i) {
		return ie_get_propids(ie_map, std::size(ie_map), a, i);
	};
	static constexpr uint64_t v_start = 0x1db0f96441fb000,
		v_end = v_start + 18000000000, v_xrt = v_start - 36000000000;
	const TAGGED_PROPVAL props[] = {
		{PR_MESSAGE_CLASS, deconst("IPM.Appointment")},
		{0x809d0040, deconst(&v_start)},
		{0x809e0040, deconst(&v_end)},
		{0x82280040, deconst(&v_xrt)},
	};
	fprintf(stderr, "=== ical_export_exception\n");
	const MESSAGE_CONTENT msgctnt = {{std::size(props), deconst(props)}};
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = malloc;
	cvt.get_propids = get_propids;
	ical icalout;
	assert(cvt.mapi_to_ical(msgctnt, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	assert(icstr.find("RECURRENCE-ID:") != std::string::npos);
	assert(icstr.find("X-MICROSOFT-CDO-INSTTYPE:3") != std::string::npos);
	return EXIT_SUCCESS;
}

static int ical_export_allday_exception()
{
	/*
	 * An all-day occurrence of 2026-11-19 in UTC+1 without timezone
	 * information: the original start is the local midnight, 2026-11-18
	 * 23:00 UTC, and the occurrence was moved to 2026-11-20.
	 */
	const ie_name_entry ie_map[] = {
		{0x809d, {MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole}},
		{0x809e, {MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole}},
		{0x8228, {MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime}},
		{0x8215, {MNID_ID, PSETID_Appointment, PidLidAppointmentSubType}},
	};
	auto get_propids = [&](const PROPNAME_ARRAY *a, PROPID_ARRAY *i) {
		return ie_get_propids(ie_map, std::size(ie_map), a, i);
	};
	static constexpr uint64_t v_xrt = 0x1dd77b089c01800,
		v_start = 0x1dd7879b429d800, v_end = 0x1dd7942de939800;
	static constexpr uint8_t v_allday = 1;
	const TAGGED_PROPVAL props[] = {
		{PR_MESSAGE_CLASS, deconst("IPM.Appointment")},
		{0x809d0040, deconst(&v_start)},
		{0x809e0040, deconst(&v_end)},
		{0x82280040, deconst(&v_xrt)},
		{0x8215000b, deconst(&v_allday)},
	};
	fprintf(stderr, "=== ical_export_allday_exception\n");
	const MESSAGE_CONTENT msgctnt = {{std::size(props), deconst(props)}};
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = malloc;
	cvt.get_propids = get_propids;
	ical icalout;
	assert(cvt.mapi_to_ical(msgctnt, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	if (icstr.find("DTSTART;VALUE=DATE:20261120") == std::string::npos ||
	    icstr.find("RECURRENCE-ID;VALUE=DATE:20261119") == std::string::npos) {
		fprintf(stderr, "%s\n", icstr.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static std::unique_ptr<message_content, mc_delete> ical_import_str(const char *body)
{
	std::string str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
		"BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
		"BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
		"DTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n"
		"BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
		"DTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
		"END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:allday-hint\r\nDTSTAMP:20261005T100000Z\r\n";
	str += body;
	str += "END:VEVENT\r\nEND:VCALENDAR\r\n";
	ical ic;
	if (!ic.load_from_str(std::move(str)))
		return nullptr;
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	return cvt.ical_to_mapi_single(ic);
}

static int ical_allday_hint()
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentSubType},
	};
	PROPNAME_ARRAY na = {static_cast<uint16_t>(std::size(namelist)), deconst(namelist)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	const auto subtype = PROP_TAG(PT_BOOLEAN, pids[0]);
	static constexpr struct {
		const char *body;
		bool allday;
	} cases[] = {
		/* allday event made timed by Thunderbird, hint left behind */
		{"DTSTART;TZID=Europe/Berlin:20261019T160000\r\nDTEND;TZID=Europe/Berlin:20261019T170000\r\n"
		 "X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\n", false},
		{"DTSTART;VALUE=DATE:20261019\r\nDTEND;VALUE=DATE:20261020\r\n"
		 "X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\n", true},
		{"DTSTART;TZID=Europe/Berlin:20261019T000000\r\nDTEND;TZID=Europe/Berlin:20261020T000000\r\n"
		 "X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\n", true},
		{"DTSTART;TZID=Europe/Berlin:20261019T000000\r\nDTEND;TZID=Europe/Berlin:20261020T000000\r\n", true},
		/* older Exchange exports allday events in UTC */
		{"DTSTART:20261018T220000Z\r\nDTEND:20261019T220000Z\r\n"
		 "X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\n", true},
		{"DTSTART;TZID=Europe/Berlin:20261019T160000\r\nDTEND;TZID=Europe/Berlin:20261019T170000\r\n", false},
	};
	fprintf(stderr, "=== ical_allday_hint\n");
	for (const auto &c : cases) {
		auto msg = ical_import_str(c.body);
		assert(msg != nullptr);
		auto v = msg->proplist.get<const uint8_t>(subtype);
		bool allday = v != nullptr && *v != 0;
		if (allday != c.allday) {
			fprintf(stderr, "allday=%d expected %d for:\n%s", allday, c.allday, c.body);
			return EXIT_FAILURE;
		}
	}

	/* a sub-day allday appointment must still export a non-empty DATE range */
	auto msg = ical_import_str("DTSTART;TZID=Europe/Berlin:20261019T160000\r\n"
	           "DTEND;TZID=Europe/Berlin:20261019T170000\r\n");
	assert(msg != nullptr);
	static constexpr uint8_t v_true = 1;
	assert(msg->proplist.set(subtype, &v_true) == ecSuccess);
	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	ical icalout;
	assert(cvt.mapi_to_ical(*msg, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	if (icstr.find("DTSTART;VALUE=DATE:20261020") == std::string::npos ||
	    icstr.find("DTEND;VALUE=DATE:20261021") == std::string::npos) {
		fprintf(stderr, "%s", icstr.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

/* GXL-797 */
static int ical_standalone_occurrence()
{
	static constexpr char data[] =
		"BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
		"BEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\n"
		"BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n"
		"RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n"
		"BEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n"
		"RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n"
		"BEGIN:VEVENT\r\n"
		"UID:040000008200E00074C5B7101A82E008000000008094416AF015DD01000000000000000"
		"010000000794CB8A8093341F056A4152A7710228F\r\n"
		"RECURRENCE-ID;VALUE=DATE;TZID=W. Europe Standard Time:20260810\r\n"
		"DTSTART;VALUE=DATE;TZID=W. Europe Standard Time:20260811\r\n"
		"DTEND;VALUE=DATE;TZID=W. Europe Standard Time:20260812\r\n"
		"DTSTAMP:20260717T133447Z\r\nSEQUENCE:1\r\nSUMMARY:x\r\n"
		"X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidExceptionReplaceTime},
		{MNID_ID, PSETID_Meeting, PidLidIsException},
		{MNID_ID, PSETID_Meeting, PidLidGlobalObjectId},
	};
	PROPNAME_ARRAY na = {static_cast<uint16_t>(std::size(namelist)), deconst(namelist)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	const auto xrt_tag = PROP_TAG(PT_SYSTIME, pids[0]);
	const auto isx_tag = PROP_TAG(PT_BOOLEAN, pids[1]);
	const auto goid_tag = PROP_TAG(PT_BINARY, pids[2]);

	fprintf(stderr, "=== ical_standalone_occurrence\n");
	auto msg = ical_load(data);
	assert(msg != nullptr);
	auto xrt = msg->proplist.get<const uint64_t>(xrt_tag);
	auto isx = msg->proplist.get<const uint8_t>(isx_tag);
	/* 2026-08-10 00:00 CEST */
	if (xrt == nullptr || rop_util_nttime_to_unix(*xrt) != 1786312800 ||
	    isx == nullptr || *isx == 0) {
		fprintf(stderr, "occurrence not marked\n");
		return EXIT_FAILURE;
	}

	oxcical_converter cvt;
	cvt.log_id = "-";
	cvt.org_name = "x500org";
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	for (unsigned int i = 0; i < 2; ++i) {
		/* copies stored before the fix only have the GOID date */
		if (i == 1) {
			msg->proplist.erase(xrt_tag);
			msg->proplist.erase(isx_tag);
		}
		ical icalout;
		assert(cvt.mapi_to_ical(*msg, icalout));
		std::string icstr;
		assert(icalout.serialize(icstr) == ecSuccess);
		if (icstr.find("RECURRENCE-ID;VALUE=DATE:20260810\r\n") == std::string::npos ||
		    icstr.find("DTSTART;VALUE=DATE:20260811\r\n") == std::string::npos ||
		    icstr.find("X-MICROSOFT-CDO-INSTTYPE:3\r\n") == std::string::npos ||
		    icstr.find("RRULE", icstr.find("BEGIN:VEVENT")) != std::string::npos) {
			fprintf(stderr, "pass %u:\n%s", i, icstr.c_str());
			return EXIT_FAILURE;
		}
	}

	/* a GOID not in the EncodedGlobalId format carries no date */
	uint8_t junk[40];
	memset(junk, 0xbc, sizeof(junk));
	memcpy(&junk[16], "\x07\xea\x08\x0a", 4);
	BINARY jbin;
	jbin.cb = sizeof(junk);
	jbin.pb = junk;
	assert(msg->proplist.set(goid_tag, &jbin) == ecSuccess);
	ical icalout;
	assert(cvt.mapi_to_ical(*msg, icalout));
	std::string icstr;
	assert(icalout.serialize(icstr) == ecSuccess);
	if (icstr.find("RECURRENCE-ID") != std::string::npos ||
	    icstr.find("X-MICROSOFT-CDO-INSTTYPE:0\r\n") == std::string::npos) {
		fprintf(stderr, "junk GOID:\n%s", icstr.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int ical_allday_date_zone()
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
	};
	PROPNAME_ARRAY na = {static_cast<uint16_t>(std::size(namelist)), deconst(namelist)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	fprintf(stderr, "=== ical_allday_date_zone\n");
	auto msg = ical_import_str("DTSTART;VALUE=DATE:20261019\r\n"
	           "DTEND;VALUE=DATE:20261020\r\n"
	           "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=3\r\n"
	           "X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\n");
	assert(msg != nullptr);
	auto start = msg->proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, pids[0]));
	auto end = msg->proplist.get<const uint64_t>(PROP_TAG(PT_SYSTIME, pids[1]));
	assert(start != nullptr && end != nullptr);
	/* local midnight in Europe/Berlin, not UTC midnight */
	if (rop_util_nttime_to_unix(*start) != 1792360800 ||
	    rop_util_nttime_to_unix(*end) != 1792447200) {
		fprintf(stderr, "start %lld end %lld\n",
			static_cast<long long>(rop_util_nttime_to_unix(*start)),
			static_cast<long long>(rop_util_nttime_to_unix(*end)));
		return EXIT_FAILURE;
	}

	/* the original date of a moved occurrence stays on its day */
	msg = ical_import_str("DTSTART;VALUE=DATE:20261019\r\n"
	      "DTEND;VALUE=DATE:20261020\r\n"
	      "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=3\r\n"
	      "X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r\n"
	      "END:VEVENT\r\nBEGIN:VEVENT\r\nUID:allday-hint\r\n"
	      "DTSTAMP:20261005T100000Z\r\n"
	      "RECURRENCE-ID;VALUE=DATE:20261026\r\n"
	      "DTSTART;VALUE=DATE:20261027\r\n"
	      "DTEND;VALUE=DATE:20261028\r\n");
	assert(msg != nullptr);
	APPOINTMENT_RECUR_PAT apr{};
	assert(ical_recur(*msg, apr));
	assert(apr.pexceptioninfo.size() == 1);
	auto want = rop_util_unix_to_rtime(1792972800);
	if (apr.pexceptioninfo[0].originalstartdate != want ||
	    !apr.recur_pat.contains_del(want)) {
		fprintf(stderr, "originalstartdate %u, want %u\n",
		        apr.pexceptioninfo[0].originalstartdate, want);
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int hdrparse_1()
{
	static const char data[] =
		"\r\n"
		"Bodytext\r\n";
	MAIL m;
	assert(m.refonly_parse(data, strlen(data)));
	auto part = m.get_head();
	assert(part->head_begin != nullptr);
	return EXIT_SUCCESS;
}

static int import_autoforwarded()
{
	/* the header oxcmail_export writes for PR_AUTO_FORWARDED */
	for (const auto &[hdr, want] : {std::pair{"true", true}, {"TRUE", true}, {"false", false}}) {
		std::string data = std::string("X-MS-Exchange-Organization-AutoForwarded: ") +
		                   hdr + "\r\nSubject: fw\r\n\r\nbody\r\n";
		MAIL m;
		assert(m.refonly_parse(data.c_str(), data.size()));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		auto mc = cvt.inet_to_mapi(m);
		assert(mc != nullptr);
		auto v = mc->proplist.get<const uint8_t>(PR_AUTO_FORWARDED);
		assert((v != nullptr && *v != 0) == want);
		auto out = vmime::make_shared<vmime::message>();
		assert(cvt.mapi_to_inet(*mc, out) == ecSuccess);
		auto text = vmail_to_string(*out);
		assert((text.find("X-MS-Exchange-Organization-AutoForwarded: true") != text.npos) == want);
	}
	return EXIT_SUCCESS;
}

static proptag_t vcf_namedtag(uint16_t type, const PROPERTY_NAME &pn);

static int import_message_flag()
{
	static char data[] =
		"Subject: Budget\r\n"
		"X-Message-Flag: Follow up\r\n"
		"\r\n"
		"body\r\n";
	MAIL m;
	assert(m.refonly_parse(data, strlen(data)));
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto v = mc->proplist.get<const uint32_t>(PR_FLAG_STATUS);
	assert(v != nullptr && *v == followupFlagged);
	PROPERTY_NAME req = {MNID_ID, PSETID_Common, PidLidFlagRequest};
	PROPERTY_NAME title = {MNID_ID, PSETID_Common, PidLidToDoTitle};
	auto s = mc->proplist.get<const char>(vcf_namedtag(PT_UNICODE, req));
	assert(s != nullptr && strcmp(s, "Follow up") == 0);
	s = mc->proplist.get<const char>(vcf_namedtag(PT_UNICODE, title));
	assert(s != nullptr && strcmp(s, "Budget") == 0);
	return EXIT_SUCCESS;
}

static std::unique_ptr<message_content, mc_delete> vcf_import(const char *body)
{
	std::string str = "BEGIN:VCARD\r\n";
	str += body;
	str += "END:VCARD\r\n";
	vcard vc;
	if (vc.load_single_from_str_move(str.data()) != ecSuccess)
		return nullptr;
	oxvcard_converter cvt;
	cvt.log_id = "-";
	cvt.get_propids = ee_get_propids;
	return cvt.vcard_to_mapi(vc);
}

static std::string vcf_export(const message_content &msg)
{
	oxvcard_converter cvt;
	cvt.log_id = "-";
	cvt.get_propids = ee_get_propids;
	vcard vc;
	std::string out;
	if (!cvt.mapi_to_vcard(msg, vc) || !vc.serialize(out))
		return {};
	return out;
}

static proptag_t vcf_namedtag(uint16_t type, const PROPERTY_NAME &pn)
{
	PROPNAME_ARRAY na = {1, deconst(&pn)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	return PROP_TAG(type, pids[0]);
}

static bool vcf_has(const message_content &m, proptag_t tag, const char *want)
{
	auto v = m.proplist.get<const char>(tag);
	if (v != nullptr && strcmp(v, want) == 0)
		return true;
	fprintf(stderr, "%08x: \"%s\", expected \"%s\"\n", tag, znul(v), want);
	return false;
}

static int vcard_tel_types()
{
	fprintf(stderr, "=== vcard_tel_types\n");
	/* Thunderbird */
	auto m = vcf_import("VERSION:4.0\r\nFN:T\r\n"
	         "TEL;TYPE=work;VALUE=TEXT:1\r\nTEL;TYPE=home;VALUE=TEXT:2\r\n"
	         "TEL;TYPE=cell;VALUE=TEXT:3\r\nTEL;TYPE=fax;VALUE=TEXT:4\r\n"
	         "TEL;VALUE=TEXT:5\r\n");
	assert(m != nullptr);
	if (!vcf_has(*m, PR_BUSINESS_TELEPHONE_NUMBER, "1") ||
	    !vcf_has(*m, PR_HOME_TELEPHONE_NUMBER, "2") ||
	    !vcf_has(*m, PR_MOBILE_TELEPHONE_NUMBER, "3") ||
	    !vcf_has(*m, PR_PRIMARY_FAX_NUMBER, "4") ||
	    !vcf_has(*m, PR_OTHER_TELEPHONE_NUMBER, "5"))
		return EXIT_FAILURE;
	/* Apple, DAVx5, Evolution */
	m = vcf_import("VERSION:3.0\r\nFN:A\r\n"
	    "TEL;type=CELL;type=VOICE;type=pref:1\r\nTEL;type=WORK;type=VOICE:2\r\n"
	    "TEL;TYPE=\"home,voice\":3\r\nTEL;TYPE=WORK,FAX:4\r\nTEL;TYPE=HOME;FAX:5\r\n"
	    "item1.ADR;type=WORK;type=pref:;;Street 1;City;;1010;AT\r\nitem1.X-ABADR:at\r\n");
	assert(m != nullptr);
	if (!vcf_has(*m, PR_MOBILE_TELEPHONE_NUMBER, "1") ||
	    !vcf_has(*m, PR_BUSINESS_TELEPHONE_NUMBER, "2") ||
	    !vcf_has(*m, PR_HOME_TELEPHONE_NUMBER, "3") ||
	    !vcf_has(*m, PR_BUSINESS_FAX_NUMBER, "4") ||
	    !vcf_has(*m, PR_HOME_FAX_NUMBER, "5") ||
	    !vcf_has(*m, vcf_namedtag(PT_UNICODE, {MNID_ID, PSETID_Address, PidLidWorkAddressCity}), "City"))
		return EXIT_FAILURE;
	auto out = vcf_export(*m);
	if (out.find("TEL;TYPE=WORK;FAX:4") == out.npos ||
	    out.find("ADR;TYPE=WORK:;;Street 1;City;;1010;AT") == out.npos) {
		fprintf(stderr, "%s", out.c_str());
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int vcard_escaped_values()
{
	fprintf(stderr, "=== vcard_escaped_values\n");
	auto m = vcf_import("VERSION:3.0\r\nFN:E\r\nN:Doe\\, Jr.;John;;;\r\n"
	         "ORG:Smith\\; Partners;Sales\r\n");
	assert(m != nullptr);
	if (!vcf_has(*m, PR_SURNAME, "Doe, Jr.") ||
	    !vcf_has(*m, PR_GIVEN_NAME, "John") ||
	    !vcf_has(*m, PR_COMPANY_NAME, "Smith; Partners") ||
	    !vcf_has(*m, PR_DEPARTMENT_NAME, "Sales"))
		return EXIT_FAILURE;
	return EXIT_SUCCESS;
}

static int vcard_photo()
{
	fprintf(stderr, "=== vcard_photo\n");
	static constexpr char png[] = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
	auto hasphoto = vcf_namedtag(PT_BOOLEAN, {MNID_ID, PSETID_Address, PidLidHasPicture});
	for (auto fmt : {"VERSION:4.0\r\nFN:P\r\nPHOTO:data:image/png;base64,%s\r\n",
	     "VERSION:4.0\r\nFN:P\r\nPHOTO;VALUE=URI:data:image/png;base64,%s\r\n",
	     "VERSION:3.0\r\nFN:P\r\nPHOTO;ENCODING=b;TYPE=PNG:%s\r\n"}) {
		char buf[512];
		snprintf(buf, sizeof(buf), fmt, png);
		auto m = vcf_import(buf);
		assert(m != nullptr);
		auto flag = m->proplist.get<const uint8_t>(hasphoto);
		auto atl = m->children.pattachments;
		if (flag == nullptr || *flag == 0 || atl == nullptr || atl->count != 1) {
			fprintf(stderr, "no photo from %s", buf);
			return EXIT_FAILURE;
		}
		auto at = atl->pplist[0];
		auto cp = at->proplist.get<const uint8_t>(PR_ATTACHMENT_CONTACTPHOTO);
		auto meth = at->proplist.get<const uint32_t>(PR_ATTACH_METHOD);
		if (cp == nullptr || *cp == 0 || meth == nullptr || *meth != ATTACH_BY_VALUE)
			return EXIT_FAILURE;
		auto out = vcf_export(*m);
		if (out.find("PHOTO:data:image/png;base64,iVBORw0KGgo") == out.npos) {
			fprintf(stderr, "%s", out.c_str());
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static int vcard_dates()
{
	fprintf(stderr, "=== vcard_dates\n");
	auto m = vcf_import("VERSION:4.0\r\nFN:D\r\nBDAY;VALUE=DATE:19800102\r\nANNIVERSARY:2005-06-07\r\n");
	assert(m != nullptr);
	auto b = m->proplist.get<const uint64_t>(PR_BIRTHDAY);
	auto w = m->proplist.get<const uint64_t>(PR_WEDDING_ANNIVERSARY);
	if (b == nullptr || rop_util_nttime_to_unix(*b) != 315619200 ||
	    w == nullptr || rop_util_nttime_to_unix(*w) != 1118102400)
		return EXIT_FAILURE;
	return EXIT_SUCCESS;
}

static int vcard_fileas_categories()
{
	fprintf(stderr, "=== vcard_fileas_categories\n");
	auto fileas = vcf_namedtag(PT_UNICODE, {MNID_ID, PSETID_Address, PidLidFileAs});
	auto fileasid = vcf_namedtag(PT_LONG, {MNID_ID, PSETID_Address, PidLidFileUnderId});
	auto keywords = vcf_namedtag(PT_MV_UNICODE, {MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst("Keywords")});
	auto m = vcf_import("VERSION:3.0\r\nFN:Eve Olution\r\nN:Olution;Eve;;;\r\n"
	         "X-EVOLUTION-FILE-AS:Olution\\, Eve (Gnome)\r\nCATEGORIES:Friends,Work\r\n");
	assert(m != nullptr);
	if (!vcf_has(*m, fileas, "Olution, Eve (Gnome)"))
		return EXIT_FAILURE;
	auto cats = m->proplist.get<const STRING_ARRAY>(keywords);
	if (cats == nullptr || cats->count != 2 || strcmp(cats->ppstr[1], "Work") != 0)
		return EXIT_FAILURE;
	auto out = vcf_export(*m);
	if (out.find("X-EVOLUTION-FILE-AS:Olution\\, Eve (Gnome)\r\n") == out.npos ||
	    out.find("CATEGORIES:Friends,Work\r\n") == out.npos) {
		fprintf(stderr, "%s", out.c_str());
		return EXIT_FAILURE;
	}
	/* no file-as given: Outlook's default */
	m = vcf_import("VERSION:4.0\r\nFN:John Doe\r\nN:Doe;John;;;\r\n");
	assert(m != nullptr);
	auto id = m->proplist.get<const uint32_t>(fileasid);
	if (!vcf_has(*m, fileas, "Doe, John") || id == nullptr || *id != 0x8017)
		return EXIT_FAILURE;
	m = vcf_import("VERSION:4.0\r\nFN:ACME\r\nORG:ACME;\r\n");
	assert(m != nullptr);
	if (!vcf_has(*m, fileas, "ACME"))
		return EXIT_FAILURE;
	return EXIT_SUCCESS;
}

static int vexport_head()
{
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;

	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;

	/* Blank message */
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	if (err != ecSuccess)
		return EXIT_FAILURE;
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Date: ") != nullptr);
	assert(strstr(ostr.c_str(), "MIME-Version: 1.0") != nullptr);
	assert(strstr(ostr.c_str(), "X-Mailer: gromox") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: ") == nullptr);

	/* Now with some props */
#define XFE "\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe"
#define XFE4 XFE XFE XFE XFE
	BINARY conv_index = {uint32_t(strlen(XFE4)), {deconst(XFE4)}};
#undef XFE4
#undef XFE
	static const unsigned int loc_x409 = 0x409;
	props.set(PR_CONVERSATION_INDEX, &conv_index);
	props.set(PR_READ_RECEIPT_REQUESTED, &byte_value_one);
	props.set(PidTagReadReceiptName, "Foo Bar");
	props.set(PidTagReadReceiptAddressType, "SMTP");
	props.set(PidTagReadReceiptEmailAddress, "foobar@localhost");
	props.set(PR_SUBJECT_PREFIX, "Re: ");
	props.set(PR_NORMALIZED_SUBJECT, "Le subjäkt");
	props.set(PR_IMPORTANCE, &uint_value_zero);
	props.set(PR_MESSAGE_LOCALE_ID, &loc_x409);
	err = cvt.mapi_to_inet(*mct, vmsg);
	if (err != ecSuccess)
		return EXIT_FAILURE;
	ostr = vmsg->generate();

	/* Important checks, like... */
	/* ...that PR_SUBJECT with Unicode is encoded right */
	assert(strstr(ostr.c_str(), "Subject: Re: Le =?utf-8?Q?") != nullptr);
	/* ...that overly long header lines wrap (requires =? ?=) */
	assert(strstr(ostr.c_str(), "Thread-Index: =?us-ascii?Q?") != nullptr);
	/* ...that Sender/From/Dispo is composed ok */
	assert(strstr(ostr.c_str(), "Disposition-Notification-To: \"Foo Bar\" <foobar@localhost>") != nullptr);

	return EXIT_SUCCESS;
}

static int vexport_simple_body()
{
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;

	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;

	/* Just plaintext mail */
	auto vmsg = vmime::make_shared<vmime::message>();
#define HSTR "Ä very long long long long long long long long long long long long long long long long line"
	props.set(PR_BODY, HSTR);
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	if (err != ecSuccess)
		return EXIT_FAILURE;
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: text/plain") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: multipart/") == nullptr);

	/* Message with two body types */
#define HSTR2 "<p>" HSTR "</p>"
	const BINARY bin_html = {static_cast<uint32_t>(strlen(HSTR2)), {deconst(HSTR2)}};
	props.set(PR_HTML, &bin_html);
	err = cvt.mapi_to_inet(*mct, vmsg);
	if (err != ecSuccess)
		return EXIT_FAILURE;
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/alt") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: text/plain") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: text/html") != nullptr);
	printf("%s\n", ostr.c_str());

	return EXIT_SUCCESS;
#undef HSTR2
#undef HSTR
}

static attachment_content *ve_new_attachment(MESSAGE_CONTENT *mct)
{
	if (mct->children.pattachments == nullptr) {
		mct->children.pattachments = attachment_list_init();
		if (mct->children.pattachments == nullptr)
			return nullptr;
	}
	auto atx = attachment_content_init();
	if (atx == nullptr)
		return nullptr;
	if (!mct->children.pattachments->append_internal(atx)) {
		attachment_content_free(atx);
		return nullptr;
	}
	return atx;
}

static TPROPVAL_ARRAY *ve_new_rcpt(MESSAGE_CONTENT *mct, uint32_t type,
    const char *name, const char *smtp)
{
	if (mct->children.prcpts == nullptr)
		mct->set_rcpts_internal(tarray_set_init());
	auto row = mct->children.prcpts->emplace();
	if (row == nullptr)
		return nullptr;
	row->set(PR_RECIPIENT_TYPE, &type);
	if (name != nullptr)
		row->set(PR_DISPLAY_NAME, name);
	if (smtp != nullptr) {
		row->set(PR_ADDRTYPE, "SMTP");
		row->set(PR_SMTP_ADDRESS, smtp);
	}
	return row;
}

static BOOL ve_get_propname(propid_t propid, PROPERTY_NAME **name)
{
	auto xn = ee_get_propname(propid);
	if (xn == nullptr)
		return false;
	/* deque for address stability; TNEF keeps the pointers around */
	static std::deque<PROPERTY_NAME> keep;
	keep.emplace_back(static_cast<PROPERTY_NAME>(*xn));
	*name = &keep.back();
	return TRUE;
}

/* Undo quoted-printable soft line breaks so substring checks are stable */
static std::string ve_qp_unwrap(std::string s)
{
	size_t pos;
	while ((pos = s.find("=\r\n")) != std::string::npos)
		s.erase(pos, 3);
	return s;
}

static oxcmail_converter ve_converter()
{
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.get_propname = ve_get_propname;
	return cvt;
}

static int vexport_image()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto atx = ve_new_attachment(mct.get());
	const BINARY almost_empty = {1, {deconst(" ")}};
	uint32_t method = ATTACH_BY_VALUE;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_DATA_BIN, &almost_empty);

	/* Attachment-only message: still a multipart/mixed container */
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/mixed") != nullptr);
	assert(strstr(ostr.c_str(), "X-MS-Has-Attach: yes") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Disposition: attachment") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Transfer-Encoding: base64") != nullptr);
	assert(strstr(ostr.c_str(), "\r\nIA==") != nullptr);
	/* No charset parameter on binary content */
	assert(strstr(ostr.c_str(), "Content-Type: application/octet-stream\r\n") != nullptr);
	/* The body-less first part is a proper empty text/plain */
	assert(strstr(ostr.c_str(), "Content-Type: text/plain") != nullptr);

	/* Same with bodies present */
	auto &props = mct->proplist;
	props.set(PR_BODY, "bodyline");
	const BINARY bin_html = {12, {deconst("<p>etext</p>")}};
	props.set(PR_HTML, &bin_html);
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/mixed") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: multipart/alternative") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: application/octet-stream") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_inline_image()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_BODY, "see image");
	const BINARY bin_html = {26, {deconst("<img src=\"cid:img1@ex\">   ")}};
	props.set(PR_HTML, &bin_html);

	auto atx = ve_new_attachment(mct.get());
	const BINARY pngish = {4, {deconst("\x89PNG")}};
	uint32_t method = ATTACH_BY_VALUE, flags = ATT_MHTML_REF;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_DATA_BIN, &pngish);
	atx->proplist.set(PR_ATTACH_FLAGS, &flags);
	atx->proplist.set(PR_ATTACH_CONTENT_ID, "img1@ex");
	atx->proplist.set(PR_ATTACH_MIME_TAG, "image/png");

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/related") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: image/png") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Id: <img1@ex>") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Disposition: inline") != nullptr);
	/* No plain attachments, so no multipart/mixed level */
	assert(strstr(ostr.c_str(), "Content-Type: multipart/mixed") == nullptr);

	/* Adding a regular attachment brings in the mixed container, too */
	auto atx2 = ve_new_attachment(mct.get());
	const BINARY blob = {3, {deconst("abc")}};
	atx2->proplist.set(PR_ATTACH_METHOD, &method);
	atx2->proplist.set(PR_ATTACH_DATA_BIN, &blob);
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/mixed") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: multipart/related") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Disposition: attachment") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_recipients()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_BODY, "x");
	assert(ve_new_rcpt(mct.get(), MAPI_TO, "Tö Wan", "to@ex.de") != nullptr);
	assert(ve_new_rcpt(mct.get(), MAPI_TO, nullptr, "to2@ex.de") != nullptr);
	assert(ve_new_rcpt(mct.get(), MAPI_CC, "Ccpt", "cc@ex.de") != nullptr);
	assert(ve_new_rcpt(mct.get(), MAPI_BCC, "Bcpt", "bcc@ex.de") != nullptr);
	props.set(PR_SENDER_NAME, "Sunder");
	props.set(PR_SENDER_SMTP_ADDRESS, "sender@ex.de");
	props.set(PR_SENT_REPRESENTING_NAME, "Riprezenting");
	props.set(PR_SENT_REPRESENTING_SMTP_ADDRESS, "boss@ex.de");

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "To: =?utf-8?B?VMO2?=") != nullptr);
	assert(strstr(ostr.c_str(), "<to@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "to2@ex.de") != nullptr);
	assert(strstr(ostr.c_str(), "Cc: \"Ccpt\" <cc@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Bcc: \"Bcpt\" <bcc@ex.de>") != nullptr);
	/* Sender and From differ -> both emitted */
	assert(strstr(ostr.c_str(), "From: \"Riprezenting\" <boss@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Sender: \"Sunder\" <sender@ex.de>") != nullptr);

	/* Sender == From -> Sender suppressed */
	props.set(PR_SENT_REPRESENTING_SMTP_ADDRESS, "sender@ex.de");
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Sender: ") == nullptr);
	return EXIT_SUCCESS;
}

static int vexport_sched_delegate()
{
	static const PROPERTY_NAME namelist[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
	};
	PROPNAME_ARRAY na = {static_cast<uint16_t>(std::size(namelist)), deconst(namelist)};
	PROPID_ARRAY pids;
	assert(ee_get_propids(&na, &pids));
	static constexpr uint64_t v_time = 0x1dabd02f773da00;
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_MESSAGE_CLASS, "IPM.Schedule.Meeting.Resp.Pos");
	props.set(PR_SUBJECT, "appointment");
	props.set(PROP_TAG(PT_SYSTIME, pids[0]), &v_time);
	props.set(PROP_TAG(PT_SYSTIME, pids[1]), &v_time);
	props.set(PR_SENDER_NAME, "Sunder");
	props.set(PR_SENDER_SMTP_ADDRESS, "sender@ex.de");
	props.set(PR_SENT_REPRESENTING_NAME, "Riprezenting");
	props.set(PR_SENT_REPRESENTING_SMTP_ADDRESS, "boss@ex.de");
	assert(ve_new_rcpt(mct.get(), MAPI_TO, nullptr, "org@ex.de") != nullptr);

	/* A delegate answers in the owner's name */
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "method=REPLY") != nullptr);
	assert(strstr(ostr.c_str(), "From: \"Riprezenting\" <boss@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Sender: \"Sunder\" <sender@ex.de>") != nullptr);

	/* Without a represented sender, the sender is the From */
	props.erase(PR_SENT_REPRESENTING_NAME);
	props.erase(PR_SENT_REPRESENTING_SMTP_ADDRESS);
	vmsg = vmime::make_shared<vmime::message>();
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "From: \"Sunder\" <sender@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "\nSender:") == nullptr);
	return EXIT_SUCCESS;
}

static int vexport_headers()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	static const uint32_t imp_high = 2, sens_conf = 3, scl = 4;
	props.set(PR_IMPORTANCE, &imp_high);
	props.set(PR_SENSITIVITY, &sens_conf);
	props.set(PR_CONTENT_FILTER_SCL, &scl);
	props.set(PR_AUTO_FORWARDED, &byte_value_one);
	props.set(PR_INTERNET_MESSAGE_ID, "<self@ex.de>");
	props.set(PR_IN_REPLY_TO_ID, "<parent@ex.de>");
	props.set(PR_INTERNET_REFERENCES, "<grandparent@ex.de> <parent@ex.de>");
	props.set(PR_CONVERSATION_TOPIC, "talk");
	props.set(PR_LIST_HELP, "<mailto:help@ex.de>");
	props.set(PR_LIST_SUBSCRIBE, "<mailto:sub@ex.de>");
	props.set(PR_LIST_UNSUBSCRIBE, "<mailto:unsub@ex.de>");
	props.set(PR_BODY_CONTENT_ID, "body@ex.de");
	props.set(PR_BODY_CONTENT_LOCATION, "http://ex.de/b");
	static const uint32_t ars_all = UINT32_MAX;
	props.set(PR_AUTO_RESPONSE_SUPPRESS, &ars_all);

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Importance: High") != nullptr);
	assert(strstr(ostr.c_str(), "Sensitivity: Company-Confidential") != nullptr);
	assert(strstr(ostr.c_str(), "X-MS-Exchange-Organization-SCL: 4") != nullptr);
	assert(strstr(ostr.c_str(), "X-MS-Exchange-Organization-AutoForwarded: true") != nullptr);
	assert(strstr(ostr.c_str(), "Message-Id: <self@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "In-Reply-To: <parent@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "References: <grandparent@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Thread-Topic: talk") != nullptr);
	assert(strstr(ostr.c_str(), "List-Help: <mailto:help@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "List-Subscribe: <mailto:sub@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "List-Unsubscribe: <mailto:unsub@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Id: <body@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Location: http://ex.de/b") != nullptr);
	assert(strstr(ostr.c_str(), "X-Auto-Response-Suppress: ALL") != nullptr);

	static const uint32_t ars_some = 0x2 | 0x10; /* NDR, OOF */
	props.set(PR_AUTO_RESPONSE_SUPPRESS, &ars_some);
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "X-Auto-Response-Suppress: NDR,OOF") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_internet_headers()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_BODY, "x");
	/*
	 * Transport headers stored as PS_INTERNET_HEADERS named props must be
	 * re-emitted even for header names vmime has a typed value class for
	 * (setValue(text) would throw bad_field_value_type at runtime).
	 */
	const PROPERTY_NAME pn[] = {
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("X-Funky")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("Return-Path")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("Received")},
	};
	const PROPNAME_ARRAY pna = {std::size(pn), deconst(pn)};
	PROPID_ARRAY ids;
	assert(ee_get_propids(&pna, &ids));
	props.set(PROP_TAG(PT_UNICODE, ids[0]), "hello");
	props.set(PROP_TAG(PT_UNICODE, ids[1]), "<bounce@ex.de>");
	props.set(PROP_TAG(PT_UNICODE, ids[2]), "from a.ex.de by b.ex.de; Mon, 1 Jul 2026 00:00:00 +0000");

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "X-Funky: hello") != nullptr);
	assert(strstr(ostr.c_str(), "Return-Path: <bounce@ex.de>") != nullptr);
	assert(strstr(ostr.c_str(), "Received: from a.ex.de") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_report(const char *msgclass, const char *rpttype,
    const char *stpart, const char *needle)
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_MESSAGE_CLASS, msgclass);
	props.set(PR_BODY, "report body");
	props.set(PR_SENDER_SMTP_ADDRESS, "orig@ex.de");
	/* keep the test independent of the build host's name resolution */
	props.set(PidTagReportingMessageTransferAgent, "dns;mta.ex.de");
	auto rcpt = ve_new_rcpt(mct.get(), MAPI_TO, "Rcpt", "rcpt@ex.de");
	assert(rcpt != nullptr);

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/report") != nullptr);
	assert(strstr(ostr.c_str(), rpttype) != nullptr);
	assert(strstr(ostr.c_str(), stpart) != nullptr);
	assert(strstr(ostr.c_str(), needle) != nullptr);
	/* The status part is a sibling of the body part, under the root */
	auto body = vmsg->getBody();
	assert(body->getPartCount() == 2);
	assert(body->getPartAt(1)->getBody()->getContentType().generate().find(stpart + 14) != std::string::npos);
	return EXIT_SUCCESS;
}

static int vexport_sharing_class()
{
	/* MS-OXSHARE v10 §2.2.5.1 */
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_MESSAGE_CLASS, "IPM.Sharing");
	props.set(PR_BODY, "x");
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "\r\nContent-Class: Sharing\r\n") != nullptr);

	/* Subclasses count, look-alikes and other classes do not */
	auto gen = [&](const char *cls) -> std::string {
		props.set(PR_MESSAGE_CLASS, cls);
		vmsg = vmime::make_shared<vmime::message>();
		if (cvt.mapi_to_inet(*mct, vmsg) != ecSuccess)
			return {};
		return vmsg->generate();
	};
	assert(strstr(gen("IPM.Sharing.Custom").c_str(), "\r\nContent-Class: Sharing\r\n") != nullptr);
	assert(strstr(gen("IPM.SharingX").c_str(), "Content-Class:") == nullptr);
	assert(strstr(gen("IPM.Note").c_str(), "Content-Class:") == nullptr);

	/* A stored PidNameContentClass does not produce a second header */
	const PROPERTY_NAME pn[] = {
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("Content-Class")},
	};
	const PROPNAME_ARRAY pna = {std::size(pn), deconst(pn)};
	PROPID_ARRAY ids;
	assert(ee_get_propids(&pna, &ids));
	props.set(PROP_TAG(PT_UNICODE, ids[0]), "Sharing");
	ostr = gen("IPM.Sharing");
	auto first = strstr(ostr.c_str(), "\r\nContent-Class: Sharing\r\n");
	assert(first != nullptr);
	assert(strstr(first + 2, "\r\nContent-Class:") == nullptr);
	return EXIT_SUCCESS;
}

static int vexport_opaque_headers()
{
	/*
	 * GXL-865: X-Sharing-Remote-Uid is a 92-char entryid that the
	 * reader compares byte for byte. Opaque tokens must come out as
	 * stored and fold at whitespace only, never as encoded-words.
	 */
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_BODY, "x");
	const PROPERTY_NAME pn[] = {
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("X-Sharing-Remote-Uid")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("X-Spaced")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("X-Umlaut")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("X-Huge")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("Received")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("X-Literal")},
	};
	const PROPNAME_ARRAY pna = {std::size(pn), deconst(pn)};
	PROPID_ARRAY ids;
	assert(ee_get_propids(&pna, &ids));
	std::string uid;
	for (unsigned int i = 0; i < 92; ++i)
		uid += "0123456789abcdef"[i % 16];
	std::string spaced;
	for (unsigned int i = 0; i < 12; ++i)
		spaced += "word" + std::to_string(i) + " ";
	spaced += uid;
	std::string huge(1000, 'a');
	props.set(PROP_TAG(PT_UNICODE, ids[0]), uid.c_str());
	props.set(PROP_TAG(PT_UNICODE, ids[1]), spaced.c_str());
	props.set(PROP_TAG(PT_UNICODE, ids[2]), "Gr\xc3\xbc\xc3\x9f" "e");
	props.set(PROP_TAG(PT_UNICODE, ids[3]), huge.c_str());
	props.set(PROP_TAG(PT_UNICODE, ids[4]), "from a.ex.de by b.ex.de; Mon, 1 Jul 2026 00:00:00 +0000");
	props.set(PROP_TAG(PT_UNICODE, ids[5]), "=?utf-8?q?abc?=");

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	/* 78 columns like production, so that folding is exercised */
	auto ostr = vmail_to_string(*vmsg);
	auto needle = "\r\nX-Sharing-Remote-Uid: " + uid + "\r\n";
	assert(strstr(ostr.c_str(), needle.c_str()) != nullptr);
	/* Long value with spaces: folded at a space, the token stays whole */
	auto p = strstr(ostr.c_str(), "\r\nX-Spaced: word0 ");
	assert(p != nullptr);
	/* up to the next line that does not continue this header */
	auto q = p + 2;
	do {
		q = strstr(q, "\r\n");
		assert(q != nullptr);
		q += 2;
	} while (*q == ' ' || *q == '\t');
	std::string spaced_hdr(p + 2, q - p - 2);
	assert(spaced_hdr.find("\r\n ") != spaced_hdr.npos);
	assert(spaced_hdr.find("=?") == spaced_hdr.npos);
	/* Unfolding gives back the stored value */
	for (size_t i; (i = spaced_hdr.find("\r\n")) != spaced_hdr.npos; )
		spaced_hdr.erase(i, 2);
	assert(spaced_hdr == "X-Spaced: " + spaced);
	/* Non-ASCII values are encoded, as UTF-8 and intact */
	assert(strstr(ostr.c_str(), "\r\nX-Umlaut: =?utf-8?") != nullptr);
	assert(strstr(ostr.c_str(), "X-Umlaut: =?utf-8?B?R3LDvMOfZQ==?=") != nullptr ||
	       strstr(ostr.c_str(), "X-Umlaut: =?utf-8?Q?Gr=C3=BC=C3=9Fe?=") != nullptr);
	/* A run that cannot fit a 998 column line falls back to encoding */
	p = strstr(ostr.c_str(), "\r\nX-Huge: ");
	assert(p != nullptr);
	assert(strncmp(p + 10, "=?", 2) == 0);
	assert(strstr(p, huge.c_str()) == nullptr);
	/* What looks like an encoded-word is neither decoded nor encoded again */
	assert(strstr(ostr.c_str(), "\r\nX-Literal: =?utf-8?q?abc?=\r\n") != nullptr);
	/* Typed vmime fields keep their parser */
	assert(strstr(ostr.c_str(), "Received: from a.ex.de") != nullptr);
	auto rcvd = vmsg->getHeader()->findField("Received");
	assert(rcvd != nullptr);
	assert(vmime::dynamicCast<const vmime::relay>(rcvd->getValue()) != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_dsn()
{
	return vexport_report("REPORT.IPM.Note.NDR",
	       "report-type=delivery-status",
	       "Content-Type: message/delivery-status",
	       "Reporting-MTA: dns;mta.ex.de");
}

static int vexport_mdn()
{
	return vexport_report("REPORT.IPM.Note.IPNRN",
	       "report-type=disposition-notification",
	       "Content-Type: message/disposition-notification",
	       "Disposition: manual-action/MDN-sent-automatically;displayed");
}

static int vexport_smime()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_MESSAGE_CLASS, "IPM.Note.SMIME");

	/* No attachment: placeholder text, and no crash */
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = ve_qp_unwrap(vmsg->generate());
	assert(strstr(ostr.c_str(), "Found 0 attachment objects") != nullptr);

	/* Encrypted blob */
	auto atx = ve_new_attachment(mct.get());
	const BINARY blob = {8, {deconst("PKCS#7!!")}};
	atx->proplist.set(PR_ATTACH_DATA_BIN, &blob);
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: application/pkcs7-mime\r\n") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Transfer-Encoding: base64") != nullptr);

	/* Signed: the stored message is folded into the output */
	static const char signed_blob[] =
		"Content-Type: multipart/signed; boundary=\"sig\"; "
			"protocol=\"application/pkcs7-signature\"\r\n"
		"\r\n"
		"--sig\r\n"
		"Content-Type: text/plain; charset=\"utf-8\"\r\n"
		"\r\n"
		"signed text\r\n"
		"--sig\r\n"
		"Content-Type: application/pkcs7-signature\r\n"
		"\r\n"
		"SIGSIG\r\n"
		"--sig--\r\n";
	const BINARY sbin = {static_cast<uint32_t>(strlen(signed_blob)), {deconst(signed_blob)}};
	atx->proplist.set(PR_ATTACH_DATA_BIN, &sbin);
	props.set(PR_MESSAGE_CLASS, "IPM.Note.SMIME.MultipartSigned");
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/signed") != nullptr);
	/* the signed entity must come out byte-for-byte */
	assert(strstr(ostr.c_str(), strstr(signed_blob, "--sig\r\n")) != nullptr);

	/* Signed, but the blob is not multipart/signed: placeholder */
	const BINARY nbin = {5, {deconst("hello")}};
	atx->proplist.set(PR_ATTACH_DATA_BIN, &nbin);
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = ve_qp_unwrap(vmsg->generate());
	assert(strstr(ostr.c_str(), "not of type multipart/signed") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_embedded()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	mct->proplist.set(PR_BODY, "outer");

	auto inner = message_content_init();
	inner->proplist.set(PR_MESSAGE_CLASS, "IPM.Note");
	inner->proplist.set(PR_SUBJECT, "inner subject");
	inner->proplist.set(PR_BODY, "inner body");
	auto atx = ve_new_attachment(mct.get());
	uint32_t method = ATTACH_EMBEDDED_MSG;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_DISPLAY_NAME, "fwddesc");
	atx->set_embedded_internal(inner);

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: message/rfc822") != nullptr);
	assert(strstr(ostr.c_str(), "Subject: inner subject") != nullptr);
	assert(strstr(ostr.c_str(), "inner body") != nullptr);
	/* Part headers built before the recursion must survive it */
	assert(strstr(ostr.c_str(), "Content-Description: fwddesc") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Disposition: attachment") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_received()
{
	static constexpr char hdrs[] =
		"Received: from a.example.org by b.example.org;"
		" Tue, 1 Dec 2026 10:00:00 +0100\r\n"
		"X-Mid: one\r\n"
		"Received: from c.example.org\r\n"
		"\tby a.example.org; Tue, 1 Dec 2026 09:00:00 +0100\r\n"
		"Subject: other\r\n\r\n";
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	mct->proplist.set(PR_BODY, "outer");
	mct->proplist.set(PR_TRANSPORT_MESSAGE_HEADERS, hdrs);
	auto inner = message_content_init();
	inner->proplist.set(PR_MESSAGE_CLASS, "IPM.Note");
	inner->proplist.set(PR_SUBJECT, "inner subject");
	inner->proplist.set(PR_BODY, "inner body");
	inner->proplist.set(PR_TRANSPORT_MESSAGE_HEADERS, hdrs);
	auto atx = ve_new_attachment(mct.get());
	uint32_t method = ATTACH_EMBEDDED_MSG;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->set_embedded_internal(inner);

	auto vmsg = vmime::make_shared<vmime::message>();
	assert(cvt.mapi_to_inet(*mct, vmsg) == ecSuccess);
	auto ostr = vmsg->generate();
	static constexpr char rcvd[] =
		"Received: from a.example.org by b.example.org;"
		" Tue, 1 Dec 2026 10:00:00 +0100\r\n"
		"Received: from c.example.org\r\n"
		"\tby a.example.org; Tue, 1 Dec 2026 09:00:00 +0100\r\n";
	auto p = ostr.find("Content-Type: message/rfc822");
	assert(p != ostr.npos);
	assert(ostr.rfind("Received:", p) == ostr.npos);
	p = ostr.find("\r\n\r\n", p);
	assert(p != ostr.npos);
	assert(ostr.compare(p + 4, strlen(rcvd), rcvd) == 0);
	assert(ostr.find("X-Mid") == ostr.npos);

	MAIL m;
	assert(m.refonly_parse(ostr.c_str(), ostr.size()));
	oxcmail_converter icvt;
	icvt.alloc = g_alloc;
	icvt.get_propids = ee_get_propids;
	auto mc = icvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr && atl->count == 1);
	auto emb = atl->pplist[0]->pembedded;
	assert(emb != nullptr);
	auto dlv = emb->proplist.get<const uint64_t>(PR_MESSAGE_DELIVERY_TIME);
	assert(dlv != nullptr && *dlv == rop_util_unix_to_nttime(1796115600));
	return EXIT_SUCCESS;
}

static int vexport_depth_cap()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	mct->proplist.set(PR_BODY, "level0");
	auto cur = mct.get();
	for (unsigned int i = 0; i < 9; ++i) {
		auto inner = message_content_init();
		inner->proplist.set(PR_MESSAGE_CLASS, "IPM.Note");
		inner->proplist.set(PR_BODY, "deeper");
		auto atx = ve_new_attachment(cur);
		uint32_t method = ATTACH_EMBEDDED_MSG;
		atx->proplist.set(PR_ATTACH_METHOD, &method);
		atx->set_embedded_internal(inner);
		cur = inner;
	}
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "suppressed upon sending") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_tnef()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	/* IPM.TaskRequest has no MIME representation -> winmail.dat */
	props.set(PR_MESSAGE_CLASS, "IPM.TaskRequest");
	props.set(PR_BODY, "task text");
	static const char correl[] = "<correl@ex.de>";
	const BINARY ckey = {std::size(correl), {deconst(correl)}}; /* incl. NUL */
	props.set(PR_TNEF_CORRELATION_KEY, &ckey);

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/mixed") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: application/ms-tnef") != nullptr);
	assert(strstr(ostr.c_str(), "name=winmail.dat") != nullptr ||
	       strstr(ostr.c_str(), "name=\"winmail.dat\"") != nullptr);
	assert(strstr(ostr.c_str(), "filename=winmail.dat") != nullptr ||
	       strstr(ostr.c_str(), "filename=\"winmail.dat\"") != nullptr);
	/* Trailing NUL of the correlation key must not leak into the header */
	assert(strstr(ostr.c_str(), "X-MS-TNEF-Correlator: <correl@ex.de>\r\n") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_mfn()
{
	/* Forward notifications travel as TNEF, keeping their named properties */
	const PROPERTY_NAME xn[] = {
		{MNID_ID, PSETID_Meeting, PidLidGlobalObjectId},
		{MNID_ID, PSETID_Appointment, PidLidForwardNotificationRecipients},
	};
	const PROPNAME_ARRAY na = {std::size(xn), deconst(xn)};
	PROPID_ARRAY ids;
	assert(ee_get_propids(&na, &ids) && ids.size() == 2);
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	static const char goid_data[] = "goid";
	const BINARY goid = {4, {deconst(goid_data)}};
	static const char rcpts_data[] = "\x01\0\0\0\0\0\0\0\xff";
	const BINARY rcpts = {9, {deconst(rcpts_data)}};
	props.set(PR_MESSAGE_CLASS, "IPM.Schedule.Meeting.Notification.Forward");
	props.set(PR_SENT_REPRESENTING_ADDRTYPE, "SMTP");
	props.set(PR_SENT_REPRESENTING_EMAIL_ADDRESS, "b@d.at");
	props.set(PR_SENT_REPRESENTING_SMTP_ADDRESS, "b@d.at");
	props.set(PROP_TAG(PT_BINARY, ids[0]), &goid);
	props.set(PROP_TAG(PT_BINARY, ids[1]), &rcpts);

	auto vmsg = vmime::make_shared<vmime::message>();
	assert(cvt.mapi_to_inet(*mct, vmsg) == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "application/ms-tnef") != nullptr);
	MAIL m;
	assert(m.refonly_parse(ostr.c_str(), ostr.size()));
	auto mc = cvt.inet_to_mapi(m);
	assert(mc != nullptr);
	auto cls = mc->proplist.get<const char>(PR_MESSAGE_CLASS);
	assert(cls != nullptr && strcmp(cls, "IPM.Schedule.Meeting.Notification.Forward") == 0);
	auto bin = mc->proplist.get<const BINARY>(PROP_TAG(PT_BINARY, ids[0]));
	assert(bin != nullptr && bin->cb == 4 && memcmp(bin->pv, "goid", 4) == 0);
	bin = mc->proplist.get<const BINARY>(PROP_TAG(PT_BINARY, ids[1]));
	assert(bin != nullptr && bin->cb == rcpts.cb && memcmp(bin->pv, rcpts.pv, rcpts.cb) == 0);
	return EXIT_SUCCESS;
}

static int vexport_dataless_attachment()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	mct->proplist.set(PR_BODY, "x");
	auto atx = ve_new_attachment(mct.get());
	uint32_t method = ATTACH_BY_REFERENCE;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_MIME_TAG, "application/pdf");
	atx->proplist.set(PR_ATTACH_LONG_FILENAME, "ref.pdf");

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	/* No content, but the part still says what it would have been */
	assert(strstr(ostr.c_str(), "Content-Type: application/pdf") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Disposition: attachment; filename=ref.pdf") != nullptr ||
	       strstr(ostr.c_str(), "filename=ref.pdf") != nullptr);
	return EXIT_SUCCESS;
}

static int vexport_filename_utf8()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	mct->proplist.set(PR_BODY, "x");
	auto atx = ve_new_attachment(mct.get());
	const BINARY blob = {3, {deconst("abc")}};
	uint32_t method = ATTACH_BY_VALUE;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_DATA_BIN, &blob);
	atx->proplist.set(PR_ATTACH_LONG_FILENAME, "Grüße.txt");
	atx->proplist.set(PR_DISPLAY_NAME, "Grüße");

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	/* Non-ASCII metadata must be labeled UTF-8, not the process locale */
	assert(strstr(ostr.c_str(), "utf-8''Gr%C3%BC%C3%9Fe.txt") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Description: =?utf-8?") != nullptr);
	assert(strstr(ostr.c_str(), "ANSI_X3.4") == nullptr);
	return EXIT_SUCCESS;
}

static int vexport_body_fallback()
{
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;

	/* html_only requested, but only plaintext available */
	props.set(PR_BODY, "plain only");
	cvt.body_type = oxcmail_body::html_only;
	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: text/plain") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: multipart/") == nullptr);

	/* plain_only requested, but only HTML available */
	props.erase(PR_BODY);
	const BINARY bin_html = {11, {deconst("<p>htm</p> ")}};
	props.set(PR_HTML, &bin_html);
	cvt.body_type = oxcmail_body::plain_only;
	err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: text/html") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: multipart/") == nullptr);
	return EXIT_SUCCESS;
}

static int vexport_calendar()
{
	auto cvt = ve_converter();
	/* Same appointment shape as ical_export_1, ids via staticnpmap */
	const PROPERTY_NAME pn[] = {
		{MNID_ID, PSETID_Appointment, PidLidAppointmentStartWhole},
		{MNID_ID, PSETID_Appointment, PidLidAppointmentEndWhole},
	};
	const PROPNAME_ARRAY pna = {std::size(pn), deconst(pn)};
	PROPID_ARRAY ids;
	assert(ee_get_propids(&pna, &ids));

	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	static constexpr uint64_t v_time = 0x1dabd02f773da00;
	props.set(PR_MESSAGE_CLASS, "IPM.Appointment");
	props.set(PR_BODY, "appt text");
	props.set(PR_START_DATE, &v_time);
	props.set(PR_END_DATE, &v_time);
	props.set(PROP_TAG(PT_SYSTIME, ids[0]), &v_time);
	props.set(PROP_TAG(PT_SYSTIME, ids[1]), &v_time);

	auto vmsg = vmime::make_shared<vmime::message>();
	auto err = cvt.mapi_to_inet(*mct, vmsg);
	assert(err == ecSuccess);
	auto ostr = vmsg->generate();
	assert(strstr(ostr.c_str(), "Content-Type: multipart/alternative") != nullptr);
	assert(strstr(ostr.c_str(), "Content-Type: text/calendar") != nullptr);
	/* The part must carry the serialized iCal, not just the method */
	assert(strstr(ostr.c_str(), "BEGIN:VCALENDAR") != nullptr);
	assert(strstr(ostr.c_str(), "END:VCALENDAR") != nullptr);
	return EXIT_SUCCESS;
}

namespace {
struct pgp_block {
	char ct_type[20]{}, ct_protocol[28]{}, msg_class[36]{};
	char gpgol_class[36]{}, infopath_class[51]{};
	const char *payload = nullptr;
};
}

static int openpgp_roundtrip3(message_content &mc, oxcmail_converter &cvt,
    const pgp_block &ct_info, const char *out_class)
{
	assert(mc.proplist.set(PR_MESSAGE_CLASS, out_class) == ecSuccess);
	auto output = vmime::make_shared<vmime::message>();
	assert(cvt.mapi_to_inet(mc, output) == ecSuccess);
	auto &vhdr = *output->getHeader();
	auto phf = vmime::dynamicCast<vmime::contentTypeField>(vhdr.ContentType());
	assert(phf->getValue()->generate() == ct_info.ct_type);
	assert(vhdr.findField("Bcc") == nullptr);
	auto param = phf->findParameter("protocol");
	assert(param != nullptr && param->getValue().generate() == ct_info.ct_protocol);
	/* The signature covers these bytes; they must not be re-serialized. */
	auto wire = output->generate();
	assert(wire.find(ct_info.payload) != std::string::npos);

	MAIL reparsed;
	assert(reparsed.refonly_parse(wire.data(), wire.size()));
	auto first = reparsed.get_head()->get_child();
	assert(first != nullptr);
	auto second = first->get_sibling();
	assert(second != nullptr && second->get_sibling() == nullptr);
	/* RFC 3156 §4 and §5 */
	auto control = strcmp(ct_info.ct_type, "multipart/signed") == 0 ? second : first;
	assert(strcasecmp(control->content_type, ct_info.ct_protocol) == 0);
	return EXIT_SUCCESS;
}

static int openpgp_roundtrip2(const pgp_block &ct_info)
{
	const std::string payload = ct_info.payload;
	auto data = std::string("From: sender@example.org\r\nTo: recipient@example.org\r\nBcc: hidden@example.org\r\n"
		"Subject: OpenPGP transport\r\nMIME-Version: 1.0\r\nContent-Type: ") +
		ct_info.ct_type + "; protocol=\"" + ct_info.ct_protocol +
		"\"; boundary=\"pgp-boundary\"\r\n\r\n" + payload;
	MAIL source;
	assert(source.refonly_parse(data.data(), data.size()));
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.get_propname = [](uint16_t id, PROPERTY_NAME **out) STATIC_IN_CXX23 -> BOOL {
		auto entry = static_namedprop_map.fwd.find(PROP_TAG(PT_UNSPECIFIED, id));
		if (entry == static_namedprop_map.fwd.end())
			return false;
		*out = static_cast<PROPERTY_NAME *>(g_alloc(sizeof(PROPERTY_NAME)));
		if (*out == nullptr)
			return false;
		**out = static_cast<PROPERTY_NAME>(entry->second);
		return true;
	};
	auto mc = cvt.inet_to_mapi(source);
	assert(mc != nullptr);
	auto actual_class = mc->proplist.get<const char>(PR_MESSAGE_CLASS);
	assert(actual_class != nullptr && strcmp(actual_class, ct_info.msg_class) == 0);
	bool found_override = false;
	for (const auto &[tag, name] : static_namedprop_map.fwd) {
		if (name.kind != MNID_STRING || name.name != "GpgOL Msg Class")
			continue;
		auto value = mc->proplist.get<const char>(CHANGE_PROP_TYPE(tag, PT_STRING8));
		assert(value != nullptr && strcmp(value, ct_info.gpgol_class) == 0);
		found_override = true;
	}
	assert(found_override);
	bool has_bcc = false;
	for (const auto &recipient : *mc->children.prcpts) {
		auto type = recipient.get<const uint32_t>(PR_RECIPIENT_TYPE);
		has_bcc |= type != nullptr && *type == MAPI_BCC;
	}
	assert(has_bcc);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr && atl->count == 1);
	auto &aprops = atl->pplist[0]->proplist;
	auto tag = aprops.get<const char>(PR_ATTACH_MIME_TAG);
	assert(tag != nullptr && strcmp(tag, ct_info.ct_type) == 0);
	auto bin = aprops.get<const BINARY>(PR_ATTACH_DATA_BIN);
	assert(bin != nullptr && bin->cb > payload.size());
	assert(memcmp(bin->pc + bin->cb - payload.size(), payload.data(), payload.size()) == 0);

	auto ret = openpgp_roundtrip3(*mc, cvt, ct_info, ct_info.msg_class);
	if (ret != EXIT_SUCCESS)
		return ret;
	return openpgp_roundtrip3(*mc, cvt, ct_info, ct_info.infopath_class);
}

static int openpgp_roundtrip()
{
	/*
	 * Packet contents are opaque here. Verify byte preservation, MIME
	 * mapping and GpgOL's transport classes independently of a crypto
	 * engine.
	 */
	static constexpr pgp_block info[] = {{
		"multipart/signed", "application/pgp-signature",
		"IPM.Note.SMIME.MultipartSigned",
		"IPM.Note.GpgOL.MultipartSigned",
		"IPM.Note.InfoPathForm.GpgOLS.SMIME.MultipartSigned",

		"--pgp-boundary\r\nContent-Type: text/plain;\r\n\tcharset=utf-8\r\n"
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
		"First line=20\r\nSecond =C3=A4 line\r\n\r\n"
		"--pgp-boundary\r\nContent-Type: application/pgp-signature\r\n\r\n"
		"-----BEGIN PGP SIGNATURE-----\r\n\r\nopaque-signature\r\n-----END PGP SIGNATURE-----\r\n"
		"--pgp-boundary--\r\n",
	},
	{
		"multipart/encrypted", "application/pgp-encrypted",
		"IPM.Note.GpgOL.MultipartEncrypted",
		"IPM.Note.GpgOL.MultipartEncrypted",
		"IPM.Note.InfoPathForm.GpgOL.SMIME.MultipartSigned",

		"--pgp-boundary\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n"
		"--pgp-boundary\r\nContent-Type: application/octet-stream\r\n\r\n"
		"-----BEGIN PGP MESSAGE-----\r\n\r\nopaque-ciphertext\r\n-----END PGP MESSAGE-----\r\n"
		"--pgp-boundary--\r\n",
	}};
	auto ret = openpgp_roundtrip2(info[0]);
	return ret == EXIT_SUCCESS ? openpgp_roundtrip2(info[1]) : ret;
}

static int openpgp_legacy_layout()
{
	/*
	 * Older converters stored OpenPGP parts as body and attachments. GpgOL
	 * still reclasses such messages, which must then export as regular
	 * mail instead of the OXOSMIME placeholder.
	 */
	static constexpr struct {
		const char *mclass, *data, *marker;
		unsigned int attachments;
	} cases[] = {
		{"IPM.Note.GpgOL.MultipartSigned",
		 "From: sender@example.org\r\nTo: recipient@example.org\r\n"
		 "Subject: legacy signed\r\nMIME-Version: 1.0\r\n"
		 "Content-Type: multipart/mixed; boundary=\"legacy\"\r\n\r\n"
		 "--legacy\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
		 "Signed body text\r\n"
		 "--legacy\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n"
		 "Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n"
		 "-----BEGIN PGP SIGNATURE-----\r\n\r\nopaque-signature\r\n-----END PGP SIGNATURE-----\r\n"
		 "--legacy--\r\n", "Signed body text", 1},
		{"IPM.Note.GpgOL.MultipartEncrypted",
		 "From: sender@example.org\r\nTo: recipient@example.org\r\n"
		 "Subject: legacy encrypted\r\nMIME-Version: 1.0\r\n"
		 "Content-Type: multipart/mixed; boundary=\"legacy\"\r\n\r\n"
		 "--legacy\r\nContent-Type: application/pgp-encrypted; name=\"version.asc\"\r\n"
		 "Content-Disposition: attachment; filename=\"version.asc\"\r\n\r\nVersion: 1\r\n"
		 "--legacy\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n"
		 "Content-Disposition: attachment; filename=\"encrypted.asc\"\r\n\r\n"
		 "-----BEGIN PGP MESSAGE-----\r\n\r\nopaque-ciphertext\r\n-----END PGP MESSAGE-----\r\n"
		 "--legacy--\r\n", "encrypted.asc", 2},
	};
	for (const auto &c : cases) {
		MAIL source;
		assert(source.refonly_parse(c.data, strlen(c.data)));
		oxcmail_converter cvt;
		cvt.alloc = g_alloc;
		cvt.get_propids = ee_get_propids;
		auto mc = cvt.inet_to_mapi(source);
		assert(mc != nullptr);
		auto atl = mc->children.pattachments;
		assert(atl != nullptr && atl->count == c.attachments);
		assert(mc->proplist.set(PR_MESSAGE_CLASS, c.mclass) == ecSuccess);
		auto output = vmime::make_shared<vmime::message>();
		assert(cvt.mapi_to_inet(*mc, output) == ecSuccess);
		auto head = output->getHeader();
		assert(head != nullptr);
		vmime::mediaType mt_mixed(vmime::mediaTypes::MULTIPART, vmime::mediaTypes::MULTIPART_MIXED);
		assert(output->getBody()->getContentType() == mt_mixed);
		auto text = vmail_to_string(*output);
		assert(text.find("[Message is not a valid OXOSMIME message") == std::string::npos);
		assert(text.find(c.marker) != std::string::npos);
	}
	return EXIT_SUCCESS;
}

static int openpgp_unwrap_signed()
{
	static constexpr char data[] =
		"From: sender@example.org\r\nTo: recipient@example.org\r\n"
		"Subject: signed\r\nMIME-Version: 1.0\r\n"
		"Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; "
		"micalg=pgp-sha256; boundary=\"sig\"\r\n\r\n"
		"--sig\r\nContent-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n"
		"--inner\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
		"Readable body\r\n"
		"--inner\r\nContent-Type: application/pdf; name=\"doc.pdf\"\r\n"
		"Content-Disposition: attachment; filename=\"doc.pdf\"\r\n"
		"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n"
		"--inner--\r\n"
		"--sig\r\nContent-Type: application/pgp-signature\r\n\r\n"
		"-----BEGIN PGP SIGNATURE-----\r\n\r\nopaque\r\n-----END PGP SIGNATURE-----\r\n"
		"--sig--\r\n";
	MAIL source;
	assert(source.refonly_parse(data, strlen(data)));
	oxcmail_converter cvt;
	cvt.alloc = g_alloc;
	cvt.get_propids = ee_get_propids;
	cvt.unwrap_smime_clearsigned = true;
	auto mc = cvt.inet_to_mapi(source);
	assert(mc != nullptr);
	auto cls = mc->proplist.get<const char>(PR_MESSAGE_CLASS);
	assert(cls == nullptr || strcmp(cls, "IPM.Note") == 0);
	auto body = mc->proplist.get<const char>(PR_BODY);
	assert(body != nullptr && strstr(body, "Readable body") != nullptr);
	auto atl = mc->children.pattachments;
	assert(atl != nullptr && atl->count == 1);
	auto tag = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_MIME_TAG);
	assert(tag != nullptr && strcmp(tag, "application/pdf") == 0);
	return EXIT_SUCCESS;
}

static int meeting_prefixes()
{
	static constexpr struct {
		const char *loc, *key, *exp;
	} cases[] = {
		{"de", "accepted", "Angenommen: "},
		{"de-DE", "tentative", "Mit Vorbehalt angenommen: "},
		{"de_AT.UTF-8@euro", "canceled", "Abgesagt: "},
		{"fr-FR", "declined", "Refusé: "},
		{"NL", "accepted", "Geaccepteerd: "},
		{"xx_YY", "tentative", "Tentative: "},
		{"", "canceled", "Canceled: "},
		{nullptr, "newtime", "New Time Proposed: "},
		{"de", "nosuchkey", ""},
	};
	for (const auto &c : cases) {
		auto p = meeting_subject_prefix(c.loc, c.key);
		if (strcmp(p, c.exp) != 0) {
			fprintf(stderr, "meeting_subject_prefix(%s, %s) = \"%s\"\n",
			        znul(c.loc), c.key, p);
			return EXIT_FAILURE;
		}
	}
	static constexpr struct {
		const char *loc, *key, *exp;
	} labels[] = {
		{"de_DE", "sent", "Gesendet"},
		{"fr", "to", "À"},
		{"xx", "subject", "Subject"},
		{nullptr, "from", "From"},
	};
	for (const auto &c : labels) {
		auto l = forward_header_label(c.loc, c.key);
		if (l != c.exp) {
			fprintf(stderr, "forward_header_label(%s, %s) = \"%s\"\n",
			        znul(c.loc), c.key, l.c_str());
			return EXIT_FAILURE;
		}
	}
	return EXIT_SUCCESS;
}

static size_t hf_longest(std::string_view s)
{
	size_t max = 0;
	for (size_t e; (e = s.find("\r\n")) != s.npos; s.remove_prefix(e + 2))
		max = std::max(max, e);
	return std::max(max, s.size());
}

static size_t hf_longest_ew(std::string_view s)
{
	size_t max = 0;
	for (size_t p; (p = s.find("=?")) != s.npos; ) {
		auto q = s.find('?', p + 2);
		if (q == s.npos || q + 2 >= s.size() || s[q+2] != '?') {
			s.remove_prefix(p + 2);
			continue;
		}
		auto e = s.find("?=", q + 3);
		if (e == s.npos)
			break;
		max = std::max(max, e + 2 - p);
		s.remove_prefix(e + 2);
	}
	return max;
}

static bool hf_same_digest(const MAIL &a, const MAIL &b)
{
	Json::Value da, db;
	if (a.make_digest(da) < 0 || b.make_digest(db) < 0)
		return false;
	return da == db;
}

/* Folded values stay in the head verbatim, but readers see them unfolded */
static int hdrfold_verbatim()
{
	vmime::mailboxList mbl;
	for (unsigned int i = 0; i < 60; ++i) {
		auto n = std::to_string(i);
		mbl.appendMailbox(vmime::make_shared<vmime::mailbox>(
			vmime::text("Doe, John " + n, vmime::charsets::UTF_8),
			vmime::emailAddress("john.doe" + n + "@example.com")));
	}
	std::string refs;
	for (unsigned int i = 0; i < 20; ++i)
		refs += "<" + std::to_string(i) + ".abcdefghijklmnop@example.org> ";
	vmime::messageIdSequence mis;
	mis.parse(refs);
	vmime::text subj("Einladung zum Termin nächste Woche Mittwoch um 10 Uhr "
		"im großen Besprechungsraum, bitte Unterlagen für Q3 mitbringen",
		vmime::charsets::UTF_8);
	const std::pair<const char *, std::string> fields[] = {
		{"To", vmail_fold(mbl, 4)},
		{"References", vmail_fold(mis, 12, true)},
		{"Subject", vmail_fold(subj, 9)},
		{"In-Reply-To", "\r\n <19.abcdefghijklmnop@example.org>"},
		{"X-Odd", "a\\\r\n b \\\\\r\n\tc"},
	};

	MAIL mail;
	auto head = mail.add_head();
	assert(head != nullptr);
	assert(head->set_content_type("text/plain"));
	for (const auto &[k, v] : fields)
		assert(head->set_field(k, std::string(v)));
	assert(head->write_content("x\r\n", 3, mime_encoding::none));
	std::string eml;
	assert(mail.to_str(eml) == 0);
	assert(mail.get_length() == static_cast<ssize_t>(eml.size()));
	MAIL back;
	assert(back.refonly_parse(eml.c_str(), eml.size()));
	for (const auto &[k, v] : fields) {
		assert(eml.find(std::string(k) + ": " + v + "\r\n") != eml.npos);
		auto bv = back.get_head()->get_field(k);
		assert(bv != nullptr && mime_unfold(*bv) == mime_unfold(v));
	}
	assert(hf_same_digest(mail, back));

	Json::Value digest;
	assert(mail.make_digest(digest) > 0);
	digest["file"] = "x";
	MJSON mj;
	assert(mj.load_from_json(digest));
	std::string env;
	assert(mj.fetch_envelope("utf-8", env) == 0);
	assert(env.find_first_of("\r\n") == env.npos);
	return EXIT_SUCCESS;
}

/* A forwarded mail keeps its head byte for byte */
static int fwd_prepend()
{
	std::string eml = "From: a@example.com\r\nTo: ", to;
	for (unsigned int i = 0; i < 60; ++i) {
		auto n = "<rcpt" + std::to_string(i) + "@example.com>";
		eml += i > 0 ? ",\r\n " + n : n;
		to += i > 0 ? ", " + n : n;
	}
	eml += "\r\nDelivered-To: owner@example.com\r\nSubject: x\r\n\r\nbody\r\n";
	std::string pre = "Delivered-To: fwd@example.net\r\n"
	                  "Delivered-To: owner@example.com\r\n";
	MAIL mail;
	{
		auto tmp = eml;
		assert(mail.refonly_parse_prepended(pre, tmp.data(), tmp.size()));
		tmp.assign(tmp.size(), '\0');
	}
	auto head = mail.get_head();
	assert(head != nullptr && !head->head_touched);
	std::string out;
	assert(mail.to_str(out) == 0);
	assert(out == pre + eml);
	assert(head->get_field_num("Delivered-To") == 3);
	std::string v;
	assert(head->search_field("Delivered-To", 0, v) && v == "fwd@example.net");
	assert(head->search_field("Delivered-To", 1, v) && v == "owner@example.com");
	assert(head->search_field("Delivered-To", 2, v) && v == "owner@example.com");
	auto tv = head->get_field("To");
	assert(tv != nullptr && *tv == to);
	return EXIT_SUCCESS;
}

static int hdrfold_export()
{
	static constexpr const char *names[] = {
		"Doe, John", "Meier, Hans \"Hansi\"", "IT \\ Support",
		"Müller, Jürgen", nullptr, "Doe,  John",
		"Αλέξανδρος Παπαδόπουλος-Κωνσταντινίδης (Λογιστήριο Θεσσαλονίκης)",
		"Somebody With A Rather Long Display Name Here",
	};
	static constexpr char subject[] =
		"Einladung zum Termin nächste Woche Mittwoch um 10 Uhr im großen "
		"Besprechungsraum, bitte Unterlagen für Q3 mitbringen";
	/* the backslash must survive a fold next to it */
	static constexpr char topic[] =
		"Ablage Vertrieb Nord und Sued Einkauf \\ Übergabeprotokoll";
	static constexpr char fname[] =
		"日本語のファイル名はとても長いので"
		"分割されなければなりません.txt";
	static constexpr char fname2[] =
		"Angebot Firma Mustermann GmbH 2026-09-23.pdf";
	static constexpr char cloc[] =
		"file:///C:/Users/Erika Mustermann/Documents/Angebote und "
		"Rechnungen/2026/Angebot Firma Mustermann GmbH 2026-09-23.pdf";
	static constexpr char agent[] =
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Microsoft Outlook "
		"16.0.17928.20114 (Microsoft 365 Apps for enterprise; 64-bit) "
		"\\ de-DE";
	const std::string longlp = "rcpt5." + std::string(72, 'x');
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_BODY, "x");
	props.set(PR_SUBJECT, subject);
	props.set(PR_CONVERSATION_TOPIC, topic);
	std::string refs;
	for (unsigned int i = 0; i < 20; ++i)
		refs += (i > 0 ? " <" : "<") + std::to_string(i) +
		        ".abcdefghijklmnop@example.org>";
	props.set(PR_INTERNET_REFERENCES, refs.c_str());
	props.set(PR_IN_REPLY_TO_ID, "<19.abcdefghijklmnop@example.org>");
	const PROPERTY_NAME pn[] = {
		{MNID_STRING, PS_PUBLIC_STRINGS, 0, deconst("Keywords")},
		{MNID_STRING, PS_INTERNET_HEADERS, 0, deconst("User-Agent")},
	};
	const PROPNAME_ARRAY pna = {std::size(pn), deconst(pn)};
	PROPID_ARRAY ids;
	assert(ee_get_propids(&pna, &ids));
	/* the first ends at column 78 unless the comma is accounted for */
	char kw0[] = "Abteilungen Vertrieb Nord und Sued Kundenprojekte "
	             "Jahresplanung 2026",
	     kw1[] = "Projektübersicht", kw2[] = "Quartalsabschluss Q3",
	     kw3[] = "Vertraulich und nur für den internen Gebrauch bestimmt",
	     kw4[] = "Kundennummer-2026-0000123456-Vertriebsgebiet-"
	             "Nord-Sued-Ost-West";
	char *kwv[] = {kw0, kw1, kw2, kw3, kw4};
	const STRING_ARRAY kw = {std::size(kwv), kwv};
	props.set(PROP_TAG(PT_MV_UNICODE, ids[0]), &kw);
	props.set(PROP_TAG(PT_UNICODE, ids[1]), agent);
	for (unsigned int i = 0; i < 64; ++i) {
		auto smtp = (i == 5 ? longlp : "rcpt" + std::to_string(i)) +
		            "@example.com";
		assert(ve_new_rcpt(mct.get(), i % 4 == 3 ? MAPI_CC : MAPI_TO,
		       names[i % std::size(names)], smtp.c_str()) != nullptr);
	}
	auto atx = ve_new_attachment(mct.get());
	const BINARY blob = {3, {deconst("abc")}};
	uint32_t method = ATTACH_BY_VALUE;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_DATA_BIN, &blob);
	atx->proplist.set(PR_ATTACH_LONG_FILENAME, fname);
	atx->proplist.set(PR_DISPLAY_NAME, fname);
	uint64_t nt = 134030000000000000ULL;
	atx->proplist.set(PR_CREATION_TIME, &nt);
	atx->proplist.set(PR_LAST_MODIFICATION_TIME, &nt);
	atx = ve_new_attachment(mct.get());
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_DATA_BIN, &blob);
	atx->proplist.set(PR_ATTACH_LONG_FILENAME, fname2);
	atx->proplist.set(PR_ATTACH_CONTENT_LOCATION, cloc);

	auto vmail = vmime::make_shared<vmime::message>();
	assert(cvt.mapi_to_inet(*mct, vmail) == ecSuccess);
	auto eml = vmail_to_string(*vmail);
	/* the long address cannot be split and is alone on its line */
	auto lline = "\r\n <" + longlp + "@example.com>,\r\n";
	auto hv = eml;
	auto pos = hv.find(lline);
	assert(pos != hv.npos);
	hv.erase(pos, lline.size() - 2);
	if (vmail_default_genctx().getWrapMessageId())
		assert(hf_longest(hv) <= 78);
	assert(hf_longest_ew(eml) <= 75);
	assert(eml.find("\t\r\n") == eml.npos);
	assert(eml.find("\r\n  <") == eml.npos);
	std::string qf = std::string("=\"") + fname2 + "\"";
	assert(eml.find(" filename" + qf) != eml.npos);

	MAIL back;
	assert(back.refonly_parse(eml.c_str(), eml.size()));
	auto mc = cvt.inet_to_mapi(back);
	assert(mc != nullptr);
	auto s = mc->proplist.get<const char>(PR_SUBJECT);
	assert(s != nullptr && strcmp(s, subject) == 0);
	s = mc->proplist.get<const char>(PR_CONVERSATION_TOPIC);
	assert(s != nullptr && strcmp(s, topic) == 0);
	s = mc->proplist.get<const char>(PR_INTERNET_REFERENCES);
	assert(s != nullptr && refs == s);
	s = mc->proplist.get<const char>(PROP_TAG(PT_UNICODE, ids[1]));
	assert(s != nullptr && strcmp(s, agent) == 0);
	auto kwb = mc->proplist.get<const STRING_ARRAY>(PROP_TAG(PT_MV_UNICODE, ids[0]));
	assert(kwb != nullptr && kwb->count == kw.count);
	for (size_t i = 0; i < kw.count; ++i)
		assert(strcmp(kwb->ppstr[i], kw.ppstr[i]) == 0);
	auto rl = mc->children.prcpts;
	assert(rl != nullptr && rl->count == 64);
	for (const auto &r : *rl) {
		unsigned int i = 64;
		s = r.get<const char>(PR_SMTP_ADDRESS);
		assert(s != nullptr && sscanf(s, "rcpt%u", &i) == 1 && i < 64);
		assert(i != 5 || strcmp(s, (longlp + "@example.com").c_str()) == 0);
		auto type = r.get<const uint32_t>(PR_RECIPIENT_TYPE);
		uint32_t want = i % 4 == 3 ? MAPI_CC : MAPI_TO;
		assert(type != nullptr && *type == want);
		auto dn = names[i % std::size(names)];
		s = r.get<const char>(PR_DISPLAY_NAME);
		assert(dn == nullptr || (s != nullptr && strcmp(s, dn) == 0));
	}
	auto atl = mc->children.pattachments;
	assert(atl != nullptr && atl->count == 2);
	s = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_LONG_FILENAME);
	assert(s != nullptr && strcmp(s, fname) == 0);
	s = atl->pplist[0]->proplist.get<const char>(PR_DISPLAY_NAME);
	assert(s != nullptr && strcmp(s, fname) == 0);
	s = atl->pplist[1]->proplist.get<const char>(PR_ATTACH_LONG_FILENAME);
	assert(s != nullptr && strcmp(s, fname2) == 0);
	s = atl->pplist[1]->proplist.get<const char>(PR_ATTACH_CONTENT_LOCATION);
	assert(s != nullptr && strcmp(s, cloc) == 0);
	return EXIT_SUCCESS;
}

static int hdr_long_values()
{
	static constexpr char fname[] = "quote\"back\\slash.txt";
	const std::string subject = "x " + std::string(1200, 'a');
	std::string refs, exp_refs;
	for (unsigned int i = 0; i < 100; ++i) {
		auto id = "<" + std::to_string(i) + "@example.org>";
		refs += (i > 0 ? " " : "") + id;
		exp_refs += (i > 0 ? " " : "") + id;
	}
	auto cvt = ve_converter();
	message_content_ptr mct(message_content_init());
	auto &props = mct->proplist;
	props.set(PR_BODY, "x");
	props.set(PR_SUBJECT, subject.c_str());
	props.set(PR_INTERNET_REFERENCES, refs.c_str());
	auto atx = ve_new_attachment(mct.get());
	const BINARY blob = {3, {deconst("abc")}};
	uint32_t method = ATTACH_BY_VALUE;
	atx->proplist.set(PR_ATTACH_METHOD, &method);
	atx->proplist.set(PR_ATTACH_DATA_BIN, &blob);
	atx->proplist.set(PR_ATTACH_LONG_FILENAME, fname);
	auto vmail = vmime::make_shared<vmime::message>();
	assert(cvt.mapi_to_inet(*mct, vmail) == ecSuccess);
	auto eml = vmail_to_string(*vmail);
	assert(hf_longest(eml) <= 998);
	assert(hf_longest_ew(eml) <= 75);
	assert(eml.find("filename=\"quote\\\"back\\\\slash.txt\"") != eml.npos);
	/* References folds between the ids although Content-ID does not wrap */
	auto v = vmail->getHeader()->References();
	assert(v != nullptr);
	std::string rv;
	vmime::utility::outputStreamStringAdapter rvs(rv);
	v->generate(vmail_default_genctx(), rvs);
	assert(hf_longest(rv) <= 78);
	for (size_t p; (p = rv.find("\r\n ")) != rv.npos; )
		rv.replace(p, 3, " ");
	assert(rv == "References: " + exp_refs);

	MAIL back;
	assert(back.refonly_parse(eml.c_str(), eml.size()));
	auto mc = cvt.inet_to_mapi(back);
	assert(mc != nullptr);
	/* the importer keeps 255 characters */
	auto s = mc->proplist.get<const char>(PR_SUBJECT);
	assert(s != nullptr && s == subject.substr(0, 255));
	auto atl = mc->children.pattachments;
	assert(atl != nullptr && atl->count == 1);
	/* complete, with the reserved characters replaced by the importer */
	s = atl->pplist[0]->proplist.get<const char>(PR_ATTACH_LONG_FILENAME);
	assert(s != nullptr && strcmp(s, "quote_back_slash.txt") == 0);
	return EXIT_SUCCESS;
}

int main()
{
	mlog_init(nullptr, nullptr, LV_DEBUG, nullptr);
	textmaps_init(getenv("TEST_PATH"));
	auto ee_get_user_ids = [](const char *, unsigned int *, unsigned int *, enum display_type *) STATIC_IN_CXX23 -> bool { return false; };
	auto ee_get_domain_ids = [](const char *, unsigned int *, unsigned int *) STATIC_IN_CXX23 -> bool { return false; };
	auto ee_userid_to_name = [](unsigned int, std::string &) STATIC_IN_CXX23 -> ec_error_t { return ecNotFound; };
	g_show_tree = g_show_props = true;
	if (!oxcmail_init_library("x500", ee_get_user_ids, ee_get_domain_ids, ee_userid_to_name)) {
		fprintf(stderr, "oxcmail_init: unspecified error\n");
		return EXIT_FAILURE;
	}
	int ret = EXIT_SUCCESS;
#define E(f) {#f, f}
	static constexpr struct {
		const char *name;
		int (*fct)();
	} tests[] = {
		E(excess_attachment), E(nested_boundary_prefix),
		E(raw_8bit_filename),
		E(select_parts_1), E(select_parts_1a),
		E(ical_meeting_attendees),
		E(select_parts_2), E(select_parts_3), E(select_parts_4),
		E(select_parts_5), E(select_parts_6), E(select_parts_7),
		E(ical_export_1), E(ical_export_2), E(ical_reply_identity),
		E(ical_reply_mail_identity), E(ical_reply_ical_identity),
		E(ical_response_class), E(ical_reply_partstat_from),
		E(ical_counter_export), E(envelope_from_fallback),
		E(ical_reply_no_from),
		E(ical_export_exception), E(ical_export_allday_exception),
		E(ical_allday_hint), E(ical_allday_date_zone),
		E(ical_standalone_occurrence),
		E(hdrparse_1), E(import_autoforwarded), E(import_message_flag),
		E(vcard_tel_types), E(vcard_escaped_values), E(vcard_photo), E(vcard_dates),
		E(vcard_fileas_categories),
		E(vexport_head), E(vexport_simple_body), E(vexport_image),
		E(vexport_inline_image), E(vexport_recipients),
		E(vexport_sched_delegate),
		E(vexport_headers), E(vexport_internet_headers),
		E(vexport_sharing_class), E(vexport_opaque_headers),
		E(vexport_dsn), E(vexport_mdn), E(vexport_smime),
		E(vexport_embedded), E(vexport_received),
		E(vexport_depth_cap), E(vexport_tnef),
		E(vexport_mfn),
		E(vexport_dataless_attachment),
		E(vexport_filename_utf8), E(vexport_body_fallback),
		E(vexport_calendar), E(openpgp_roundtrip),
		E(openpgp_legacy_layout), E(openpgp_unwrap_signed),
		E(ical_exception_roundtrip), E(ical_exception_origdate),
		E(ical_exception_inherit), E(ical_exception_overrides),
		E(ical_moved_exception_dates), E(ical_rid_other_zone),
		E(ical_dtend_other_zone),
		E(meeting_prefixes),
		E(hdrfold_verbatim), E(fwd_prepend),
		E(hdrfold_export), E(hdr_long_values),
	};
#undef E
	for (const auto &t : tests)
		if (t.fct() != EXIT_SUCCESS) {
			printf("FAIL: %s\n", t.name);
			ret = EXIT_FAILURE;
		}
	return ret;
}
