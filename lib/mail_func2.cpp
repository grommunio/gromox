// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdlib>
#include <memory>
#include <string>
#include <json/value.h>
#include <libHX/string.h>
#include <vmime/contentDispositionField.hpp>
#include <vmime/contentTypeField.hpp>
#include <vmime/generationContext.hpp>
#include <vmime/platform.hpp>
#include <vmime/utility/outputStreamStringAdapter.hpp>
#include <gromox/fileio.h>
#include <gromox/mail.hpp>
#include <gromox/mail_func.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapierr.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>

using namespace gromox;

/**
 * Render HTML document as plaintext.
 *
 * @inbuf:  input data
 * @cpid:   character set of input data (overriding any <meta> tag
 *          inside the data); use %CP_OEMCP to indicate "guess".
 * @outbuf: result variable for caller
 *
 * Returns %CP_UTF8 to indicate conversion to UTF-8 happened.
 * Returns @cpid to indicate no charset conversion happened.
 * Thus it is possible for %CP_OEMCP to be returned again if the input cpid was
 * %CP_OEMCP, which creates a situation where html_to_plain's caller may need
 * to postprocess the output.
 * Returns a negative number on error.
 */
int html_to_plain(std::string_view inbuf, cpid_t cpid, std::string &outbuf)
{
	auto cset = cpid_to_cset(cpid);
	auto s = getenv("GROMOX_HTMLTOPLAIN"); /* for testing */
	if (s == nullptr) {
		/*
		 * Automatic mode. Prefer Chawan because it handles <p
		 * align="right"> and produces the nicest <ul> lists.
		 */
		auto ret = convert_doc_with_program(inbuf, cset, outbuf, REND_CHAWAN_HTP);
		if (ret >= 0)
			return CP_UTF8;
		ret = convert_doc_with_program(inbuf, cset, outbuf, REND_PANDOC_HTP);
		if (ret >= 0)
			return CP_UTF8;
		ret = convert_doc_with_program(inbuf, cset, outbuf, REND_W3M_HTP);
		if (ret >= 0)
			return CP_UTF8;
		ret = convert_doc_with_program(inbuf, cset, outbuf, REND_SOFFICE_HTP);
		if (ret >= 0)
			return CP_UTF8;
	} else if (strcasecmp(s, "chawan") == 0) {
		return convert_doc_with_program(inbuf, cset, outbuf, REND_CHAWAN_HTP) >= 0 ? CP_UTF8 : -1;
	} else if (strcasecmp(s, "pandoc") == 0) {
		return convert_doc_with_program(inbuf, cset, outbuf, REND_PANDOC_HTP) >= 0 ? CP_UTF8 : -1;
	} else if (strcasecmp(s, "w3m") == 0) {
		return convert_doc_with_program(inbuf, cset, outbuf, REND_W3M_HTP) >= 0 ? CP_UTF8 : -1;
	} else if (strcasecmp(s, "soffice") == 0) {
		return convert_doc_with_program(inbuf, cset, outbuf, REND_SOFFICE_HTP) >= 0 ? CP_UTF8 : -1;
	}
	auto ret = html_to_plain_boring(inbuf, outbuf);
	return ret >= 0 ? cpid : ret;
}

/**
 * @rbuf: input buffer; must be UTF-8
 *        (this is normally the case, since props.get<char>(PR_BODY) is UTF-8)
 * @out:  output buffer; will be filled with UTF-8
 *        (caller may need to set PR_INTERNET_CPID=65001 [CP_UTF8] if not
 *        already done).
 *
 * It is allowed for @rbuf to point to the same object as @out.
 */
ec_error_t plain_to_html(const char *rbuf, std::string &out) try
{
	static constexpr char head[] =
		"<html><head><meta name=\"Generator\" content=\"gromox-texttohtml"
		"\">\r\n</head>\r\n<body>\r\n<pre>";
	static constexpr char footer[] = "</pre>\r\n</body>\r\n</html>";

	/*
	 * pandoc does not have any conversion from plain -> anything, we
	 * really need to do this ourselves.
	 */
	std::unique_ptr<char[], stdlib_delete> body(HX_strquote(rbuf, HXQUOTE_HTML, nullptr));
	if (body == nullptr)
		return ecMAPIOOM;
	out = std::string(head) + body.get() + footer;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ecMAPIOOM;
}

bool mime_string_to_utf8(std::string_view in, std::string &out) try
{
	auto vpctx = vmail_default_parsectx();
	vmime::text t;
	t.parse(vpctx, std::string(in));
	out = t.getConvertedText(vmime::charsets::UTF_8);
	return true;
} catch (const std::bad_alloc &) {
	return false;
} catch (const vmime::exception &) {
	/* e.g. charset_conv_error for unconvertible charsets */
	return false;
}

namespace gromox {

/**
 * Raw 8-bit parameter bytes that are not UTF-8 (RFC 6532) name no
 * charset. Exchange reads them as windows-1252, with the five bytes that
 * windows-1252 leaves undefined kept as U+0081 and so on, like Windows
 * does. Do the same rather than keep invalid UTF-8.
 */
std::string vmail_param_utf8(const vmime::word &w)
{
	static constexpr uint16_t c1[32] = {
		0x20AC, 0x81, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021,
		0x2C6, 0x2030, 0x160, 0x2039, 0x152, 0x8D, 0x17D, 0x8F,
		0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
		0x2DC, 0x2122, 0x161, 0x203A, 0x153, 0x9D, 0x17E, 0x178,
	};
	auto s = w.getConvertedText(vmime::charsets::UTF_8);
	if (utf8_valid(s.c_str()))
		return s;
	std::string out;
	for (unsigned char c : s) {
		unsigned int cp = c >= 0x80 && c < 0xA0 ? c1[c - 0x80] : c;
		if (cp < 0x80) {
			out += static_cast<char>(cp);
		} else if (cp < 0x800) {
			out += static_cast<char>(0xC0 | (cp >> 6));
			out += static_cast<char>(0x80 | (cp & 0x3F));
		} else {
			out += static_cast<char>(0xE0 | (cp >> 12));
			out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
			out += static_cast<char>(0x80 | (cp & 0x3F));
		}
	}
	return out;
}

/*
 * vmime creates its platform handler on first use and takes no lock for that.
 * Two threads starting with a message each would free the handler of the other.
 */
static void vmail_init_platform()
{
	[[maybe_unused]] static const auto handler = vmime::platform::getHandler();
}

vmime::parsingContext vmail_default_parsectx()
{
	vmail_init_platform();
	vmime::parsingContext c;
	c.setInternationalizedEmailSupport(true); /* RFC 6532 */
	return c;
}

vmime::generationContext vmail_default_genctx()
{
	vmail_init_platform();
	vmime::generationContext c;
	/*
	 * RFC 1049: First spec for Content-Type.
	 * RFC 1341 p. 40: Mentions of the name= parameter for Content-Type.
	 * RFC 1521 §7.4.1: Hint at a future Content-Disposition header.
	 * RFC 1806 (June 1995): First spec for Content-Disposition, including
	 * the filename= parameter.
	 * RFC 2184 (Aug 1997): First spec for parameter continuations and
	 * charsets (asterisk syntax).
	 *
	 * When an IMF/.eml file is passed to OL, it locally parses it and
	 * constructs a temporary MAPI message in PRIVATE_FID_ROOT.
	 *
	 * OL2010 14.0.7268.500 and OL2016 (16.0.5569.1000) MSO
	 * (16.0.5569.1003) recognize RFC 1806 but not RFC 2184/2231, despite
	 * the spec being over 10 years old at that point. OL will use
	 * PR_ATTACHMENT_DESCRIPTION or "Untitled attachment %05u", appending
	 * .dat if needed.
	 *
	 * OL2019 MSO v2312 16.0.17126.20126,
	 * OL2021 MSO v2608 16.0.20326.20072 and EXC 15.2 (2562.17) understand
	 * asterisk syntax.
	 */
	//c.setEncodedParameterValueMode(vmime::generationContext::EncodedParameterValueModes::PARAMETER_VALUE_RFC2231_AND_RFC2047);
	/*
	 * Some places Outlook is said to fail parsing `Content-ID:\n id`, but we could not
	 * retrigger that with the above versions. So...
	 */
	//c.setWrapMessageId(false);
	return c;
}

std::string vmail_to_string(const vmime::message &msg)
{
	std::string ss;
	vmime::utility::outputStreamStringAdapter adap(ss);
	msg.generate(vmail_default_genctx(), adap);
	return ss;
}

std::string vmail_to_string(const vmime::header &msg)
{
	std::string ss;
	vmime::utility::outputStreamStringAdapter adap(ss);
	msg.generate(vmail_default_genctx(), adap);
	return ss;
}

static int vmail_to_struct_digest_1(std::string_view omsg, vmime::bodyPart &part, std::string_view part_id, Json::Value &dsarray);

/**
 * @omsg:    pointer to complete original message byte stream
 * @vmsg:    broken-down representation
 * @part_id: part identifer, or empty if it's the top-level object
 * @dsarray: output
 *
 * Iterate over the set of children and analyze them recursively.
 * @vmsg is supposed to be a multipart/ container.
 */
static int vmail_to_struct_digest_C(std::string_view omsg,
    vmime::bodyPart &vmsg, std::string_view base_id,
    Json::Value &dsarray) try
{
	unsigned int part_ctr = 0;

	for (auto child : vmsg.getBody()->getChildComponents()) {
		auto part = vmime::dynamicCast<vmime::bodyPart>(child);
		if (part == nullptr)
			continue;

		std::string part_id;
		++part_ctr;
		if (base_id.empty())
			part_id = std::to_string(part_ctr);
		else
			part_id = std::string(base_id) + "." + std::to_string(part_ctr);

		auto ret = vmail_to_struct_digest_1(omsg, *part, part_id, dsarray);
		if (ret < 0)
			return ret;
	}
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return -1;
}

/**
 * @omsg:    pointer to complete original message byte stream
 * @vmsg:    broken-down representation of message or mpart
 * @part_id: part identifer, or empty if it's the top-level object
 * @dsarray: output
 */
static int vmail_to_struct_digest_1(std::string_view omsg, vmime::bodyPart &part,
    std::string_view part_id, Json::Value &dsarray) try
{
	auto &body = *part.getBody();
	if (body.getPartCount() == 0)
		return 0;

	/* only look at multipart/… objects */
	auto &entry = dsarray.append(Json::objectValue);
	entry["id"] = std::string(part_id);
	auto &hdr = *part.getHeader();
	if (auto ctf = hdr.findField<vmime::contentTypeField>(vmime::fields::CONTENT_TYPE);
	    ctf != nullptr)
		entry["ctype"] = ctf->getValue()->generate();

	/*
	 * @vmsg has no direct references/pointers into @omsg,
	 * but the offsets are in relation to what is in @omsg.
	 */
	entry["head"]   = Json::Value::Int64(hdr.getParsedOffset());
	entry["begin"]  = Json::Value::Int64(body.getParsedOffset());
	entry["length"] = Json::Value::Int64(body.getParsedLength());
	return vmail_to_struct_digest_C(omsg, part, part_id, dsarray);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return -1;
}

/**
 * @omsg:    pointer to complete original message byte stream
 * @part:    broken-down representation of message or mpart
 * @part_id: part identifer, or empty if it's the top-level object
 * @dsarray: output
 *
 * Containers are descended into; every leaf (including a message that
 * consists of just one part) gets an entry.
 */
static int vmail_to_mimes_digest(std::string_view omsg, vmime::bodyPart &part,
    std::string_view part_id, Json::Value &dsarray) try
{
	auto &body = *part.getBody();
	if (body.getPartCount() > 0) {
		unsigned int part_ctr = 0;
		for (auto child : body.getChildComponents()) {
			auto sub = vmime::dynamicCast<vmime::bodyPart>(child);
			if (sub == nullptr)
				continue;
			++part_ctr;
			std::string sub_id = part_id.empty() ? std::to_string(part_ctr) :
			                     std::string(part_id) + "." + std::to_string(part_ctr);
			auto ret = vmail_to_mimes_digest(omsg, *sub, sub_id, dsarray);
			if (ret < 0)
				return ret;
		}
		return 0;
	}

	auto &entry = dsarray.append(Json::objectValue);
	entry["id"] = std::string(part_id);
	auto &hdr = *part.getHeader();
	auto ctf = hdr.findField<vmime::contentTypeField>(vmime::fields::CONTENT_TYPE);
	if (ctf != nullptr) {
		entry["ctype"] = ctf->getValue()->generate();
	} else {
		/* RFC 2046 §5.1.5 */
		auto parent = part.getParentPart();
		auto pctf = parent != nullptr ? parent->getHeader()->findField<vmime::contentTypeField>(vmime::fields::CONTENT_TYPE) : nullptr;
		entry["ctype"] = pctf != nullptr && *pctf->getValue<vmime::mediaType>() ==
		                 vmime::mediaType(vmime::mediaTypes::MULTIPART, vmime::mediaTypes::MULTIPART_DIGEST) ?
		                 "message/rfc822" : "text/plain";
	}
	if (auto charset = ctf != nullptr ? ctf->findParameter("charset") : nullptr; charset != nullptr) {
		auto cs = charset->getValue().generate();
		if (!cs.empty())
			entry["charset"] = std::move(cs);
	}

	entry["head"]   = Json::Value::Int64(hdr.getParsedOffset());
	auto body_start = body.getParsedOffset(), body_len = body.getParsedLength();
	entry["begin"]  = Json::Value::Int64(body_start);
	entry["length"] = Json::Value::Int64(body_len);
	entry["lines"]  = Json::Value::Int64(body_start + body_len <= omsg.size() ?
	                  std::count(omsg.data() + body_start, omsg.data() + body_start + body_len, '\n') :
	                  0);
	auto fld = hdr.findField(vmime::fields::CONTENT_TRANSFER_ENCODING);
	/* RFC 2045 §6.1: absent Content-Transfer-Encoding means 7bit. */
	entry["encoding"] = fld != nullptr ? fld->getValue()->generate() : "7bit";
	auto ctd = hdr.findField<vmime::contentDispositionField>(vmime::fields::CONTENT_DISPOSITION);
	if (ctd != nullptr)
		entry["cntdspn"] = ctd->getValue()->generate();
	if (ctd != nullptr && ctd->hasFilename())
		entry["filename"] = base64_encode(vmail_param_utf8(ctd->getFilename()));
	else if (auto name = ctf != nullptr ? ctf->findParameter("name") : nullptr; name != nullptr)
		/* RFC 1341 (obsoleted by RFC 2183) */
		entry["filename"] = base64_encode(vmail_param_utf8(name->getValue()));
	fld = hdr.findField(vmime::fields::CONTENT_ID);
	if (fld != nullptr)
		entry["cid"] = base64_encode(fld->getValue()->generate());
	fld = hdr.findField(vmime::fields::CONTENT_LOCATION);
	if (fld != nullptr)
		entry["cntl"] = base64_encode(fld->getValue()->generate());
	return 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return -1;
}

static void vmail_digest_smime_flags(vmime::bodyPart &part, Json::Value &digest)
{
	auto ctf = part.getHeader()->findField<vmime::contentTypeField>(vmime::fields::CONTENT_TYPE);
	if (ctf != nullptr) {
		if (*ctf->getValue<vmime::mediaType>() == vmime::mediaType(vmime::mediaTypes::MULTIPART, "signed"))
			digest["signed"] = 1;
		if (ctf->findParameter("smime-type") != nullptr)
			digest["encrypt"] = 1;
	}
	for (auto child : part.getBody()->getChildComponents()) {
		auto sub = vmime::dynamicCast<vmime::bodyPart>(child);
		if (sub != nullptr)
			vmail_digest_smime_flags(*sub, digest);
	}
}

int vmail_to_digest(std::string_view omsg, vmime::bodyPart &vmsg, Json::Value &digest) try
{
	auto &vhdr = *vmsg.getHeader();
	digest = Json::objectValue;

	if (auto hf = vhdr.findField(vmime::fields::MESSAGE_ID))
		digest["msgid"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::DATE))
		digest["date"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::FROM))
		digest["from"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::SENDER)) {
		auto s = hf->getValue()->generate();
		if (!s.empty())
			digest["sender"] = base64_encode(s);
	}
	if (auto hf = vhdr.findField(vmime::fields::REPLY_TO)) {
		auto s = hf->getValue()->generate();
		if (!s.empty())
			digest["reply"] = base64_encode(s);
	}
	if (auto hf = vhdr.findField(vmime::fields::TO))
		digest["to"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::CC))
		digest["cc"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::BCC))
		digest["bcc"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::IN_REPLY_TO)) {
		auto s = hf->getValue()->generate();
		if (!s.empty())
			digest["inreply"] = base64_encode(s);
	}

	unsigned int priority = 3;
	if (auto hf = vhdr.findField("X-Priority")) {
		auto v = strtol(hf->getValue()->generate().c_str(), nullptr, 0);
		priority = v > 0 && v <= 5 ? v : 3;
	}
	digest["priority"] = Json::Value::UInt64(priority);

	if (auto hf = vhdr.findField(vmime::fields::SUBJECT))
		digest["subject"] = base64_encode(hf->getValue()->generate());

	if (auto hf = vhdr.findField(vmime::fields::RECEIVED)) {
		/* Find date */
		auto str = hf->getValue()->generate();
		auto ptr = strrchr(str.c_str(), ';');
		if (NULL == ptr) {
			digest["received"] = digest["date"];
		} else {
			ptr ++;
			while (*ptr == ' ' || *ptr == '\t')
				ptr ++;
			digest["received"] = base64_encode(ptr);
		}
	} else {
		digest["received"] = digest["date"];
	}

	digest["uid"]       = 0;
	digest["recent"]    = 1;
	digest["read"]      = 0;
	digest["replied"]   = 0;
	digest["unsent"]    = 0;
	digest["forwarded"] = 0;
	digest["flag"]      = 0;
	if (auto hf = vhdr.findField(vmime::fields::DISPOSITION_NOTIFICATION_TO))
		digest["notification"] = base64_encode(hf->getValue()->generate());
	if (auto hf = vhdr.findField(vmime::fields::REFERENCES))
		digest["ref"] = base64_encode(hf->getValue()->generate());

	vmail_digest_smime_flags(vmsg, digest);

	Json::Value dsarray = Json::arrayValue;
	if (vmail_to_struct_digest_1(omsg, vmsg, {}, dsarray) < 0)
		return -1;
	digest["structure"] = std::move(dsarray);

	dsarray = Json::arrayValue;
	if (vmail_to_mimes_digest(omsg, vmsg, {}, dsarray) < 0)
		return -1;
	digest["mimes"] = std::move(dsarray);
	digest["size"]  = Json::Value::UInt64(vmsg.getParsedLength());
	return 1;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return -1;
}

/**
 * Generate @c as a header value that starts at column @col, folded to the
 * default line length.
 */
std::string vmail_fold(const vmime::component &c, size_t col, bool wrap_msgid)
{
	auto ctx = vmail_default_genctx();
	ctx.setWrapMessageId(wrap_msgid);
	std::string s;
	vmime::utility::outputStreamStringAdapter os(s);
	c.generate(ctx, os, col);
	/* Lenient parsers take backslash-newline for a continuation */
	auto t = dynamic_cast<const vmime::text *>(&c);
	if (t != nullptr && s.find("\\\r\n") != s.npos) {
		s.clear();
		t->encodeAndFold(ctx, os, col, nullptr, vmime::text::FORCE_ENCODING);
	}
	return s;
}

std::string vmail_fold_text(const vmime::text &t, size_t col, size_t maxlen,
    int flags)
{
	auto ctx = vmail_default_genctx();
	ctx.setMaxLineLength(maxlen);
	std::string s;
	vmime::utility::outputStreamStringAdapter os(s);
	t.encodeAndFold(ctx, os, col, nullptr, flags);
	return s;
}

}
