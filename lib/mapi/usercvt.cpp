// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2023–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <fmt/format.h>
#include <libHX/endian.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <gromox/ext_buffer.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/mapierr.hpp>
#include <gromox/mapitags.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>

using namespace std::string_literals;

namespace gromox {

/*
 * As per MS-OXOABK v18 §2.2.1.1, the maximum DN length is roughly 1072 bytes
 * (16 pieces of "/cn=<63 chars>")
 */

ec_error_t cvt_essdn_to_username(const char *idn, const char *org,
    cvt_id2user id2user, std::string &username) try
{
	auto prefix = "/o="s + org + "/" + EAG_RCPTS "/cn=";
	if (strncasecmp(idn, prefix.c_str(), prefix.size()) != 0)
		return ecUnknownUser;
	auto len = strlen(idn);
	if (len < prefix.size() + 16 || idn[prefix.size()+16] != '-')
		return ecUnknownUser;
	auto local_part = &idn[prefix.size()+17];
	auto user_id = eight_LE_hexchars_to_int(&idn[prefix.size()+8]);
	auto ret = id2user(user_id, username);
	if (ret != ecSuccess)
		return ret;
	auto pos = username.find('@');
	if (pos == username.npos ||
	    strncasecmp(username.c_str(), local_part, pos) != 0)
		return ecUnknownUser;
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ecServerOOM;
}

ec_error_t cvt_essdn_to_ids(const char *idn, const char *org,
    cvt_id2user id2user, int *uid, int *domid)
{
	auto prefix = "/o="s + org + "/" + EAG_RCPTS "/cn=";
	auto len = prefix.size();
	if (strncasecmp(idn, prefix.c_str(), len) != 0 || idn[len+16] != '-')
		return ecNotFound;
	if (domid != nullptr)
		*domid = eight_LE_hexchars_to_int(&idn[len]);
	if (uid != nullptr)
		*uid = eight_LE_hexchars_to_int(&idn[len+8]);
	return ecSuccess;
}

/**
 * ecNullObject is returned to signify that a situation was encountered that is
 * equivalent to addrtype not having been present in the first place.
 */
ec_error_t cvt_genaddr_to_smtpaddr(const char *addrtype, const char *emaddr,
    const char *org, cvt_id2user id2user, std::string &smtpaddr)
{
	if (*addrtype == '\0') {
		/* OL 2013 */
		return ecNullObject;
	} else if (strcasecmp(addrtype, "SMTP") == 0) {
		if (emaddr != nullptr)
			smtpaddr = emaddr;
		return emaddr != nullptr ? ecSuccess : ecNullObject;
	} else if (strcasecmp(addrtype, "EX") == 0) {
		if (emaddr == nullptr)
			return ecNullObject;
		return cvt_essdn_to_username(emaddr, org, std::move(id2user), smtpaddr);
	} else if (strcmp(addrtype, "0") == 0) {
		/*
		 * When MFCMAPI 21.2.21207.01 imports a .msg file, PR_SENT_*
		 * gets reset to this odd combo.
		 */
		return ecNullObject;
	}
	/*
	 * Unresolvable recipients are stored by OL using
	 * {PR_ADDRTYPE = "NONE", PR_EMAIL_ADDRESS = ""},
	 * g-web with
	 * {PR_ADDRTYPE = "SMTP", PR_EMAIL_ADDRESS = ""}.
	 */
	return ecUnknownUser;
}

static bool addrkey_style(std::string_view key)
{
	if (key.find('\0') != key.npos)
		return false;
	return (key.size() >= 3 && strncasecmp(key.data(), "EX:", 3) == 0) ||
	       (key.size() >= 5 && strncasecmp(key.data(), "SMTP:", 5) == 0);
}

static ec_error_t srchkey_to_smtpaddr(std::string_view key, const char *org,
    cvt_id2user id2user, std::string &smtpaddr)
{
	auto pos = key.find(':');
	if (pos == key.npos)
		return ecUnknownUser;
	std::string atype(key.substr(0, pos)), emaddr(key.substr(pos + 1));
	if (strcasecmp(atype.c_str(), "EX") == 0) {
		/*
		 * Scan-type consumers (search folders, restricted tables)
		 * evaluate the same restriction operand against every row;
		 * memoize the last successful resolution.
		 */
		static thread_local std::string last_dn, last_user;
		if (!last_dn.empty() &&
		    strcasecmp(emaddr.c_str(), last_dn.c_str()) == 0) {
			smtpaddr = last_user;
			return ecSuccess;
		}
		auto err = cvt_essdn_to_username(emaddr.c_str(), org,
		           std::move(id2user), smtpaddr);
		if (err == ecSuccess) {
			last_dn = std::move(emaddr);
			last_user = smtpaddr;
		}
		return err;
	}
	return cvt_genaddr_to_smtpaddr(atype.c_str(), emaddr.c_str(), org,
	       std::move(id2user), smtpaddr);
}

/**
 * Test two address search keys ("TYPE:ADDRESS", uppercase, trailing NUL) for
 * logical equality. The GAL emits EX:<essdn> keys, and rule conditions built
 * from a GAL pick contain that form, whereas messages imported from RFC5322
 * carry SMTP:<addr> keys even for local users. Resolve both sides to SMTP
 * addresses so the two forms compare equal.
 */
bool cvt_srchkey_eq(std::string_view ka, std::string_view kb, const char *org,
    cvt_id2user id2user) try
{
	while (!ka.empty() && ka.back() == '\0')
		ka.remove_suffix(1);
	while (!kb.empty() && kb.back() == '\0')
		kb.remove_suffix(1);
	if (!addrkey_style(ka) || !addrkey_style(kb))
		return false;
	if (ka.size() == kb.size() &&
	    strncasecmp(ka.data(), kb.data(), ka.size()) == 0)
		return true;
	std::string sa, sb;
	if (srchkey_to_smtpaddr(ka, org, id2user, sa) != ecSuccess ||
	    srchkey_to_smtpaddr(kb, org, id2user, sb) != ecSuccess)
		return false;
	return strcasecmp(sa.c_str(), sb.c_str()) == 0;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static bool is_srchkey_tag(proptag_t tag)
{
	switch (tag) {
	case PR_SEARCH_KEY:
	case PR_SENDER_SEARCH_KEY:
	case PR_SENT_REPRESENTING_SEARCH_KEY:
	case PR_RECEIVED_BY_SEARCH_KEY:
	case PR_RCVD_REPRESENTING_SEARCH_KEY:
		return true;
	default:
		return false;
	}
}

/**
 * Apply search key equivalence to a RES_PROPERTY comparison. True means
 * @dbval and the restriction operand are address search keys of the same
 * mailbox; the caller then decides by relop. False means undecided and the
 * regular bytewise evaluation must run.
 */
bool rprop_srchkey_eq(const SPropertyRestriction &rprop, const void *dbval,
    const char *org, cvt_id2user id2user)
{
	if ((rprop.relop != RELOP_EQ && rprop.relop != RELOP_NE) ||
	    PROP_TYPE(rprop.proptag) != PT_BINARY ||
	    !is_srchkey_tag(rprop.proptag) ||
	    dbval == nullptr || rprop.propval.pvalue == nullptr)
		return false;
	return cvt_srchkey_eq(*static_cast<const BINARY *>(dbval),
	       *static_cast<const BINARY *>(rprop.propval.pvalue),
	       org, std::move(id2user));
}

static bool srchkey_word_match(std::string_view hay, std::string_view needle,
    unsigned int fuzzy)
{
	auto eq = [](char a, char b) {
		auto up = [](char c) { return c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c; };
		return up(a) == up(b);
	};
	switch (fuzzy & 0xFFFF) {
	case FL_FULLSTRING:
		return hay.size() == needle.size() &&
		       std::equal(hay.begin(), hay.end(), needle.begin(), eq);
	case FL_SUBSTRING:
		return std::search(hay.begin(), hay.end(), needle.begin(),
		       needle.end(), eq) != hay.end();
	case FL_PREFIX:
		return hay.size() >= needle.size() &&
		       std::equal(needle.begin(), needle.end(), hay.begin(), eq);
	}
	return false;
}

/**
 * Evaluate a RES_CONTENT restriction. Address search keys are compared
 * without case, and an EX: key is also tried in its SMTP: form, since words
 * like "@example.com" never occur in the EX: key of a local sender. This is
 * what "sender contains these words" needs, outlook_rule_spec.rst condition
 * 230. Other restrictions are evaluated as usual.
 */
bool rcont_srchkey_eval(const SContentRestriction &rcon, const void *dbval,
    const char *org, cvt_id2user id2user) try
{
	if (PROP_TYPE(rcon.proptag) != PT_BINARY ||
	    !is_srchkey_tag(rcon.proptag) || dbval == nullptr ||
	    rcon.propval.pvalue == nullptr)
		return rcon.eval(dbval);
	std::string_view hay = *static_cast<const BINARY *>(dbval);
	std::string_view needle = *static_cast<const BINARY *>(rcon.propval.pvalue);
	while (!hay.empty() && hay.back() == '\0')
		hay.remove_suffix(1);
	while (!needle.empty() && needle.back() == '\0')
		needle.remove_suffix(1);
	if (srchkey_word_match(hay, needle, rcon.fuzzy_level))
		return true;
	if (!addrkey_style(hay) || strncasecmp(hay.data(), "EX:", 3) != 0)
		return false;
	std::string smtp;
	if (srchkey_to_smtpaddr(hay, org, std::move(id2user), smtp) != ecSuccess)
		return false;
	return srchkey_word_match("SMTP:" + smtp, needle, rcon.fuzzy_level);
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return false;
}

static ec_error_t emsab_to_email2(EXT_PULL &ser, const char *org, cvt_id2user id2user,
    std::string &smtpaddr)
{
	EMSAB_ENTRYID eid{};
	if (ser.g_abk_eid(&eid) != pack_result::success)
		return ecInvalidParam;
	/*
	 * The preconditions to get here are convoluted: an object must have no
	 * usable $pr_smtpaddr, no usable $pr_addrtype/$pr_emaddr, but must
	 * have $pr_entryid. Message recipients have no PR_ENTRYID at least in
	 * exmdb, which leaves e.g. sender (PR_SENDER_ENTRYID), sent_repr and
	 * PR_READ_RECEIPT_ENTRYID.
	 *
	 * The type field (EMSAB_ENTRYID::type) is oddly set (cf.
	 * doc/user_properties.rst).
	 */
	return cvt_essdn_to_username(eid.x500dn.c_str(), org, std::move(id2user), smtpaddr);
}

ec_error_t cvt_emsab_to_essdn(std::string_view sv, std::string &essdn) try
{
	EXT_PULL ep;
	EMSAB_ENTRYID eid{};
	ep.init(sv.data(), sv.size(), malloc, EXT_FLAG_UTF16);
	if (ep.g_abk_eid(&eid) != pack_result::success)
		return ecInvalidParam;
	essdn = std::move(eid.x500dn);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

static ec_error_t cvt_oneoff_to_smtpaddr(EXT_PULL &ser, const char *org,
    cvt_id2user id2user, std::string &smtpaddr)
{
	ONEOFF_ENTRYID eid{};
	if (ser.g_oneoff_eid(&eid) != pack_result::success)
		return ecInvalidParam;
	return cvt_genaddr_to_smtpaddr(eid.paddress_type.c_str(),
	       eid.pmail_address.c_str(),
	       org, std::move(id2user), smtpaddr);
}

ec_error_t cvt_entryid_to_smtpaddr(std::string_view sv, const char *org,
    cvt_id2user id2user, std::string &smtpaddr)
{
	if (sv.size() < 20)
		return ecInvalidParam;

	uint32_t flags;
	EXT_PULL ext_pull;
	FLATUID provider_uid;
	ext_pull.init(sv.data(), sv.size(), malloc, EXT_FLAG_UTF16);
	if (ext_pull.g_uint32(&flags) != pack_result::success || flags != 0 ||
	    ext_pull.g_guid(&provider_uid) != pack_result::success)
		return ecInvalidParam;
	/* Tail functions will use EXT_PULL::*_eid, which parse a full EID */
	ext_pull.m_offset = 0;
	if (provider_uid == muidEMSAB)
		return emsab_to_email2(ext_pull, org, std::move(id2user), smtpaddr);
	if (provider_uid == muidOOP)
		return cvt_oneoff_to_smtpaddr(ext_pull, org, std::move(id2user), smtpaddr);
	return ecUnknownUser;
}

ec_error_t cvt_entryid_to_smtpaddr(const BINARY *bin, const char *org,
    cvt_id2user id2user, std::string &smtpaddr)
{
	return bin == nullptr ? ecNullObject :
	       cvt_entryid_to_smtpaddr(*bin, org, id2user, smtpaddr);
}

/**
 * Variant of user_to_essden if the numeric IDs are already known.
 * Just a bit of string concatenation… et voilà.
 */
ec_error_t cvt_username_to_essdn(const char *username, const char *org,
    unsigned int user_id, unsigned int domain_id, std::string &essdn) try
{
	const char *at = strchr(username, '@');
	essdn = fmt::format("/o={}/" EAG_RCPTS "/cn={:08x}{:08x}-",
	        org, __builtin_bswap32(domain_id), __builtin_bswap32(user_id));
	if (at == nullptr)
		essdn += "public.folder.root";
	else
		essdn += std::string_view(username, at - username);
	/*
	 * In EXC, the ESSDN is normally mixed-case, but appears upper-case in:
	 *
	 * - message objects
	 *   - CreatorEmailAddress (0x4023001f), PR_CREATOR_ENTRYID
	 *   - LastModifierEmailAddress (0x4025001f), PR_LAST_MODIFIER_ENTRYID
	 *   - PR_SENDER_EMAIL_ADDRESS, PR_SENDER_ENTRYID [delivery only]
	 *   - PR_SENT_REPRESENTING_EMAIL_ADDRESS, PR_SENT_REPRESENTING_ENTRYID
	 *   - PR_RECEIVED_BY_EMAIL_ADDRESS, PR_RECEIVED_BY_ENTRYID
	 *   - PR_RCVD_REPRESENTING_EMAIL_ADDRESS, PR_RCVD_REPRESENTING_ENTRYID
	 *   - PR_SEARCH_KEY, PR_*_SEARCH_KEY
	 * - GAB objects
	 *   - PR_SEARCH_KEY
	 */
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

/**
 * Variant of user_to_essden if the numeric IDs are not yet known.
 * Can yield additional error codes over the other variant.
 */
ec_error_t cvt_username_to_essdn(const char *username, const char *org,
    GET_USER_IDS get_uids, GET_DOMAIN_IDS get_dids, std::string &essdn) try
{
	unsigned int user_id = 0, domain_id = 0;
	const char *ps_domain = nullptr;
	if (strncmp(username, "public.folder.root@", 19) == 0)
		ps_domain = username + 19;
	else if (strchr(username, '@') == nullptr)
		ps_domain = username;
	if (ps_domain != nullptr) {
		if (!get_dids(ps_domain, &domain_id, nullptr))
			return ecError;
		return cvt_username_to_essdn(ps_domain, org, 0, domain_id, essdn);
	}
	if (!get_uids(username, &user_id, &domain_id, nullptr))
		return ecError;
	return cvt_username_to_essdn(username, org, user_id, domain_id, essdn);
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

ec_error_t cvt_username_to_abkeid(const char *username, const char *org,
    enum display_type dtx, GET_USER_IDS get_uids, GET_DOMAIN_IDS get_dids,
    std::string &eidbuf) try
{
	EMSAB_ENTRYID te;
	te.flags = 0;
	te.type = dtx;
	auto err = cvt_username_to_essdn(username, org, get_uids, get_dids, te.x500dn);
	if (err != ecSuccess)
		return err;
	eidbuf.resize(1280);
	EXT_PUSH ep;
	if (!ep.init(eidbuf.data(), eidbuf.size(), EXT_FLAG_UTF16) ||
	    ep.p_abk_eid(te) != pack_result::ok)
		return ecError;
	eidbuf.resize(ep.m_offset);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

ec_error_t cvt_username_to_mailboxid(const char *username, unsigned int id,
    std::string &mailboxid)
{
	FLATUID f{};
	strncpy(reinterpret_cast<char *>(&f.ab[0]), username, 12);
	GUID g = f;
	g.time_low = __builtin_bswap32(g.time_low);
	g.time_mid = __builtin_bswap16(g.time_mid);
	g.time_hi_and_version = __builtin_bswap16(g.time_hi_and_version);
	cpu_to_le32p(&g.node[2], id);
	char txt[37];
	g.to_str(txt, std::size(txt), 36);
	mailboxid = txt;
	return ecSuccess;
}

ec_error_t cvt_username_to_serverdn(const char *username, const char *org,
    unsigned int id, std::string &out) try
{
	const char *at = strchr(username, '@');
	if (at == nullptr)
		return ecInvalidParam;
	auto err = cvt_username_to_mailboxid(username, id, out);
	if (err != ecSuccess)
		return err;
	out = fmt::format("/o={}/" EAG_SERVERS "/cn={}@{}", org, out, at + 1);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

ec_error_t cvt_username_to_mdbdn(const char *username, const char *org,
    unsigned int id, std::string &out) try
{
	auto err = cvt_username_to_serverdn(username, org, id, out);
	if (err == ecSuccess)
		out += "/cn=Microsoft Private MDB";
	return err;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

const char *cvt_serverdn_to_domain(const char *essdn, const char *org) try
{
	auto prefix = fmt::format("/o={}/" EAG_SERVERS "/cn=", org);
	if (strncasecmp(essdn, prefix.c_str(), prefix.size()) != 0) {
		errno = 0;
		return nullptr;
	}
	auto at = strchr(&essdn[prefix.size()], '@');
	if (at != nullptr)
		return at + 1;
	errno = 0;
	return nullptr;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	errno = ENOMEM;
	return nullptr;
}

}
