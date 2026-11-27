// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <fmt/format.h>
#include <libHX/endian.h>
#include <libHX/string.h>
#include <gromox/element_data.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mapi_types.hpp>
#include <gromox/notify_types.hpp>
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/textmaps.hpp>
#include <gromox/util.hpp>

/*
 * We should emit hexnumbers with 0x%x rather than %xh notation.
 * This makes copy-paste to source code easier.
 */

using namespace std::string_view_literals;
using namespace gromox;

namespace gromox {

const char *relop_repr(enum relop r)
{
	switch (r) {
	case RELOP_LT: return "<";
	case RELOP_LE: return "<=";
	case RELOP_GT: return ">";
	case RELOP_GE: return ">=";
	case RELOP_EQ: return "==";
	case RELOP_NE: return "!=";
	case RELOP_RE: return "~=";
	case RELOP_MEMBER_OF_DL: return "DL";
	default: return "??";
	}
}

}

static std::string apptime_repr(double v)
{
	auto ut = rop_util_nttime_to_unix(apptime_to_nttime_approx(v));
	char buf[80]{};
	auto tm = localtime(&ut);
	if (tm != nullptr)
		strftime(buf, std::size(buf), "~%F %T", tm);
	return fmt::format("{} (raw={})", buf, v);
}

static std::string currency_repr(int64_t v)
{
	auto w = v >= 0 ? v : -v;
	return fmt::format("{}.{:04}", v / 1000, w % 1000);
}

static std::string systime_repr(mapitime_t v)
{
	auto ut = rop_util_nttime_to_unix(v);
	char buf[26]{};
	struct tm tm{};
	auto tp = localtime_r(&ut, &tm);
	if (tp != nullptr)
		strftime(buf, std::size(buf), "%FT%T%z", tp);
	return fmt::format("{} (raw=0x{:x})", buf, v);
}

static std::string ptstring_repr(const char *s, bool verbose)
{
	return !verbose ? fmt::format("[{}]", strlen(s)) :
	       fmt::format("[{}]=\"{}\"", strlen(s), s);
}

std::string BINARY::repr(bool verbose) const
{
	return !verbose ? fmt::format("[{} bytes]", cb) :
	       fmt::format("[{}]=\"{}\"", cb, bin2txt(static_cast<std::string_view>(*this)));
}

std::string SVREID::repr(bool verbose) const
{
	if (pbin == nullptr)
		return fmt::format("fid=0x{:x},mid=0x{:x},ins=0x{:x}",
		       folder_id.m_value, message_id.m_value, instance);
	else if (verbose)
		return bin2hex(pbin->pv, pbin->cb);
	return fmt::format("[{} bytes]", pbin->cb);
}

std::string TAGGED_PROPVAL::value_repr(bool verbose) const
{
	char guidstr[GUIDSTR_SIZE];
	if ((proptag & MVI_FLAG) == MV_FLAG) {
		auto &xl = *static_cast<const GEN_ARRAY *>(pvalue);
		auto r = fmt::format("[{}]", xl.count);
		if (!verbose)
			return r;
		r += "={";
		switch (PROP_TYPE(proptag)) {
		case PT_MV_SHORT:
			/* using sv to avoid strlen call */
			for (size_t i = 0; i < xl.count; ++i)
				if (xl.shrt[i] == 0)
					r += "0,"sv;
				else
					r += fmt::format("{}/0x{:x},", xl.shrt[i], xl.shrt[i]);
			break;
		case PT_MV_LONG:
			for (size_t i = 0; i < xl.count; ++i)
				if (xl.lng[i] == 0)
					r += "0,"sv;
				else
					r += fmt::format("{}/0x{:x},", xl.lng[i], xl.lng[i]);
			break;
		case PT_MV_FLOAT:
			for (size_t i = 0; i < xl.count; ++i)
				if (xl.flt[i] == 0)
					r += "0,"sv;
				else
					r += std::to_string(xl.flt[i]) + ",";
			break;
		case PT_MV_DOUBLE:
			for (size_t i = 0; i < xl.count; ++i)
				if (xl.dbl[i] == 0)
					r += "0,"sv;
				else
					r += std::to_string(xl.dbl[i]) + ",";
			break;
		case PT_MV_APPTIME:
			for (size_t i = 0; i < xl.count; ++i)
				r += apptime_repr(xl.dbl[i]) + ",";
			break;
		case PT_MV_CURRENCY:
			for (size_t i = 0; i < xl.count; ++i)
				if (xl.llng[i] == 0)
					r += "0,"sv;
				else
					r += currency_repr(xl.llng[i]) + ",";
			break;
		case PT_MV_I8:
			for (size_t i = 0; i < xl.count; ++i)
				if (xl.llng[i] == 0)
					r += "0,"sv;
				else
					r += fmt::format("{}/0x{:x},", xl.llng[i], xl.llng[i]);
			break;
		case PT_MV_SYSTIME:
			for (size_t i = 0; i < xl.count; ++i)
				r += systime_repr(xl.llng[i]) + ",";
			break;
		case PT_MV_BINARY:
			for (size_t i = 0; i < xl.count; ++i)
				r += xl.bin[i].repr(verbose) + ",";
			break;
		case PT_MV_STRING8:
		case PT_MV_UNICODE:
			for (size_t i = 0; i < xl.count; ++i)
				r += ptstring_repr(xl.str[i], verbose) + ",";
			break;
		case PT_MV_CLSID:
			for (size_t i = 0; i < xl.count; ++i) {
				xl.guid[i].to_str(guidstr, std::size(guidstr));
				r += guidstr;
				r += ",";
			}
			break;
		default:
			r += fmt::format("<unrecognized proptype {:x}>", PROP_TYPE(proptag));
			break;
		}
		r += "}";
		return r;
	}

	switch (PROP_TYPE(proptag) & ~MVI_FLAG) {
	case PT_UNSPECIFIED:
	case PT_NULL:
		return {};
	case PT_SHORT: {
		auto v = *static_cast<int16_t *>(pvalue);
		return fmt::format("{}/0x{:x}", v, static_cast<uint16_t>(v));
	}
	case PT_LONG: {
		auto v = *static_cast<int32_t *>(pvalue);
		return fmt::format("{}/0x{:x}", v, static_cast<uint32_t>(v));
	}
	case PT_FLOAT:
		return std::to_string(*static_cast<float *>(pvalue));
	case PT_DOUBLE:
		return std::to_string(*static_cast<double *>(pvalue));
	case PT_APPTIME:
		return apptime_repr(*static_cast<double *>(pvalue));
	case PT_CURRENCY:
		return currency_repr(*static_cast<int64_t *>(pvalue));
	case PT_BOOLEAN:
		static constexpr char bs[2][6] = {"false", "true"};
		return bs[*static_cast<uint8_t *>(pvalue)];
		break;
	case PT_I8: {
		auto v = *static_cast<int64_t *>(pvalue);
		return fmt::format("{}/0x{:x}", v, static_cast<uint64_t>(v));
	}
	case PT_STRING8:
	case PT_UNICODE:
		return ptstring_repr(static_cast<const char *>(pvalue), verbose);
	case PT_SYSTIME:
		return systime_repr(*static_cast<mapitime_t *>(pvalue));
	case PT_CLSID:
		static_cast<GUID *>(pvalue)->to_str(guidstr, std::size(guidstr));
		return guidstr;
	case PT_BINARY:
		return static_cast<const BINARY *>(pvalue)->repr(verbose);
	case PT_SVREID:
		return static_cast<const SVREID *>(pvalue)->repr(verbose);
	default:
		return fmt::format("<<undecodable {:x}>>", proptag);
	}
}

std::string TAGGED_PROPVAL::type_repr() const
{
	#define E(s) case (s): return #s;
	switch (PROP_TYPE(proptag)) {
	E(PT_SHORT)
	E(PT_LONG)
	E(PT_FLOAT)
	E(PT_DOUBLE)
	E(PT_APPTIME)
	E(PT_CURRENCY)
	E(PT_BOOLEAN)
	E(PT_I8)
	E(PT_STRING8)
	E(PT_UNICODE)
	E(PT_SYSTIME)
	E(PT_CLSID)
	E(PT_BINARY)
	E(PT_SVREID)
	default:
		return fmt::format("PT_{:04x}h", PROP_TYPE(proptag));
	}
	#undef E
}

std::string TAGGED_PROPVAL::repr(bool verbose) const
{
	return type_repr() + "{" + value_repr(verbose) + "}";
}

std::string RESTRICTION::repr() const
{
	switch (rt) {
	case RES_AND:            return "RES_AND" + andor->repr(" && ");
	case RES_OR:             return "RES_OR" + andor->repr(" || ");
	case RES_NOT:            return xnot->repr();
	case RES_CONTENT:        return cont->repr();
	case RES_PROPERTY:       return prop->repr();
	case RES_PROPCOMPARE:    return pcmp->repr();
	case RES_BITMASK:        return bm->repr();
	case RES_SIZE:           return size->repr();
	case RES_EXIST:          return exist->repr();
	case RES_SUBRESTRICTION: return sub->repr();
	case RES_COMMENT:        return comment->repr();
	case RES_COUNT:          return count->repr();
	case RES_ANNOTATION:     return "RES_ANNOTATION{}";
	case RES_NULL:           return "RES_NULL{}";
	default:                 return "RES_??{}";
	}
}

std::string restriction_list::repr(const char *sep) const
{
	std::string s;
	for (size_t i = 0; i < count; ++i)
		if (i == 0)
			s = pres[i].repr();
		else
			s += sep + pres[i].repr();
	return "[" + std::to_string(count) + "]{" + std::move(s) + "}";
}

std::string RESTRICTION_NOT::repr() const
{
	return "RES_NOT{" + res.repr() + "}";
}

bool RESTRICTION_CONTENT::comparable() const
{
	auto l = PROP_TYPE(proptag);
	auto r = PROP_TYPE(propval.proptag);
	switch (l) {
	case PT_STRING8:
	case PT_UNICODE:
	case PT_MV_STRING8:
	case PT_MV_UNICODE:
		return r == PT_UNICODE || r == PT_STRING8;
	case PT_BINARY:
		return r == PT_BINARY;
	default:
		return false;
	}
}

bool RESTRICTION_CONTENT::eval(const void *dbval) const
{
	if (dbval == nullptr)
		return false;
	/*
	 * PT_BINARY needles can appear in Inbox rules. See
	 * outlook_rule_spec.rst condition 203 (RES_PROP) and 229
	 * (RES_CONTENT).
	 *
	 * Ironically, EXC does not even support ropRestrictTable with
	 * RES_CONTENT+PT_BINARY (dies with MAPI_E_TOO_COMPLEX).
	 */
	if (PROP_TYPE(proptag) == PT_BINARY) {
		auto &lhs = *static_cast<const BINARY *>(dbval);
		auto &rhs = *static_cast<const BINARY *>(propval.pvalue);
		switch (fuzzy_level & 0xFFFF) {
		case FL_FULLSTRING:
			return lhs.cb == rhs.cb && memcmp(lhs.pv, rhs.pv, rhs.cb) == 0;
		case FL_SUBSTRING:
			return HX_memmem(lhs.pv, lhs.cb, rhs.pv, rhs.cb) != nullptr;
		case FL_PREFIX:
			return lhs.cb >= rhs.cb && memcmp(lhs.pv, rhs.pv, rhs.cb) == 0;
		}
		return false;
	} else if (PROP_TYPE(proptag) == PT_MV_STRING8 ||
	    PROP_TYPE(proptag) == PT_MV_UNICODE) {
		RESTRICTION_CONTENT r2 = *this;
		r2.proptag &= ~MV_FLAG;
		for (const auto lhs : *static_cast<const STRING_ARRAY *>(dbval))
			if (r2.eval(lhs))
				return true;
		return false;
	}
	auto lhs = static_cast<const char *>(dbval);
	auto rhs = static_cast<const char *>(propval.pvalue);
	bool icase = fuzzy_level & (FL_IGNORECASE | FL_LOOSE);
	unsigned int fold = icase ? UTF8FOLD_CASE : 0;
	if (fuzzy_level & (FL_IGNORENONSPACE | FL_LOOSE))
		fold |= UTF8FOLD_NONSPACE;
	std::string flhs, frhs;
	if (fold != 0 && (!str_isascii(lhs) || !str_isascii(rhs))) {
		flhs = utf8_fold(lhs, fold);
		frhs = utf8_fold(rhs, fold);
		lhs = flhs.c_str();
		rhs = frhs.c_str();
		icase = false;
	}
	if (fuzzy_level & (FL_PREFIX_ON_ANY_WORD | FL_PHRASE_MATCH))
		return content_word_match(lhs, rhs, icase,
		       fuzzy_level & FL_PHRASE_MATCH);
	switch (fuzzy_level & 0xFFFF) {
	case FL_FULLSTRING:
		return icase ? strcasecmp(lhs, rhs) == 0 : strcmp(lhs, rhs) == 0;
	case FL_SUBSTRING:
		return icase ? strcasestr(lhs, rhs) != nullptr :
		       strstr(lhs, rhs) != nullptr;
	case FL_PREFIX: {
		auto len = strlen(rhs);
		return icase ? strncasecmp(lhs, rhs, len) == 0 :
		       strncmp(lhs, rhs, len) == 0;
	}
	}
	return false;
}

std::string RESTRICTION_CONTENT::repr() const
{
	std::string ss = "RES_CONTENT{";
	switch (fuzzy_level & 0xffff) {
	case FL_FULLSTRING: ss += "FL_FULLSTRING,"; break;
	case FL_SUBSTRING: ss += "FL_SUBSTRING,"; break;
	case FL_PREFIX: ss += "FL_PREFIX,"; break;
	default: ss += "part??,"; break;
	}
	if (fuzzy_level & FL_PREFIX_ON_ANY_WORD)
		ss += "FL_PREFIX_ON_ANY_WORD,";
	if (fuzzy_level & FL_PHRASE_MATCH)
		ss += "FL_PHRASE_MATCH,";
	if (fuzzy_level & FL_IGNORECASE)
		ss += "FL_IGNORECASE,";
	if (fuzzy_level & FL_IGNORENONSPACE)
		ss += "FL_IGNORE_NON_SPACE,";
	if (fuzzy_level & FL_LOOSE)
		ss += "FL_LOOSE,";
	TAGGED_PROPVAL p2{PROP_TYPE(propval.proptag), propval.pvalue};
	ss += fmt::format("{:x}h,{}", proptag, p2.repr());
	return ss;
}

bool RESTRICTION_PROPERTY::comparable() const
{
	/*
	 * The LHS of a RES_PROPERTY references a property (by proptag), while
	 * the RHS is an immediate. To evaluate a scalar LHS against a
	 * multivalue RHS, use RES_OR instead. EXC2019 refuses comparisons with
	 * any multivalue RHS.
	 */
	auto l = PROP_TYPE(proptag);
	auto r = PROP_TYPE(propval.proptag);

	if (l & MV_FLAG) {
		if (relop != RELOP_EQ && relop != RELOP_NE)
			return false;
		l &= ~MV_FLAG;
	}

	if (l == PT_UNICODE || l == PT_STRING8)
		return r == PT_UNICODE || r == PT_STRING8;
	if (l == PT_MV_UNICODE || l == PT_MV_STRING8)
		return r == PT_MV_UNICODE || r == PT_MV_STRING8;
	return l == r;
}

bool RESTRICTION_PROPERTY::eval(const void *dbval) const
{
	if (!(PROP_TYPE(proptag) & MV_FLAG) || dbval == nullptr)
		return propval_compare_relop_nullok(relop, PROP_TYPE(proptag),
		       dbval, propval.pvalue);

	/* EQ matches if any value is equal, NE if none is */
	RESTRICTION_PROPERTY r2 = *this;
	r2.proptag &= ~MV_FLAG;
	r2.relop = RELOP_EQ;
	bool mop = relop == RELOP_EQ;

	switch (PROP_TYPE(proptag)) {
#define E(ptmv, artype, symbols) \
	case ptmv: \
		for (const auto lhs : *static_cast<const artype *>(dbval)) \
			if (r2.eval(symbols lhs)) \
				return mop; \
		return !mop;

	E(PT_MV_SHORT, SHORT_ARRAY, &)
	E(PT_MV_LONG, LONG_ARRAY, &)
	E(PT_MV_FLOAT, FLOAT_ARRAY, &)
	case PT_MV_DOUBLE:
	E(PT_MV_APPTIME, DOUBLE_ARRAY, &)
	case PT_MV_I8:
	case PT_MV_SYSTIME:
	E(PT_MV_CURRENCY, LONGLONG_ARRAY, &)
	case PT_MV_STRING8:
	E(PT_MV_UNICODE, STRING_ARRAY, )
	E(PT_MV_CLSID, GUID_ARRAY, &)
	E(PT_MV_BINARY, BINARY_ARRAY, &)
	default:
		return false;
#undef E
	}
}

std::string RESTRICTION_PROPERTY::repr() const
{
	TAGGED_PROPVAL p2{PROP_TYPE(propval.proptag), propval.pvalue};
	return fmt::format("RES_PROP{{val({:x}h) {} {}}}",
	       proptag, relop_repr(relop), p2.repr());
}

bool RESTRICTION_PROPCOMPARE::comparable() const
{
	auto l = PROP_TYPE(proptag1);
	auto r = PROP_TYPE(proptag2);
	if (l == PT_UNICODE || l == PT_STRING8)
		return r == PT_UNICODE || r == PT_STRING8;
	if (l == PT_MV_UNICODE || l == PT_MV_STRING8)
		return r == PT_MV_UNICODE || r == PT_MV_STRING8;
	return l == r;
}

std::string RESTRICTION_PROPCOMPARE::repr() const
{
	return fmt::format("RES_PROPCMP{{val({:x}h) {} val({})}}",
	       proptag1, relop_repr(relop), proptag2);
}

bool RESTRICTION_BITMASK::eval(const void *v) const
{
	/*
	 * (EXC2019) Run similar to propval_compare_relop_nullok;
	 * absent values are treated like 0.
	 */
	auto w = v != nullptr ? *static_cast<const uint32_t *>(v) : 0;
	return !!(w & mask) == static_cast<uint8_t>(bitmask_relop);
}

std::string RESTRICTION_BITMASK::repr() const
{
	std::string ss = fmt::format("RES_BITMASK{{val({:x}h & {:x}", proptag, mask);
	switch (bitmask_relop) {
	case BMR_EQZ: ss += "h == 0}"; break;
	case BMR_NEZ: ss += "h != 0}"; break;
	default: ss += "h ..op?}"; break;
	}
	return ss;
}

bool RESTRICTION_SIZE::eval(const void *v) const
{
	uint32_t vs = v != nullptr ? propval_size(proptag, v) : 0;
	return propval_compare_relop(relop, PT_LONG, &vs, &size);
}

std::string RESTRICTION_SIZE::repr() const
{
	return fmt::format("RES_SIZE{{{},{:x}h,{}}}", relop_repr(relop), proptag, size);
}

std::string RESTRICTION_EXIST::repr() const
{
	return fmt::format("RES_EXIST{{{:x}h}}", proptag);
}

std::string RESTRICTION_SUBOBJ::repr() const
{
	return fmt::format("RES_SUBOBJ{{{:x}h,{}}}", subobject, res.repr());
}

std::string RESTRICTION_COMMENT::repr() const
{
	std::string s = "RES_COMMENT{props[" + std::to_string(count) + "]={";
	for (size_t i = 0; i < count; ++i)
		s += fmt::format("{:x}h={},", ppropval[i].proptag, ppropval[i].repr());
	s += "},res={" + pres->repr() + "}}";
	return s;
}

std::string RESTRICTION_COUNT::repr() const
{
	return "RES_COUNT{" + std::to_string(count) + "," + sub_res.repr() + "}";
}

std::string MOVECOPY_ACTION::repr() const
{
	std::string s = "{same?=" + std::to_string(same_store);
	if (pstore_eid != nullptr)
		s += fmt::format(",store={},{},{}}}",
		     bin2hex(pstore_eid->wrapped_provider_uid),
		     znul(pstore_eid->pserver_name), znul(pstore_eid->pmailbox_dn));
	if (pfolder_eid == nullptr) {
		s += ",folder=null";
	} else if (same_store) {
		auto &eid = *static_cast<const SVREID *>(pfolder_eid);
		s += ",folder={";
		if (eid.pbin != nullptr) {
			s += "b=";
			s += bin2hex(eid.pbin->pb, eid.pbin->cb);
			s += ",";
		}
		s += "fid=" + fmt::format("0x{:x}", eid_t(eid.folder_id).gcv());
		s += ",mid=" + fmt::format("0x{:x}", eid_t(eid.message_id).gcv());
		s += ",inst=" + std::to_string(eid.instance) + "}";
	} else {
		auto bv = static_cast<const BINARY *>(pfolder_eid);
		s += ",folder=";
		s += bin2hex(bv->pb, bv->cb);
	}
	s += "}";
	return s;
}

std::string RECIPIENT_BLOCK::repr() const
{
	std::string s = "[" + std::to_string(count) + "]={";
	for (size_t i = 0; i < count; ++i)
		s += fmt::format("{:x}h={},", ppropval[i].proptag, ppropval[i].repr());
	s += "}";
	return s;
}

std::string FORWARDDELEGATE_ACTION::repr() const
{
	std::string s = "{[" + std::to_string(count) + "]={";
	for (size_t i = 0; i < count; ++i)
		s += pblock[i].repr() + ",";
	s += "}}";
	return s;
}

std::string ACTION_BLOCK::repr() const
{
	std::string s = "ACTION_BLOCK{";
	switch (type) {
	case OP_MOVE:
		s += "MOVE";
		s += static_cast<const MOVECOPY_ACTION *>(pdata)->repr();
		break;
	case OP_COPY:
		s += "COPY";
		s += static_cast<const MOVECOPY_ACTION *>(pdata)->repr();
		break;
	case OP_REPLY:
		if (flavor & DO_NOT_SEND_TO_ORIGINATOR)
			s += "nooriginator,";
		if (flavor & STOCK_REPLY_TEMPLATE)
			s += "template,";
		s += "REPLY";
		break;
	case OP_OOF_REPLY:
		s += "OOF_REPLY";
		break;
	case OP_DEFER_ACTION:
		s += "DEFER_ACTION{" + std::to_string(length) + " bytes}";
		break;
	case OP_BOUNCE:
		s += "BOUNCE{" + std::to_string(*static_cast<const uint32_t *>(pdata)) + "}";
		break;
	case OP_FORWARD:
		s += (flavor & FWD_PRESERVE_SENDER) ? "keep_from," : "replace_from,";
		s += (flavor & FWD_AS_ATTACHMENT) ? "attach," : "as_is,";
		if (flavor & FWD_DO_NOT_MUNGE_MSG)
			s += "nomunge,";
		if (flavor & FWD_AS_SMS_ALERT)
			s += "sms,";
		s += "FORWARD";
		s += static_cast<const FORWARDDELEGATE_ACTION *>(pdata)->repr();
		break;
	case OP_DELEGATE:
		s += "DELEGATE";
		s += static_cast<const FORWARDDELEGATE_ACTION *>(pdata)->repr();
		break;
	case OP_TAG:
		s += "TAG{" + static_cast<const TAGGED_PROPVAL *>(pdata)->repr() + "}";
		break;
	case OP_DELETE:
		s += "DELETE";
		break;
	case OP_MARK_AS_READ:
		s += "MARK_AS_READ";
		break;
	}
	s += "}";
	return s;
}

std::string RULE_ACTIONS::repr() const
{
	auto s = "RULE_ACTIONS{" + std::to_string(count);
	for (size_t i = 0; i < count; ++i)
		s += "," + pblock[i].repr();
	s += "}";
	return s;
}

std::string SORT_ORDER::repr() const
{
	return fmt::format("SORT_ORDER{{0x{:x},{:d}}}", PROP_TAG(type, propid), table_sort);
}

std::string SORTORDER_SET::repr() const
{
	auto s = "SORTORDER_SET{" + std::to_string(count) + "," +
	         std::to_string(ccategories) + "," +
	         std::to_string(cexpanded);
	for (unsigned int i = 0; i < count; ++i)
		s += "," + psort[i].repr();
	s += "}";
	return s;
}

std::string proptag_cspan::repr() const
{
	std::string s = "PROPTAG_ARRAY{";
	for (auto tag : *this)
		s += fmt::format("0x{:x},", tag);
	s += "}";
	return s;
}

std::string TPROPVAL_ARRAY::repr() const
{
	std::string s = "TPROPVAL_ARRAY{";
	for (unsigned int i = 0; i < count; ++i)
		s += fmt::format("{:x}h={},", ppropval[i].proptag, ppropval[i].repr());
	s += "}";
	return s;
}

std::string tarray_set::repr() const
{
	std::string s = "rowset{\n";
	for (const auto &e : *this)
		s += e.repr() + "\n";
	s += "}";
	return s;
}

const char *DB_NOTIFY::type_repr() const
{
	switch (type) {
	using enum db_notify_type;
#define E(s) case s: return #s;
	E(new_mail)
	E(folder_created)
	E(message_created)
	E(link_created)
	E(folder_deleted)
	E(message_deleted)
	E(link_deleted)
	E(folder_modified)
	E(message_modified)
	E(folder_moved)
	E(message_moved)
	E(folder_copied)
	E(message_copied)
	E(search_completed)
	E(hiertbl_changed)
	E(cttbl_changed)
	E(srchtbl_changed)
	E(hiertbl_row_added)
	E(cttbl_row_added)
	E(srchtbl_row_added)
	E(hiertbl_row_deleted)
	E(cttbl_row_deleted)
	E(srchtbl_row_deleted)
	E(hiertbl_row_modified)
	E(cttbl_row_modified)
	E(srchtbl_row_modified)
#undef E
	default: return "?";
	}
}

std::string DB_NOTIFY::repr() const
{
	return fmt::format("{{type={}, parent_id={:x}h, folder_id={:x}h, "
		"message_id={:x}h, old_parent_id={:x}h, old_folder_id={:x}h, "
		"old_message_id={:x}h, row_folder_id={:x}h, "
		"row_message_id={:x}h, row_instance={}, "
		"after_folder_id={:x}h, after_row_id={:x}h, "
		"after_instance={}, mflags={:x}h, mclass={}, "
		"{}}}",
		type_repr(), parent_id, folder_id, message_id,
		old_parent_id, old_folder_id, old_message_id,
		row_folder_id, row_message_id, row_instance,
		after_folder_id, after_row_id, after_instance,
		message_flags, pmessage_class, proptags.repr());
}

std::string PROPERTY_NAME::repr(unsigned int base) const
{
	char txt[64];
	memcpy(txt, "GUID=", 5);
	guid.to_str(&txt[5], std::size(txt) - 5, 36);
	if (kind == MNID_ID) {
		if (base == 16)
			snprintf(&txt[41], std::size(txt) - 41, ",LID=%xh", lid);
		else if (base == 10)
			snprintf(&txt[41], std::size(txt) - 41, ",LID=%u", lid);
	} else if (kind == MNID_STRING) {
		memcpy(&txt[41], ",NAME=", 7);
		return std::string(txt) + name;
	} else if (kind == KIND_NONE) {
		memcpy(&txt[41], ",NONE", 6);
	} else {
		memcpy(&txt[41], ",?", 3);
	}
	return txt;
}

namespace gromox {

std::string guid2name(const FLATUID le)
{
	GUID he = le;
#define FN(v) if (memcmp(le.ab, &v, sizeof(le.ab)) == 0) return #v;
#define GN(v) if (he == v) return #v;
	FN(muidStoreWrap);
	FN(muidEMSAB);
	FN(muidContabDLL);
	FN(pbLongTermNonPrivateGuid);
	FN(shared_calendar_store_guid);
	FN(shared_calendar_provider_guid);
	FN(g_muidStorePrivate);
	FN(g_muidStorePublic);
	FN(muidOOP);
	FN(muidECSAB);
	FN(muidZCSAB);
	FN(EncodedGlobalId);
	FN(IID_IStorage);
	FN(IID_IStream);
	FN(IID_IMessage);
	FN(IID_IExchangeExportChanges);
	FN(IID_IExchangeImportContentsChanges);
	FN(IID_IExchangeImportHierarchyChanges);
	GN(GUID_NULL);
	GN(PSETID_Address);
	GN(PSETID_Appointment);
	GN(PSETID_BusinessCardView);
	GN(PSETID_CalendarAssistant);
	GN(PSETID_Common);
	GN(PSETID_Gromox);
	GN(PSETID_KC);
	GN(PSETID_Log);
	GN(PSETID_Meeting);
	GN(PSETID_Note);
	GN(PSETID_Remote);
	GN(PSETID_Report);
	GN(PSETID_Sharing);
	GN(PSETID_Task);
	GN(PSETID_UnifiedMessaging);
	GN(PSETID_Zarafa_Archive);
	GN(PSETID_Zarafa_CalDav);
	GN(PS_INTERNET_HEADERS);
	GN(PS_MAPI);
	GN(PS_PUBLIC_STRINGS);
	GN(gx_dbguid_store_private);
	GN(gx_dbguid_store_public);
	GN(EWS_Mac_PropertySetId);
#undef FN
#undef GN
	char txt[39];
	he.to_str(txt, std::size(txt), 38);
	return txt;
}

static uint32_t cvidx_make_delta(mapitime_t oldtime, mapitime_t now)
{
	auto delta = now - oldtime;
	return delta >= (1ULL << 48) ?
	       (delta >> 23) | (1ULL << 31) :
	       (delta >> 18) & ~(1ULL << 31);
}

/**
 * Produce the PR_CONVERSATION_INDEX value for a (new) message.
 * @bin:     Conversation index from the old/existing message
 * @nt_time: Timestamp of the new message
 */
bool cvidx_child(const BINARY *bin, mapitime_t nt_time, std::string &out)
{
	if (bin == nullptr || bin->cb < 22)
		return false;
	out = *bin;
	out.resize(bin->cb + 5);
	/* Well that's just great, Y2057 problem */
	auto oldtime = be64p_to_cpu(&out[1]) & 0xffffffffff000000ULL;
	cpu_to_be32p(&out[bin->cb], cvidx_make_delta(oldtime, nt_time));
	out[bin->cb+4] = gromox::rand();
	return true;
}

/**
 * Destination material: @row
 * Source material: @rowid, @rcpt_type, @smtp, @name
 *
 * Based on just the recipient type, SMTP address and Display Name,
 * produce properties essential for Meeting Forward Notifications.
 * (The tarray_set for an MFN is supposed to be serialized with
 * p_rcpt_stream later.)
 *
 * All entry IDs are Unicode one-offs, while Exchange writes PR_ENTRYID in 8
 * bits.
 */
ec_error_t make_fwd_notif_rcpt_row(TPROPVAL_ARRAY &row, uint32_t rowid,
    uint32_t rcpt_type, const char *smtp, const char *name) try
{
	ONEOFF_ENTRYID_view oneoff;
	oneoff.ctrl_flags    = MAPI_ONE_OFF_NO_RICH_INFO | MAPI_ONE_OFF_UNICODE;
	oneoff.pdisplay_name = name;
	oneoff.paddress_type = "SMTP";
	oneoff.pmail_address = smtp;
	EXT_PUSH ep;
	if (!ep.init(nullptr, 0, EXT_FLAG_UTF16))
		return ecServerOOM;
	if (ep.p_oneoff_eid(oneoff) != pack_result::ok)
		return ecError;
	BINARY eid;
	eid.cb = ep.m_offset;
	eid.pv = ep.m_vdata;
	std::string skey = std::string("SMTP:") + smtp;
	HX_strupper(skey.data());
	BINARY skey_bin;
	skey_bin.cb = skey.size() + 1;
	skey_bin.pc = skey.data();
	uint32_t ikey = 0;
	cpu_to_le32p(&ikey, rowid);
	BINARY ikey_bin;
	ikey_bin.cb = sizeof(ikey);
	ikey_bin.pv = &ikey;
	uint32_t dtype = DT_MAILUSER, otype = static_cast<uint32_t>(MAPI_MAILUSER);
	uint32_t flags = recipSendable;
	uint8_t yes = 1, no = 0;
	const TAGGED_PROPVAL vals[] = {
		{PR_DISPLAY_NAME, deconst(name)}, {PR_ADDRTYPE, deconst("SMTP")},
		{PR_EMAIL_ADDRESS, deconst(smtp)}, {PR_ROWID, &rowid},
		{PR_INSTANCE_KEY, &ikey_bin}, {PR_RECIPIENT_TYPE, &rcpt_type},
		{PR_ENTRYID, &eid}, {PR_SEARCH_KEY, &skey_bin},
		{PR_TRANSMITABLE_DISPLAY_NAME, deconst(name)},
		{PR_RESPONSIBILITY, &yes}, {PR_SEND_RICH_INFO, &no},
		{PR_RECORD_KEY, &eid}, {PR_RECIPIENT_ENTRYID, &eid},
		{PR_DISPLAY_TYPE, &dtype}, {PR_OBJECT_TYPE, &otype},
		{PR_SMTP_ADDRESS, deconst(smtp)}, {PR_RECIPIENT_FLAGS, &flags},
	};
	for (const auto &v : vals) {
		auto err = row.set(v.proptag, v.pvalue);
		if (err != ecSuccess)
			return err;
	}
	return ecSuccess;
} catch (const std::bad_alloc &) {
	return ecServerOOM;
}

}

namespace gi_dump {

unsigned int g_show_tree, g_show_props;

void tree(unsigned int depth)
{
	if (!g_show_tree)
		return;
	fprintf(stderr, "%-*s \\_ ", depth * 4, "");
}

void tlog(const char *fmt, ...)
{
	if (!g_show_tree)
		return;
	va_list args;
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
}

void gi_print(unsigned int depth, const TAGGED_PROPVAL &tp,
    const PROPERTY_XNAME *(*get_propname)(propid_t))
{
	if (!g_show_props) {
		tlog("%08xh,", tp.proptag);
		return;
	}
	tree(depth);
	if (g_show_props >= 2) {
		const PROPERTY_XNAME *xn;
		if (is_nameprop_id(PROP_ID(tp.proptag)))
			printf("*");
		if (is_nameprop_id(PROP_ID(tp.proptag)) && get_propname != nullptr &&
		    (xn = get_propname(PROP_ID(tp.proptag))) != nullptr) {
			auto gtxt = guid2name(xn->guid);
			if (gtxt.empty()) {
				gtxt.resize(39);
				xn->guid.to_str(gtxt.data(), gtxt.size());
				gtxt.resize(strlen(gtxt.c_str()));
			}
#undef E
			if (xn->kind == MNID_STRING)
				tlog("GUID=%s,NAME=%s (%08xh):%s\n", gtxt.c_str(),
					xn->name.c_str(), tp.proptag,
					tp.value_repr(true).c_str());
			else
				tlog("GUID=%s,LID=%u (%08xh):%s\n", gtxt.c_str(),
					xn->lid, tp.proptag,
					tp.value_repr(true).c_str());
			return;
		} else if (auto i = mapitags_namelookup(tp.proptag)) {
			tlog("%s (%08xh):%s\n", i, tp.proptag, tp.value_repr(true).c_str());
			return;
		}
	}
	tlog("%08xh:%s\n", tp.proptag, tp.value_repr(true).c_str());
}

void gi_print(unsigned int depth, const TPROPVAL_ARRAY &iprops,
    const PROPERTY_XNAME *(*get_propname)(propid_t))
{
	if (iprops.count == 0)
		return;
	std::vector<const TAGGED_PROPVAL *> props;
	for (auto &el : iprops)
		props.emplace_back(&el);
	std::sort(props.begin(), props.end(), [](const TAGGED_PROPVAL *a, const TAGGED_PROPVAL *b) {
		return a->proptag < b->proptag;
	});
	tree(depth);
	tlog("props(%zu):", props.size());
	tlog(g_show_props ? "\n" : " {");
	for (size_t i = 0; i < props.size(); ++i)
		gi_print(depth + 1, *props[i], get_propname);
	if (!g_show_props)
		tlog("}\n");
	auto p = iprops.get<const char>(PR_DISPLAY_NAME);
	if (p != nullptr) {
		tree(depth);
		tlog("display_name=\"%s\"\n", p);
	}
	p = iprops.get<char>(PR_SUBJECT);
	if (p != nullptr) {
		tree(depth);
		tlog("subject=\"%s\"\n", p);
	}
	p = iprops.get<char>(PR_ATTACH_LONG_FILENAME);
	if (p != nullptr) {
		tree(depth);
		tlog("filename=\"%s\"\n", p);
	}
}

void gi_print(unsigned int depth, const tarray_set &tset,
    const PROPERTY_XNAME *(*get_propname)(propid_t))
{
	for (size_t i = 0; i < tset.count; ++i) {
		tree(depth);
		tlog("set %zu\n", i);
		gi_print(depth + 1, *tset.pparray[i], get_propname);
	}
}

void gi_print(unsigned int depth, const message_content &ctnt,
    const PROPERTY_XNAME *(*get_propname)(propid_t))
{
	gi_print(depth, ctnt.proplist, get_propname);
	auto &r = ctnt.children.prcpts;
	if (r != nullptr) {
		for (size_t n = 0; n < r->count; ++n) {
			tree(depth);
			tlog("Recipient #%zu\n", n);
			if (r->pparray[n] != nullptr)
				gi_print(depth + 1, *r->pparray[n], get_propname);
		}
	}
	auto &a = ctnt.children.pattachments;
	if (a != nullptr) {
		for (size_t n = 0; n < a->count; ++n) {
			tree(depth);
			tlog("Attachment #%zu\n", n);
			auto atc = a->pplist[n];
			if (atc == nullptr)
				continue;
			gi_print(depth + 1, atc->proplist, get_propname);
			if (atc->pembedded == nullptr)
				continue;
			tree(depth + 1);
			tlog("Embedded message\n");
			gi_print(depth + 2, *atc->pembedded, get_propname);
		}
	}
}

}
