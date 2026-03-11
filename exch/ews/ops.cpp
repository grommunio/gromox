// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022–2026 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <limits>
#include <unordered_set>
#include <variant>
#include <vector>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <gromox/ab_tree.hpp>
#include <gromox/algorithm.hpp>
#include <gromox/clock.hpp>
#include <gromox/element_data.hpp>
#include <gromox/fileio.h>
#include <gromox/freebusy.hpp>
#include <gromox/json.hpp>
#include <gromox/mapitags.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/namedtags.hpp>
#include <gromox/propval.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/usercvt.hpp>
#include <gromox/util.hpp>
#include "exceptions.hpp"
#include "ops.hpp"

namespace gromox::EWS::Requests {

using namespace gromox;
using namespace gromox::EWS::Exceptions;
using namespace gromox::EWS::Structures;

/**
 * @brief      Returns whether a folder is a calendar folder
 */
bool isCalendar(const EWSContext &ctx, const std::string &dir,
    uint64_t fid)
{
	static constexpr proptag_t tags[] = {PR_CONTAINER_CLASS};
	auto cls = ctx.getFolderProps(dir, fid, tags).get<const char>(PR_CONTAINER_CLASS);
	return cls != nullptr && class_match_prefix(cls, "IPF.Appointment") == 0;
}

/**
 * @brief      Returns the rights of the user on a folder for reading its items
 *
 * frightsFreeBusySimple and frightsFreeBusyDetailed only grant access to
 * the items of calendar folders. Without frightsReadAny they are removed
 * from the rights on any other folder. frightsReadAny grants more than
 * both on every folder, so with it the rights are returned unchanged and
 * the folder class is not looked up.
 */
uint32_t itemRights(const EWSContext &ctx, const std::string &dir,
    uint64_t fid)
{
	auto rights = ctx.permissions(dir, fid);
	if (rights & frightsReadAny)
		return rights;
	if (rights & fbRights && !isCalendar(ctx, dir, fid))
		rights &= ~fbRights;
	return rights;
}

/**
 * @brief      Get the property tags a restriction leaf tests
 *
 * @return     Number of tags stored in @p tags
 */
static size_t leafTags(RESTRICTION &r, proptag_t *tags[2])
{
	switch (r.rt) {
	case mapi_rtype::content:
		tags[0] = &r.cont->proptag;
		return 1;
	case mapi_rtype::property:
		tags[0] = &r.prop->proptag;
		return 1;
	case mapi_rtype::propcmp:
		tags[0] = &r.pcmp->proptag1;
		tags[1] = &r.pcmp->proptag2;
		return 2;
	case mapi_rtype::bitmask:
		tags[0] = &r.bm->proptag;
		return 1;
	case mapi_rtype::exist:
		tags[0] = &r.exist->proptag;
		return 1;
	default:
		return 0;
	}
}

/**
 * @brief      Copy a restriction leaf so its tags can be changed
 */
static RESTRICTION copyLeaf(const RESTRICTION &r)
{
	RESTRICTION c;
	c.rt = r.rt;
	switch (r.rt) {
	case mapi_rtype::content:
		c.cont = EWSContext::construct<RESTRICTION_CONTENT>(*r.cont);
		break;
	case mapi_rtype::property:
		c.prop = EWSContext::construct<RESTRICTION_PROPERTY>(*r.prop);
		break;
	case mapi_rtype::propcmp:
		c.pcmp = EWSContext::construct<RESTRICTION_PROPCOMPARE>(*r.pcmp);
		break;
	case mapi_rtype::bitmask:
		c.bm = EWSContext::construct<RESTRICTION_BITMASK>(*r.bm);
		break;
	default:
		c.exist = EWSContext::construct<RESTRICTION_EXIST>(*r.exist);
		break;
	}
	return c;
}

/**
 * @brief      Build a restriction matching the private or the public items
 *
 * Private items have PR_SENSITIVITY set to SENSITIVITY_PRIVATE, public
 * items are all others.
 */
RESTRICTION *matchPrivate(bool priv)
{
	auto eq = EWSContext::construct<RESTRICTION_PROPERTY>();
	eq->relop = priv ? relop::eq : relop::ne;
	eq->proptag = eq->propval.proptag = PR_SENSITIVITY;
	eq->propval.pvalue = EWSContext::construct<uint32_t>(SENSITIVITY_PRIVATE);
	auto res = EWSContext::construct<RESTRICTION>();
	res->rt = mapi_rtype::property;
	res->prop = eq;
	return res;
}

/**
 * @brief      Limit a restriction to the properties the reader may read
 *
 * A property that the reader may not read in an item is treated as absent
 * from that item, so the result never depends on its value.
 *
 * - A node on a property that is readable in no item gets property ID 0
 *   in its tag. No message has a property with that ID.
 * - A node on a property that is readable in public items only, see
 *   sShape::Query, becomes (public AND node) OR (private AND node0). In
 *   node0 that property has ID 0.
 * - A node that tests no single property is replaced by RES_EXIST on
 *   property ID 0, which matches no item, unless the reader may read
 *   every property of every item. EWS builds no such nodes.
 */
void limitRestriction(const sShape &shape, RESTRICTION &r)
{
	switch (r.rt) {
	case mapi_rtype::r_and:
	case mapi_rtype::r_or:
		for (auto &sub : *r.andor)
			limitRestriction(shape, sub);
		return;
	case mapi_rtype::r_not:
		return limitRestriction(shape, r.xnot->res);
	default:
		break;
	}
	proptag_t *tags[2];
	auto n = leafTags(r, tags);
	if (n == 0) {
		if (!shape.allReadable()) {
			r.rt = mapi_rtype::exist;
			r.exist = EWSContext::construct<RESTRICTION_EXIST>();
		}
		return;
	}
	bool publicOnly = false;
	for (size_t i = 0; i < n; ++i) {
		auto q = shape.queryable(*tags[i]);
		if (q == sShape::Query::none)
			*tags[i] = PROP_TAG(PROP_TYPE(*tags[i]), 0);
		else if (q == sShape::Query::publicOnly)
			publicOnly = true;
	}
	if (!publicOnly)
		return;
	auto node0 = EWSContext::construct<RESTRICTION>(copyLeaf(r));
	n = leafTags(*node0, tags);
	for (size_t i = 0; i < n; ++i)
		if (shape.queryable(*tags[i]) == sShape::Query::publicOnly)
			*tags[i] = PROP_TAG(PROP_TYPE(*tags[i]), 0);
	auto node = EWSContext::construct<RESTRICTION>(r);
	r = *tRestriction::any(tRestriction::all(matchPrivate(false), node),
	    tRestriction::all(matchPrivate(true), node0));
}

/**
 * @brief      Limit filter and sort order to the properties the reader may read
 *
 * The filter is edited by limitRestriction(). Each sort key is handled
 * by the items in which the reader may read its property, see
 * sShape::Query.
 *
 * - In all items: the key is kept.
 * - In public items only: the key is kept. Private items then come from
 *   a table of their own, sorted by the keys readable in all items, and
 *   are listed after the others.
 * - In no item: the key is removed.
 *
 * Private items never reveal more than public ones, so no key is readable
 * in private items only.
 *
 * @param      shape     Shape restricted to the folder
 * @param      res       Restriction to limit
 * @param      sort      Sort order to limit
 * @param      privSort  Set to the order of the private items
 *
 * @return     Whether private items need a table of their own
 */
bool limitQuery(const sShape &shape, RESTRICTION *&res,
    SORTORDER_SET *&sort, SORTORDER_SET *&privSort)
{
	privSort = nullptr;
	if (res != nullptr)
		limitRestriction(shape, *res);
	if (sort == nullptr)
		return false;
	auto keep = EWSContext::construct<SORTORDER_SET>();
	keep->psort = EWSContext::alloc<SORT_ORDER>(sort->count);
	auto priv = EWSContext::construct<SORTORDER_SET>();
	priv->psort = EWSContext::alloc<SORT_ORDER>(sort->count);
	for (const auto &key : *sort) {
		auto q = shape.queryable(PROP_TAG(key.type, key.propid));
		if (q == sShape::Query::none)
			continue;
		keep->psort[keep->count++] = key;
		if (q == sShape::Query::all)
			priv->psort[priv->count++] = key;
	}
	sort = keep->count > 0 ? keep : nullptr;
	if (priv->count == keep->count)
		return false;
	privSort = priv->count > 0 ? priv : nullptr;
	return true;
}

}
