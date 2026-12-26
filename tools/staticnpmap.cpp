// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2023–2024 grommunio GmbH
// This file is part of Gromox.
#include <algorithm>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <gromox/genimport.hpp>
#include <gromox/mapidefs.h>

namespace gromox {

struct namedprop_bimap {
	public:
	std::pair<gromox::propid_t, bool> emplace_2(gromox::propid_t, const PROPERTY_XNAME &);
	std::pair<gromox::propid_t, bool> emplace_2(gromox::propid_t, PROPERTY_XNAME &&);
	gromox::propid_t emplace(gromox::propid_t a, const PROPERTY_XNAME &b) { return emplace_2(a, PROPERTY_XNAME(b)).first; }
	gromox::propid_t emplace(gromox::propid_t a, PROPERTY_XNAME &&b) { return emplace_2(a, std::move(b)).first; }

	gromox::gi_name_map_t fwd;
	std::unordered_map<std::string, gromox::propid_t> rev;
	gromox::propid_t nextid = 0x8000;
};

std::pair<gromox::propid_t, bool>
namedprop_bimap::emplace_2(gromox::propid_t desired_propid,
    const PROPERTY_XNAME &name)
{
	if (desired_propid == 0)
		desired_propid = nextid;
	if (desired_propid == UINT16_MAX)
		return {0, false};
	auto [iter, newly_added] = rev.emplace(static_cast<property_name>(name).repr(10), desired_propid);
	if (!newly_added)
		return {iter->second, false};
	fwd.emplace(PROP_TAG(PT_UNSPECIFIED, desired_propid), name);
	nextid = std::max(nextid, static_cast<gromox::propid_t>(desired_propid + 1));
	return {desired_propid, true};
}

std::pair<gromox::propid_t, bool>
namedprop_bimap::emplace_2(gromox::propid_t desired_propid,
    PROPERTY_XNAME &&name)
{
	if (desired_propid == 0)
		desired_propid = nextid;
	if (desired_propid == UINT16_MAX)
		return {0, false};
	/*
	 * Purpose of the rmap is to detect previously-added names.
	 * A text representation is used so we don't have to hash<PROPERTY_XNAME>.
	 */
	auto [iter, newly_added] = rev.emplace(static_cast<property_name>(name).repr(10), desired_propid);
	if (!newly_added)
		return {iter->second, false};
	fwd.emplace(PROP_TAG(PT_UNSPECIFIED, desired_propid), std::move(name));
	nextid = std::max(nextid, static_cast<gromox::propid_t>(desired_propid + 1));
	return {desired_propid, true};
}

}

static gromox::namedprop_bimap static_namedprop_map;

static bool ee_get_propids(std::span<const property_name> names, PROPID_ARRAY *ids) __attribute__((unused));
static bool ee_get_propids(std::span<const property_name> names, PROPID_ARRAY *ids) try
{
	auto z = names.size();
	ids->resize(z);
	for (size_t i = 0; i < z; ++i)
		(*ids)[i] = static_namedprop_map.emplace(0, names[i]);
	return true;
} catch (const std::bad_alloc &) {
	gromox::mlog(LV_ERR, "E-2237: ENOMEM");
	return false;
}

static const PROPERTY_XNAME *ee_get_propname(gromox::propid_t) __attribute__((unused));
static const PROPERTY_XNAME *ee_get_propname(gromox::propid_t propid)
{
	auto i = static_namedprop_map.fwd.find(PROP_TAG(PT_UNSPECIFIED, propid));
	return i != static_namedprop_map.fwd.end() ? &i->second : nullptr;
}
