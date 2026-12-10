// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022-2026 grommunio GmbH
// This file is part of Gromox.
#define _GNU_SOURCE 1 /* strcasestr */
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <tinyxml2.h>
#include <utility>
#include <unordered_map>
#include <gromox/archive.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/fileio.h>
#include <gromox/mapi_types.hpp>
#include <gromox/mapidefs.h>
#include <gromox/paths.h>
#include <gromox/util.hpp>
#include <libHX/io.h>
#include <libHX/string.h>

using namespace gromox;

static std::once_flag wintz_once;
static errno_t wintz_load_err{0};
static gromox::archive tzd_archive;
static std::unordered_map<std::string, std::string> iana_to_wzone;
static std::unordered_map<std::string, std::string> wzone_to_tzdef;
static std::unordered_map<std::string, std::string> iana_links;

static errno_t wintz_load_namemap(const archive &arc)
{
	auto fp = arc.find("windowsZones.xml");
	if (fp == nullptr) {
		mlog(LV_ERR, "Could not open windowsZones.xml: %s", strerror(ENOENT));
		return ENOENT;
	}
	tinyxml2::XMLDocument doc;
	auto ret = doc.Parse(fp->data(), fp->size());
	if (ret != tinyxml2::XML_SUCCESS) {
		mlog(LV_ERR, "Failed to load/parse windowsZones.xml");
		return EIO;
	}
	auto node = doc.RootElement();
	if (node == nullptr)
		return EIO;
	auto name = node->Name();
	if (name == nullptr || strcasecmp(name, "supplementalData") != 0) {
		mlog(LV_ERR, "No supplemental root element");
		return EIO;
	}
	node = node->FirstChildElement("windowsZones");
	if (node == nullptr) {
		mlog(LV_ERR, "No windowsZones element");
		return EIO;
	}
	node = node->FirstChildElement("mapTimezones");
	if (node == nullptr) {
		mlog(LV_ERR, "No mapTimezones element");
		return EIO;
	}
	for (node = node->FirstChildElement("mapZone");
	     node != nullptr; node = node->NextSiblingElement("mapZone")) {
		auto oattr = node->FindAttribute("other");
		auto iattr  = node->FindAttribute("type");
		if (oattr == nullptr || iattr == nullptr)
			continue;
		auto oval = oattr->Value();
		auto ival = iattr->Value();
		if (oval == nullptr || ival == nullptr)
			continue;
		std::string ovs = oval, ivs = ival;
		HX_strlower(ivs.data());
		/* Follow filename shortening logic from getzones.cpp */
		auto p = strcasestr(ovs.c_str(), " Standard Time");
		if (p != nullptr)
			ovs.erase(p - ovs.c_str(), 14);
		replace_unsafe_basename(ovs.data());
		for (auto &&i : gx_split(ivs, ' '))
			if (!i.empty())
				iana_to_wzone.emplace(std::move(i), ovs);
	}
	return 0;
}

/*
 * windowsZones.xml only knows the canonical IANA names. Clients also send
 * link names like Atlantic/Jan_Mayen, so learn the links of the tz
 * database from the "L target link" lines in tzdata.zi.
 */
static void wintz_load_links()
{
	std::vector<std::string> lines;
	if (read_file_by_line("/usr/share/zoneinfo/tzdata.zi", lines) != 0)
		return;
	for (auto &line : lines) {
		if (line.size() < 2 || line[0] != 'L' || line[1] != ' ')
			continue;
		HX_strlower(line.data());
		auto f = gx_split(line, ' ');
		if (f.size() == 3 && !f[1].empty() && !f[2].empty())
			iana_links.emplace(std::move(f[2]), std::move(f[1]));
	}
}

static errno_t wintz_load_tables()
{
	static constexpr char pak[] = PKGDATADIR "/timezone.pak";
	auto err = tzd_archive.open(pak);
	if (err == ENOENT) {
		return 0;
	} else if (err != 0) {
		mlog(LV_ERR, "%s: Could not read %s: %s", __func__, pak, strerror(err));
		return err;
	}
	err = wintz_load_namemap(tzd_archive);
	if (err == 0)
		wintz_load_links();
	return err;
}

/*
 * The tables are read without a lock, so a caller that comes while another
 * thread loads has to wait for the complete tables. All callers get the
 * result of the one load.
 */
static errno_t wintz_load_once()
{
	std::call_once(wintz_once, [] { wintz_load_err = wintz_load_tables(); });
	return wintz_load_err;
}

namespace gromox {

/**
 * Shorten a Windows zone name to the name layout used in the
 * timezone.pak archive.
 */
static std::string wzone_basename(const char *izone)
{
	std::string name = izone;
	/* A tzd blob encodes both ST and DT */
	auto p = strcasestr(name.c_str(), " Standard Time");
	if (p == nullptr)
		p = strcasestr(name.c_str(), " Daylight Time");
	if (p != nullptr)
		name.erase(p - name.c_str(), 14);
	replace_unsafe_basename(name.data());
	name.resize(strlen(name.c_str()));
	return name;
}

const std::string_view *wintz_to_tzdef(const char *izone)
{
	if (wintz_load_once() != 0)
		return nullptr;
	return tzd_archive.find(wzone_basename(izone) + ".tzd");
}

std::vector<std::string_view> wintz_all_tzdefs()
{
	std::vector<std::string_view> out;
	if (wintz_load_once() != 0)
		return out;
	for (const auto &[name, data] : tzd_archive.list())
		if (class_match_suffix(name.c_str(), ".tzd") == 0)
			out.emplace_back(data);
	return out;
}

const std::string_view *ianatz_to_tzdef(const char *izone)
{
	if (wintz_load_once() != 0)
		return nullptr;
	std::string lizone = izone;
	HX_strlower(lizone.data());
	auto wi = iana_to_wzone.find(lizone);
	/* Follow a few links, tzdata has no chains, but be safe */
	for (unsigned int i = 0; i < 4 && wi == iana_to_wzone.end(); ++i) {
		auto li = iana_links.find(lizone);
		if (li == iana_links.end())
			return nullptr;
		lizone = li->second;
		wi = iana_to_wzone.find(lizone);
	}
	if (wi == iana_to_wzone.end())
		return nullptr;
	return wintz_to_tzdef(wi->second.c_str());
}

/**
 * Look up a time zone definition blob by IANA name, then by Windows name.
 */
const std::string_view *lookup_tz_get_sv(const char *name)
{
	auto sv = ianatz_to_tzdef(name);
	return sv != nullptr ? sv : wintz_to_tzdef(name);
}

std::optional<TZDEF> lookup_tz_get_tzdef(const char *name)
{
	auto sv = lookup_tz_get_sv(name);
	return sv != nullptr ? EXT_PULL::bin_to_tzdef(*sv) : std::nullopt;
}

std::optional<TZDEF> binary_to_tzdef(const BINARY *sv)
{
	return sv != nullptr ? EXT_PULL::bin_to_tzdef(*sv) : std::nullopt;
}

}
