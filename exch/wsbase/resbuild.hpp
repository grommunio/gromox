// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <string>
#include <vector>
#include <gromox/mapidefs.h>

namespace gromox::wsbase {

/**
 * Builders for the nodes of a restriction
 *
 * @env: Object whose member alloc(size_t) returns void *
 *
 * All memory comes from @env. A builder throws std::bad_alloc when alloc()
 * returns a null pointer. A RESTRICTION is taken and returned by value.
 */
template<typename E> struct resbuild {
	explicit resbuild(E &e) : env(e) {}

	template<typename T> T *mk()
	{
		auto p = env.alloc(sizeof(T));
		if (p == nullptr)
			throw std::bad_alloc();
		return new(p) T{};
	}
	template<typename T> T *mk(size_t n)
	{
		auto p = static_cast<T *>(env.alloc(sizeof(T) * n));
		if (p == nullptr)
			throw std::bad_alloc();
		for (size_t i = 0; i < n; ++i)
			new(&p[i]) T{};
		return p;
	}
	char *str(const std::string &s)
	{
		auto p = static_cast<char *>(env.alloc(s.size() + 1));
		if (p == nullptr)
			throw std::bad_alloc();
		memcpy(p, s.c_str(), s.size() + 1);
		return p;
	}
	BINARY *bin(const std::string &s)
	{
		auto b = mk<BINARY>();
		b->cb = s.size();
		b->pv = env.alloc(s.size() > 0 ? s.size() : 1);
		if (b->pv == nullptr)
			throw std::bad_alloc();
		memcpy(b->pv, s.data(), s.size());
		return b;
	}
	template<typename T> T *num(T v)
	{
		auto p = mk<T>();
		*p = v;
		return p;
	}

	RESTRICTION res(mapi_rtype t, void *p)
	{
		RESTRICTION r;
		r.rt = t;
		r.pres = p;
		return r;
	}
	RESTRICTION list(mapi_rtype t, const std::vector<RESTRICTION> &v)
	{
		auto l = mk<RESTRICTION_AND_OR>();
		l->count = v.size();
		l->pres = mk<RESTRICTION>(v.size());
		std::copy(v.begin(), v.end(), l->pres);
		return res(t, l);
	}
	/* RES_OR only when there is more than one leaf */
	RESTRICTION any(const std::vector<RESTRICTION> &v)
	{
		return v.size() == 1 ? v[0] : list(RES_OR, v);
	}
	/* RES_AND only when there is more than one leaf */
	SRestriction all(const std::vector<SRestriction> &v)
	{
		return v.size() == 1 ? v[0] : list(RES_AND, v);
	}
	RESTRICTION xnot(const RESTRICTION &in)
	{
		auto n = mk<RESTRICTION_NOT>();
		n->res = in;
		return res(RES_NOT, n);
	}
	SRestriction sub(uint32_t subobject, const SRestriction &in)
	{
		auto s = mk<RESTRICTION_SUBOBJ>();
		s->subobject = subobject;
		s->res = in;
		return res(RES_SUBRESTRICTION, s);
	}
	RESTRICTION content(proptag_t tag, uint32_t fl, const std::string &s)
	{
		auto c = mk<RESTRICTION_CONTENT>();
		c->fuzzy_level = fl;
		c->proptag = tag;
		c->propval.proptag = PROP_TYPE(tag) == PT_BINARY ? tag :
		                     CHANGE_PROP_TYPE(tag, PT_UNICODE);
		c->propval.pvalue = PROP_TYPE(tag) == PT_BINARY ?
		                    static_cast<void *>(bin(s)) : str(s);
		return res(RES_CONTENT, c);
	}
	RESTRICTION prop(relop op, proptag_t tag, void *v)
	{
		auto p = mk<RESTRICTION_PROPERTY>();
		p->relop = op;
		p->proptag = tag;
		p->propval.proptag = tag;
		p->propval.pvalue = v;
		return res(RES_PROPERTY, p);
	}
	RESTRICTION eq_bool(proptag_t tag, bool v)
	{
		return prop(RELOP_EQ, tag, num<uint8_t>(v));
	}

	E &env;
};

}
