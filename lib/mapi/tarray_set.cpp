// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021-2026 grommunio GmbH
// This file is part of Gromox.
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <gromox/mapidefs.h>

TARRAY_SET* tarray_set_init()
{
	auto pset = gromox::me_alloc<TARRAY_SET>();
	if (NULL == pset) {
		return NULL;
	}
	pset->count = 0;
	auto count = gx_capacity(pset->count, SR_GROW_TPROPVAL_ARRAY);
	pset->pparray = gromox::me_alloc<TPROPVAL_ARRAY *>(count);
	if (NULL == pset->pparray) {
		free(pset);
		return NULL;
	}
	return pset;
}

void tarray_set_free(TARRAY_SET *pset)
{
	if (pset == nullptr)
		return;
	for (size_t i = 0; i < pset->count; ++i)
		if (NULL != pset->pparray[i]) {
			tpropval_array_free(pset->pparray[i]);
		}
	free(pset->pparray);
	free(pset);
}

void tarray_set::erase(uint32_t index)
{
	auto pset = this;
	TPROPVAL_ARRAY *parray;
	
	if (index >= pset->count) {
		return;
	}
	parray = pset->pparray[index];
	pset->count --;
	if (index != pset->count) {
		memmove(pset->pparray + index, pset->pparray +
			index + 1, sizeof(void*)*(pset->count - index));
	}
	tpropval_array_free(parray);
}

ec_error_t tarray_set::append_move(tpropval_array_ptr &&pproplist)
{
	auto pset = this;
	
	if (pset->count >= 0xFF00)
		return ecInsufficientResrc;
	auto cap = gx_capacity(pset->count, SR_GROW_TPROPVAL_ARRAY);
	if (pset->count >= cap) {
		cap = gx_capacity(pset->count + 1, SR_GROW_TPROPVAL_ARRAY);
		auto list = gromox::re_alloc<TPROPVAL_ARRAY *>(pset->pparray, cap);
		if (list == nullptr)
			return ecMAPIOOM;
		pset->pparray = list;
	}
	pset->pparray[pset->count++] = pproplist.release();
	return ecSuccess;
}

TPROPVAL_ARRAY *tarray_set::emplace()
{
	tpropval_array_ptr p(tpropval_array_init());
	if (p == nullptr)
		return nullptr;
	auto err = append_move(std::move(p));
	if (err == ecSuccess)
		return back();
	else if (err == ecInsufficientResrc)
		errno = ENOSPC;
	else if (err == ecMAPIOOM)
		errno = ENOMEM;
	else
		errno = EIO;
	return nullptr;
}

tarray_set *tarray_set::dup() const
{
	auto pset = this;
	TARRAY_SET *pset1;
	
	pset1 = tarray_set_init();
	if (NULL == pset1) {
		return NULL;
	}
	for (const auto &row : *pset) {
		tpropval_array_ptr pproplist(row.dup());
		if (NULL == pproplist) {
			tarray_set_free(pset1);
			return NULL;
		}
		auto err = pset1->append_move(std::move(pproplist));
		if (err != ecSuccess) {
			tarray_set_free(pset1);
			if (err == ecInsufficientResrc)
				errno = ENOSPC;
			else if (err == ecMAPIOOM)
				errno = ENOMEM;
			else
				errno = EIO;
			return NULL;
		}
	}
	return pset1;
}
