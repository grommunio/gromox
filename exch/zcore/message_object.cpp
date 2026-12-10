// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2020–2026 grommunio GmbH
// This file is part of Gromox.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <utility>
#include <vector>
#include <libHX/string.h>
#include <gromox/algorithm.hpp>
#include <gromox/ext_buffer.hpp>
#include <gromox/mapi_types.hpp>
#include <gromox/mapidefs.h>
#include <gromox/mysql_adaptor.hpp>
#include <gromox/pcl.hpp>
#include <gromox/rop_util.hpp>
#include <gromox/ruleproc.hpp>
#include <gromox/util.hpp>
#include "common_util.hpp"
#include "exmdb_client.hpp"
#include "ics_state.hpp"
#include "objects.hpp"
#include "store_object.hpp"
#include "system_services.hpp"
#include "zserver.hpp"

using namespace gromox;

static ec_error_t message_object_set_properties_internal(message_object *, bool check, const TPROPVAL_ARRAY *);

ec_error_t message_object::get_recipient_all_proptags(PROPTAG_ARRAY *pproptags)
{
	auto pmessage = this;
	return exmdb_client->get_message_instance_rcpts_all_proptags(
	       pmessage->pstore->get_dir(), pmessage->instance_id, pproptags) ?
	       ecSuccess : ecRpcFailed;
}

std::unique_ptr<message_object> message_object::create(store_object *pstore,
    BOOL b_new, cpid_t cpid, eid_t message_id, void *pparent,
    uint32_t tag_access, BOOL b_writable, std::shared_ptr<ics_state> pstate)
{
	uint64_t *pchange_num;
	std::unique_ptr<message_object> pmessage;
	try {
		pmessage.reset(new message_object);
	} catch (const std::bad_alloc &) {
		return NULL;
	}
	pmessage->pstore = pstore;
	pmessage->b_new = b_new;
	pmessage->cpid = cpid;
	pmessage->message_id = message_id;
	pmessage->tag_access = tag_access;
	pmessage->b_writable = b_writable;
	pmessage->pstate = std::move(pstate);
	if (0 == message_id) {
		pmessage->pembedding = static_cast<attachment_object *>(pparent);
		if (!exmdb_client->load_embedded_instance(pstore->get_dir(),
		    b_new, static_cast<attachment_object *>(pparent)->instance_id,
		    &pmessage->instance_id))
			return NULL;
		/* cannot find embedded message in attachment, return
			immediately to caller and the caller check the
			result by calling message_object_get_instance_id */
		if (!b_new && pmessage->instance_id == 0)
			return pmessage;
	} else {
		pmessage->folder_id = *static_cast<eid_t *>(pparent);
		if (pmessage->pstore->b_private) {
			if (!exmdb_client->load_message_instance(pstore->get_dir(),
			    nullptr, cpid, b_new, pmessage->folder_id, message_id,
			    &pmessage->instance_id))
				return NULL;
		} else {
			auto pinfo = zs_get_info();
			if (!exmdb_client->load_message_instance(pstore->get_dir(),
			    pinfo->get_username(), cpid, b_new, pmessage->folder_id,
			    message_id, &pmessage->instance_id))
				return NULL;
		}
	}
	if (pmessage->instance_id == 0)
		return NULL;
	if (!b_new) {
		if (!exmdb_client_get_instance_property(pstore->get_dir(),
		    pmessage->instance_id, PidTagChangeNumber,
		    reinterpret_cast<void **>(&pchange_num)))
			return NULL;
		if (pchange_num != nullptr)
			pmessage->change_num = *pchange_num;
	}
	return pmessage;
}

ec_error_t message_object::check_original_touched(BOOL *pb_touched)
{
	auto pmessage = this;
	uint64_t *pchange_num;
	
	if (pmessage->b_new) {
		*pb_touched = FALSE;
		return ecSuccess;
	}
	if (0 != pmessage->message_id) {
		if (!exmdb_client_get_message_property(pmessage->pstore->get_dir(),
		    nullptr, CP_ACP, pmessage->message_id, PidTagChangeNumber,
		    reinterpret_cast<void **>(&pchange_num)))
			return ecRpcFailed;
	} else {
		if (!exmdb_client->get_embedded_cn(pmessage->pstore->get_dir(),
		    pmessage->instance_id, &pchange_num))
			return ecRpcFailed;
	}
	/* if it cannot find PidTagChangeNumber, it means message does not exist any more */
	*pb_touched = pchange_num == nullptr || *pchange_num != pmessage->change_num ? TRUE : false;
	return ecSuccess;
}

message_object::~message_object()
{	
	auto pmessage = this;
	if (pmessage->instance_id != 0 && exmdb_client.has_value())
		exmdb_client->unload_instance(pmessage->pstore->get_dir(),
			pmessage->instance_id);
}

ec_error_t message_object::init_message(bool fai, cpid_t new_cpid)
{
	auto pmessage = this;
	EXT_PUSH ext_push;
	PROBLEM_ARRAY problems;
	TPROPVAL_ARRAY propvals;
	
	if (!pmessage->b_new)
		return ecInvalidParam;
	propvals.count = 0;
	propvals.ppropval = cu_alloc<TAGGED_PROPVAL>(20);
	if (propvals.ppropval == nullptr)
		return ecServerOOM;
	
	auto msgcpid = cu_alloc<uint32_t>();
	if (msgcpid == nullptr)
		return ecServerOOM;
	*msgcpid = new_cpid;
	propvals.emplace_back(PR_MESSAGE_CODEPAGE, msgcpid);

	auto importance = cu_alloc<uint32_t>();
	if (importance == nullptr)
		return ecServerOOM;
	*importance = IMPORTANCE_NORMAL;
	propvals.emplace_back(PR_IMPORTANCE, importance);
	propvals.emplace_back(PR_MESSAGE_CLASS, "IPM.Note");

	auto sens = cu_alloc<uint32_t>();
	if (sens == nullptr)
		return ecServerOOM;
	*sens = SENSITIVITY_NONE;
	propvals.emplace_back(PR_SENSITIVITY, sens);
	for (auto t : {PR_ORIGINAL_DISPLAY_TO, PR_ORIGINAL_DISPLAY_CC, PR_ORIGINAL_DISPLAY_BCC})
		propvals.emplace_back(t, "");

	auto msgflags = cu_alloc<uint32_t>();
	if (msgflags == nullptr)
		return ecServerOOM;
	*msgflags = MSGFLAG_READ | MSGFLAG_UNSENT | MSGFLAG_EVERREAD | MSGFLAG_UNMODIFIED;
	propvals.emplace_back(PR_MESSAGE_FLAGS, msgflags);

	auto readflag = cu_alloc<uint8_t>();
	if (readflag == nullptr)
		return ecServerOOM;
	*readflag = 1;
	propvals.emplace_back(PR_READ, readflag);

	auto assocflag = cu_alloc<uint8_t>();
	if (assocflag == nullptr)
		return ecServerOOM;
	*assocflag = fai;
	propvals.emplace_back(PR_ASSOCIATED, assocflag);

	auto trustsender = cu_alloc<uint32_t>();
	if (trustsender == nullptr)
		return ecServerOOM;
	*trustsender = 1;
	propvals.emplace_back(PR_TRUST_SENDER, trustsender);

	auto crtime = cu_alloc<uint64_t>();
	if (crtime == nullptr)
		return ecServerOOM;
	*crtime = rop_util_current_nttime();
	propvals.emplace_back(PR_CREATION_TIME, crtime);

	auto search_key = common_util_guid_to_binary(GUID::random_new());
	if (search_key == nullptr)
		return ecServerOOM;
	propvals.emplace_back(PR_SEARCH_KEY, search_key);

	auto msglcid = cu_alloc<uint32_t>();
	if (msglcid == nullptr)
		return ecServerOOM;
	*msglcid = uint_value_zero;
	propvals.emplace_back(PR_MESSAGE_LOCALE_ID, msglcid);
	propvals.emplace_back(PR_LOCALE_ID, msglcid);

	auto pinfo = zs_get_info();
	std::string dispname;
	auto dnptr = mysql_adaptor_get_user_displayname(pinfo->get_username(), dispname) &&
	             !dispname.empty() ? common_util_dup(dispname) :
	             common_util_dup(pinfo->get_username());
	if (dnptr == nullptr)
		return ecServerOOM;
	propvals.emplace_back(PR_CREATOR_NAME, std::move(dnptr));

	auto abk_eid = common_util_username_to_addressbook_entryid(pinfo->get_username());
	if (abk_eid == nullptr)
		return ecServerOOM;
	propvals.emplace_back(PR_CREATOR_ENTRYID, abk_eid);

	char id_string[UADDR_SIZE+2];
	auto err = make_inet_msgid(id_string, std::size(id_string), 0x5a54);
	if (err != ecSuccess)
		return err;
	propvals.emplace_back(PR_INTERNET_MESSAGE_ID, id_string);

	if (!exmdb_client->set_instance_properties(pmessage->pstore->get_dir(),
	    pmessage->instance_id, &propvals, &problems))
		return ecRpcFailed;
	pmessage->b_touched = TRUE;
	return ecSuccess;
}

ec_error_t message_object::save() try
{
	auto pmessage = this;
	uint32_t result;
	BINARY *pbin_pcl;
	TAGGED_PROPVAL tmp_propval;
	TPROPVAL_ARRAY tmp_propvals;
	
	if (!pmessage->b_new && !pmessage->b_touched)
		return ecSuccess;
	auto dir = pmessage->pstore->get_dir();
	auto pinfo = zs_get_info();
	if (!exmdb_client->allocate_cn(dir, &pmessage->change_num))
		return ecError;
	void *assoc = nullptr;
	if (!exmdb_client_get_instance_property(dir, pmessage->instance_id,
	    PR_ASSOCIATED, &assoc))
		return ecError;
	BOOL b_fai = pvb_disabled(assoc) ? false : TRUE;
	tmp_propvals.count = 0;
	tmp_propvals.ppropval = cu_alloc<TAGGED_PROPVAL>(8);
	if (tmp_propvals.ppropval == nullptr)
		return ecServerOOM;
	
	auto modtime = cu_alloc<uint64_t>();
	if (modtime == nullptr)
		return ecServerOOM;
	*modtime = rop_util_current_nttime();
	tmp_propvals.emplace_back(PR_LOCAL_COMMIT_TIME, modtime);
	if (!ct_contains(changed_proptags, PR_LAST_MODIFICATION_TIME))
		tmp_propvals.emplace_back(PR_LAST_MODIFICATION_TIME, modtime);
	
	if (!ct_contains(changed_proptags, PR_LAST_MODIFIER_NAME)) {
		const char *u = pinfo->get_username();
		std::string dispname;
		auto v = mysql_adaptor_get_user_displayname(u, dispname) && !dispname.empty() ?
		         common_util_dup(dispname) : common_util_dup(u);
		if (v == nullptr)
			return ecServerOOM;
		tmp_propvals.emplace_back(PR_LAST_MODIFIER_NAME, std::move(v));
	}
	
	auto abk_eid = common_util_username_to_addressbook_entryid(pinfo->get_username());
	if (abk_eid == nullptr)
		return ecError;
	tmp_propvals.emplace_back(PR_LAST_MODIFIER_ENTRYID, abk_eid);

	if (0 != pmessage->message_id) {
		if (!exmdb_client_get_instance_property(dir,
		    pmessage->instance_id, PR_PREDECESSOR_CHANGE_LIST,
		    reinterpret_cast<void **>(&pbin_pcl)))
			return ecError;
		if (!pmessage->b_new && pbin_pcl == nullptr)
			return ecError;

		auto pbin_changekey = cu_xid_to_bin({pmessage->pstore->guid(), pmessage->change_num});
		if (pbin_changekey == nullptr)
			return ecError;
		tmp_propvals.emplace_back(PR_CHANGE_KEY, pbin_changekey);

		pbin_pcl = common_util_pcl_append(pbin_pcl, pbin_changekey);
		if (pbin_pcl == nullptr)
			return ecError;
		tmp_propvals.emplace_back(PR_PREDECESSOR_CHANGE_LIST, pbin_pcl);
	}
	
	auto err = message_object_set_properties_internal(pmessage, false, &tmp_propvals);
	if (err != ecSuccess)
		return err;
	
	/* change number of embedding message is used for message
		modification's check when the rop_savechangesmessage
		is called, it is useless for ICS!
	*/
	tmp_propval.proptag = PidTagChangeNumber;
	tmp_propval.pvalue = &pmessage->change_num;
	if (!exmdb_client_set_instance_property(dir,
	    pmessage->instance_id, &tmp_propval, &result))
		return ecServerOOM;
	
	ec_error_t e_result = ecRpcFailed;
	if (!exmdb_client->flush_instance(dir, pmessage->instance_id,
	    &e_result) || e_result != ecSuccess)
		return e_result;

	auto is_new = pmessage->b_new;
	pmessage->b_new = FALSE;
	pmessage->b_touched = FALSE;
	if (0 == pmessage->message_id) {
		pmessage->pembedding->b_touched = TRUE;
		return ecSuccess;
	}
	if (pmessage->pstore->b_private &&
	    (ct_contains(changed_proptags, PR_SCHDINFO_DELEGATE_ENTRYIDS) ||
	    ct_contains(removed_proptags, PR_SCHDINFO_DELEGATE_ENTRYIDS))) {
		void *pvalue = nullptr;
		if (exmdb_client_get_instance_property(dir, pmessage->instance_id,
		    PR_SCHDINFO_DELEGATE_ENTRYIDS, &pvalue))
			cu_flush_delegates(dir, static_cast<const BINARY_ARRAY *>(pvalue));
	}
	
	if (NULL != pmessage->pstate) {
		pmessage->pstate->pgiven->append(pmessage->message_id);
		if (!b_fai)
			pmessage->pstate->pseen->append(pmessage->change_num);
		else
			pmessage->pstate->pseen_fai->append(pmessage->change_num);
	}
	
	if (pmessage->message_id == 0 || b_fai) {
		changed_proptags.clear();
		removed_proptags.clear();
		return ecSuccess;
	}
	if (is_new)
		goto SAVE_FULL_CHANGE;
	if (!exmdb_client->mark_modified(dir, pmessage->message_id))
		return ecError;
 SAVE_FULL_CHANGE:
	changed_proptags.clear();
	removed_proptags.clear();
	/* trigger the rule evaluation under public mode 
		when the message is first saved to the folder */
	if (is_new && !b_fai && pmessage->message_id != 0 &&
	    !pmessage->pstore->b_private)
		exmdb_local_rules_execute(dir, pinfo->get_username(), nullptr,
			pmessage->folder_id, pmessage->message_id,
			DELIVERY_DO_RULES_CL);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ecServerOOM;
}

ec_error_t message_object::reload()
{
	auto pmessage = this;
	BOOL b_result;
	uint64_t *pchange_num;
	
	if (pmessage->b_new)
		return ecSuccess;
	if (!exmdb_client->reload_message_instance(pmessage->pstore->get_dir(),
	    pmessage->instance_id, &b_result) || !b_result)
		return ecRpcFailed;
	changed_proptags.clear();
	removed_proptags.clear();
	pmessage->b_touched = FALSE;
	pmessage->change_num = 0;
	if (pmessage->b_new)
		return ecSuccess;
	if (!exmdb_client_get_instance_property(pmessage->pstore->get_dir(),
	    pmessage->instance_id, PidTagChangeNumber,
	    reinterpret_cast<void **>(&pchange_num)) ||
	    pchange_num == nullptr)
		return ecRpcFailed;
	pmessage->change_num = *pchange_num;
	return ecSuccess;
}

static constexpr proptag_t trimtags[] = {
	PidTagMid, PR_DISPLAY_TO, PR_DISPLAY_CC,
	PR_DISPLAY_BCC, PR_MESSAGE_SIZE, PR_HASATTACH,
	PR_CHANGE_KEY, PidTagChangeNumber,
	PR_PREDECESSOR_CHANGE_LIST, PR_SOURCE_KEY,
	PR_PARENT_SOURCE_KEY,
};

ec_error_t message_object::write_message(const MESSAGE_CONTENT &content)
{
	auto pmsgctnt = &content;
	auto pmessage = this;
	PROPTAG_ARRAY proptags;
	PROBLEM_ARRAY tmp_problems;
	
	auto msgctnt = content;
	msgctnt.proplist.ppropval = cu_alloc<TAGGED_PROPVAL>(pmsgctnt->proplist.count + 2);
	if (msgctnt.proplist.ppropval == nullptr)
		return ecServerOOM;
	memcpy(msgctnt.proplist.ppropval, pmsgctnt->proplist.ppropval,
				sizeof(TAGGED_PROPVAL)*pmsgctnt->proplist.count);
	for (auto t : trimtags)
		common_util_remove_propvals(&msgctnt.proplist, t);
	/* oxcical/oxvcard output lacks these, keep the instance's values */
	if (!msgctnt.proplist.has(PR_CREATION_TIME)) {
		uint64_t *crtime = nullptr;
		if (!exmdb_client_get_instance_property(pmessage->pstore->get_dir(),
		    pmessage->instance_id, PR_CREATION_TIME,
		    reinterpret_cast<void **>(&crtime)))
			return ecRpcFailed;
		if (crtime == nullptr) {
			crtime = cu_alloc<uint64_t>();
			if (crtime == nullptr)
				return ecServerOOM;
			*crtime = rop_util_current_nttime();
		}
		msgctnt.proplist.emplace_back(PR_CREATION_TIME, crtime);
	}
	if (!msgctnt.proplist.has(PR_CLIENT_SUBMIT_TIME)) {
		uint64_t *subtime = nullptr;
		if (!exmdb_client_get_instance_property(pmessage->pstore->get_dir(),
		    pmessage->instance_id, PR_CLIENT_SUBMIT_TIME,
		    reinterpret_cast<void **>(&subtime)))
			return ecRpcFailed;
		msgctnt.proplist.emplace_back(PR_CLIENT_SUBMIT_TIME, subtime != nullptr ?
			subtime : msgctnt.proplist.get<uint64_t>(PR_CREATION_TIME));
	}
	if (!exmdb_client->clear_message_instance(pmessage->pstore->get_dir(),
	    pmessage->instance_id))
		return ecRpcFailed;
	if (!exmdb_client->write_message_instance(pmessage->pstore->get_dir(),
	    pmessage->instance_id, &msgctnt, TRUE, &proptags, &tmp_problems))
		return ecRpcFailed;
	changed_proptags.clear();
	removed_proptags.clear();
	pmessage->b_new = TRUE;
	pmessage->b_touched = TRUE;
	return ecSuccess;
}

ec_error_t message_object::read_recipients(uint32_t row_id, uint16_t need_count,
    TARRAY_SET *pset)
{
	auto pmessage = this;
	return exmdb_client->get_message_instance_rcpts(pmessage->pstore->get_dir(),
	       pmessage->instance_id, row_id, need_count, pset) ?
	       ecSuccess : ecRpcFailed;
}

ec_error_t message_object::get_rowid_begin(uint32_t *pbegin_id)
{
	auto pmessage = this;
	int last_rowid;
	TARRAY_SET tmp_set;
	
	if (!exmdb_client->get_message_instance_rcpts(pmessage->pstore->get_dir(),
	    pmessage->instance_id, 0, 0xFFFF, &tmp_set))
		return ecRpcFailed;
	last_rowid = -1;
	for (size_t i = 0; i < tmp_set.count; ++i) {
		auto prow_id = tmp_set.pparray[i]->get<int32_t>(PR_ROWID);
		if (prow_id != nullptr && *prow_id > last_rowid)
			last_rowid = *prow_id;
	}
	*pbegin_id = last_rowid + 1;
	return ecSuccess;
}

ec_error_t message_object::get_recipient_num(uint16_t *pnum)
{
	auto pmessage = this;
	return exmdb_client->get_message_instance_rcpts_num(pmessage->pstore->get_dir(),
	       pmessage->instance_id, pnum) ? ecSuccess : ecRpcFailed;
}

ec_error_t message_object::empty_rcpts() try
{
	auto pmessage = this;
	if (!exmdb_client->empty_message_instance_rcpts(pmessage->pstore->get_dir(),
	    pmessage->instance_id))
		return ecRpcFailed;
	pmessage->b_touched = TRUE;
	if (pmessage->b_new || pmessage->message_id == 0)
		return ecSuccess;
	changed_proptags.emplace_back(PR_MESSAGE_RECIPIENTS);
	sort_unique(changed_proptags);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ecServerOOM;
}

ec_error_t message_object::set_rcpts(const tarray_set *pset) try
{
	auto pmessage = this;
	if (!exmdb_client->update_message_instance_rcpts(pmessage->pstore->get_dir(),
	    pmessage->instance_id, pset))
		return ecRpcFailed;
	pmessage->b_touched = TRUE;
	if (pmessage->b_new || pmessage->message_id == 0)
		return ecSuccess;
	changed_proptags.emplace_back(PR_MESSAGE_RECIPIENTS);
	sort_unique(changed_proptags);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ecServerOOM;
}

ec_error_t message_object::get_attachments_num(uint16_t *pnum)
{
	auto pmessage = this;
	return exmdb_client->get_message_instance_attachments_num(pmessage->pstore->get_dir(),
	       pmessage->instance_id, pnum) ? ecSuccess : ecRpcFailed;
}

ec_error_t message_object::delete_attachment(uint32_t attachment_num) try
{
	auto pmessage = this;
	if (!exmdb_client->delete_message_instance_attachment(pmessage->pstore->get_dir(),
	    pmessage->instance_id, attachment_num))
		return ecRpcFailed;
	pmessage->b_touched = TRUE;
	if (pmessage->b_new || pmessage->message_id == 0)
		return ecSuccess;
	changed_proptags.emplace_back(PR_MESSAGE_ATTACHMENTS);
	sort_unique(changed_proptags);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ecServerOOM;
}

ec_error_t message_object::get_attachment_table_all_proptags(PROPTAG_ARRAY *pproptags)
{
	auto pmessage = this;
	return exmdb_client->get_message_instance_attachment_table_all_proptags(
	       pmessage->pstore->get_dir(), pmessage->instance_id, pproptags) ?
	       ecSuccess : ecRpcFailed;
}

ec_error_t message_object::query_attachment_table(proptag_cspan pproptags,
	uint32_t start_pos, int32_t row_needed, TARRAY_SET *pset)
{
	auto pmessage = this;
	return exmdb_client->query_message_instance_attachment_table(
	       pmessage->pstore->get_dir(), pmessage->instance_id, pproptags,
	       start_pos, row_needed, pset) ? ecSuccess : ecRpcFailed;
}

ec_error_t message_object::clear_unsent()
{
	auto pmessage = this;
	uint32_t result;
	uint32_t *pmessage_flags;
	TAGGED_PROPVAL tmp_propval;
	
	if (pmessage->message_id == 0)
		return ecInvalidParam;
	if (!exmdb_client_get_instance_property(pmessage->pstore->get_dir(),
	    pmessage->instance_id, PR_MESSAGE_FLAGS, reinterpret_cast<void **>(&pmessage_flags)))
		return ecRpcFailed;
	if (pmessage_flags == nullptr)
		return ecSuccess;
	*pmessage_flags &= ~MSGFLAG_UNSENT;
	tmp_propval.proptag = PR_MESSAGE_FLAGS;
	tmp_propval.pvalue = pmessage_flags;
	return exmdb_client_set_instance_property(pmessage->pstore->get_dir(),
	       pmessage->instance_id, &tmp_propval, &result) ?
	       ecSuccess : ecRpcFailed;
}

ec_error_t message_object::get_all_proptags(PROPTAG_ARRAY *pproptags)
{
	auto pmessage = this;
	PROPTAG_ARRAY tmp_proptags;
	
	if (!exmdb_client->get_instance_all_proptags(pmessage->pstore->get_dir(),
	    pmessage->instance_id, &tmp_proptags))
		return ecRpcFailed;
	pproptags->count = 0;
	pproptags->pproptag = cu_alloc<proptag_t>(tmp_proptags.count + 15);
	if (pproptags->pproptag == nullptr)
		return ecServerOOM;

	for (unsigned int i = 0; i < tmp_proptags.count; ++i) {
		const auto tag = tmp_proptags.pproptag[i];
		switch (tag) {
		case PidTagMid:
		case PR_ASSOCIATED:
		case PidTagChangeNumber:
			continue;
		default:
			pproptags->emplace_back(tag);
			break;
		}
	}
	static constexpr proptag_t tags1[] = {
		PR_ACCESS, PR_ENTRYID, PR_ACCESS_LEVEL, PR_OBJECT_TYPE,
		PR_PARENT_ENTRYID, PR_RECORD_KEY,
		PR_STORE_RECORD_KEY, PR_MAPPING_SIGNATURE, PR_STORE_ENTRYID,
		PR_MESSAGE_LOCALE_ID, PR_MESSAGE_CODEPAGE,
	};
	for (auto t : tags1)
		pproptags->emplace_back_nd(t);
	if (pmessage->pembedding == nullptr)
		for (auto t : {PR_SOURCE_KEY, PR_PARENT_SOURCE_KEY})
			pproptags->emplace_back_nd(t);
	return ecSuccess;
}

static BOOL msgo_is_readonly_prop(const message_object *pmessage,
   proptag_t proptag)
{ 
	if (PROP_TYPE(proptag) == PT_OBJECT)
		return TRUE;
	switch (proptag) {
	case PR_ACCESS:
	case PR_ACCESS_LEVEL:
	case PR_ASSOCIATED:
	case PidTagChangeNumber:
	case PR_CONVERSATION_ID:
	case PR_CREATOR_NAME:
	case PR_CREATOR_ENTRYID:
	case PR_DISPLAY_BCC:
	case PR_DISPLAY_CC:
	case PR_DISPLAY_TO:
	case PR_ENTRYID:
	case PidTagFolderId:
	case PR_HASATTACH:
	case PR_HAS_NAMED_PROPERTIES:
	case PR_LAST_MODIFIER_ENTRYID:
	case PidTagMid:
	case PidTagMimeSkeleton:
	case PR_NATIVE_BODY_INFO:
	case PR_OBJECT_TYPE:
	case PR_PARENT_ENTRYID:
	case PR_PARENT_SOURCE_KEY:
	case PR_SOURCE_KEY:
	case PR_STORE_ENTRYID:
	case PR_STORE_RECORD_KEY:
	case PR_RECORD_KEY:
	case PR_MESSAGE_SIZE:
	case PR_MSG_STATUS:
		return TRUE;
	case PR_CHANGE_KEY:
	case PR_CREATION_TIME:
	case PR_LAST_MODIFICATION_TIME:
	case PR_PREDECESSOR_CHANGE_LIST:
		if (pmessage->b_new)
			return FALSE;
		return TRUE;
	case PR_READ:
		return pmessage->pembedding != nullptr ? TRUE : false;
	}
	return FALSE;
}

static ec_error_t message_object_get_calculated_property(message_object *pmessage,
    proptag_t proptag, void **ppvalue)
{
	switch (proptag) {
	case PR_ACCESS:
		*ppvalue = &pmessage->tag_access;
		return ecSuccess;
	case PR_ACCESS_LEVEL: {
		auto v = cu_alloc<uint32_t>();
		*ppvalue = v;
		if (*ppvalue == nullptr)
			return ecServerOOM;
		*static_cast<uint32_t *>(*ppvalue) = pmessage->b_writable ? MAPI_MODIFY : 0;
		return ecSuccess;
	}
	case PR_ENTRYID:
		if (pmessage->message_id == 0)
			return ecNotFound;
		*ppvalue = cu_mid_to_entryid(*pmessage->pstore,
						pmessage->folder_id, pmessage->message_id);
		return ecSuccess;
	case PR_SOURCE_KEY:
		if (pmessage->pembedding != nullptr)
			return ecNotFound;
		*ppvalue = cu_mid_to_sk(*pmessage->pstore, pmessage->message_id);
		return ecSuccess;
	case PR_OBJECT_TYPE: {
		auto v = cu_alloc<uint32_t>();
		*ppvalue = v;
		if (v == nullptr)
			return ecServerOOM;
		*v = static_cast<uint32_t>(MAPI_MESSAGE);
		return ecSuccess;
	}
	case PR_PARENT_ENTRYID:
		if (pmessage->message_id == 0)
			return ecNotFound;
		*ppvalue = cu_fid_to_entryid(*pmessage->pstore, pmessage->folder_id);
		return ecSuccess;
	case PidTagFolderId:
	case PidTagParentFolderId:
		if (pmessage->message_id == 0)
			return ecNotFound;
		*ppvalue = &pmessage->folder_id;
		return ecSuccess;
	case PR_PARENT_SOURCE_KEY:
		if (pmessage->pembedding != nullptr)
			return ecNotFound;
		*ppvalue = cu_fid_to_sk(*pmessage->pstore, pmessage->folder_id);
		return *ppvalue != nullptr ? ecSuccess : ecNotFound;
	case PidTagMid:
		if (pmessage->message_id == 0)
			return ecNotFound;
		*ppvalue = &pmessage->message_id;
		return ecSuccess;
	case PR_RECORD_KEY:
		if (pmessage->message_id == 0)
			return ecNotFound;
		*ppvalue = cu_fid_to_entryid(*pmessage->pstore, pmessage->message_id);
		return ecSuccess;
	case PR_STORE_RECORD_KEY:
		*ppvalue = common_util_guid_to_binary(pmessage->pstore->mailbox_guid);
		return ecSuccess;
	case PR_MAPPING_SIGNATURE:
		*ppvalue = common_util_guid_to_binary(pmessage->pstore->mapping_signature);
		return ecSuccess;
	case PR_STORE_ENTRYID:
		*ppvalue = cu_to_store_entryid(*pmessage->pstore);
		return *ppvalue != nullptr ? ecSuccess : ecNotFound;
	}
	return ecNotFound;
}

ec_error_t message_object::get_properties(proptag_cspan pproptags,
    TPROPVAL_ARRAY *ppropvals)
{
	auto pmessage = this;
	PROPTAG_ARRAY tmp_proptags;
	TPROPVAL_ARRAY tmp_propvals;
	
	ppropvals->ppropval = cu_alloc<TAGGED_PROPVAL>(pproptags.size());
	if (ppropvals->ppropval == nullptr)
		return ecServerOOM;
	tmp_proptags.count = 0;
	tmp_proptags.pproptag = cu_alloc<proptag_t>(pproptags.size());
	if (tmp_proptags.pproptag == nullptr)
		return ecServerOOM;
	ppropvals->count = 0;
	for (const auto tag : pproptags) {
		static constexpr proptag_t err_memory = ecMAPIOOM, err_generic = ecError;
		void *pvalue = nullptr;
		auto err = message_object_get_calculated_property(pmessage, tag, &pvalue);
		if (err == ecNotFound)
			tmp_proptags.emplace_back(tag);
		else if (err == ecServerOOM || err == ecMAPIOOM)
			ppropvals->emplace_back(CHANGE_PROP_TYPE(tag, PT_ERROR), &err_memory);
		else if (err != ecSuccess)
			/* never executed, so just here as a placeholder */
			ppropvals->emplace_back(CHANGE_PROP_TYPE(tag, PT_ERROR), &err_generic);
		else if (pvalue != nullptr)
			ppropvals->emplace_back(tag, pvalue);
		else
			return ecNotFound;
	}
	if (tmp_proptags.count == 0)
		return ecSuccess;

	if (!exmdb_client->get_instance_properties(pmessage->pstore->get_dir(),
	    pmessage->cpid, pmessage->instance_id, tmp_proptags, &tmp_propvals))
		return ecRpcFailed;
	if (tmp_propvals.count > 0) {
		memcpy(ppropvals->ppropval +
			ppropvals->count, tmp_propvals.ppropval,
			sizeof(TAGGED_PROPVAL)*tmp_propvals.count);
		ppropvals->count += tmp_propvals.count;
	}
	if (pproptags.has(PR_MESSAGE_LOCALE_ID) &&
	    !ppropvals->has(PR_MESSAGE_LOCALE_ID))
		ppropvals->emplace_back(PR_MESSAGE_LOCALE_ID, &uint_value_zero);
	if (pproptags.has(PR_MESSAGE_CODEPAGE) &&
	    !ppropvals->has(PR_MESSAGE_CODEPAGE))
		ppropvals->emplace_back(PR_MESSAGE_CODEPAGE, &pmessage->cpid);
	return ecSuccess;
}

static ec_error_t message_object_set_properties_internal(message_object *pmessage,
    bool b_check, const TPROPVAL_ARRAY *ppropvals) try
{
	uint8_t tmp_bytes[3];
	PROBLEM_ARRAY problems;
	PROBLEM_ARRAY tmp_problems;
	TPROPVAL_ARRAY tmp_propvals;
	TPROPVAL_ARRAY tmp_propvals1;
	TAGGED_PROPVAL propval_buff[3];
	
	if (!pmessage->b_writable)
		return ecAccessDenied;
	problems.count = 0;
	problems.pproblem = cu_alloc<PROPERTY_PROBLEM>(ppropvals->count);
	if (problems.pproblem == nullptr)
		return ecServerOOM;
	tmp_propvals.count = 0;
	tmp_propvals.ppropval = cu_alloc<TAGGED_PROPVAL>(ppropvals->count);
	if (tmp_propvals.ppropval == nullptr)
		return ecServerOOM;
	std::vector<uint16_t> poriginal_indices;
	for (unsigned int i = 0; i < ppropvals->count; ++i) {
		const auto &pv = ppropvals->ppropval[i];
		if (b_check) {
			if (msgo_is_readonly_prop(pmessage, pv.proptag)) {
				problems.pproblem[problems.count++].index = i;
				continue;
			} else if (pv.proptag == PR_EXTENDED_RULE_MSG_CONDITION) {
				void *pvalue = nullptr;
				if (!exmdb_client_get_instance_property(pmessage->pstore->get_dir(),
				    pmessage->instance_id, PR_ASSOCIATED, &pvalue))
					return ecRpcFailed;
				if (pvb_disabled(pvalue)) {
					problems.pproblem[problems.count++].index = i;
					continue;
				}
				if (static_cast<BINARY *>(pv.pvalue)->cb > g_max_extrule_len) {
					problems.pproblem[problems.count++].index = i;
					continue;
				}
			} else if (pv.proptag == PR_MESSAGE_FLAGS) {
				tmp_propvals1.count = 3;
				tmp_propvals1.ppropval = propval_buff;
				propval_buff[0].proptag = PR_READ;
				propval_buff[0].pvalue = &tmp_bytes[0];
				propval_buff[1].proptag = PR_READ_RECEIPT_REQUESTED;
				propval_buff[1].pvalue = &tmp_bytes[1];
				propval_buff[2].proptag = PR_NON_RECEIPT_NOTIFICATION_REQUESTED;
				propval_buff[2].pvalue = &tmp_bytes[2];
				tmp_bytes[0] = !!(*static_cast<uint32_t *>(pv.pvalue) & MSGFLAG_READ);
				tmp_bytes[1] = !!(*static_cast<uint32_t *>(pv.pvalue) & MSGFLAG_RN_PENDING);
				tmp_bytes[2] = !!(*static_cast<uint32_t *>(pv.pvalue) & MSGFLAG_NRN_PENDING);
				if (!exmdb_client->set_instance_properties(pmessage->pstore->get_dir(),
				    pmessage->instance_id, &tmp_propvals1, &tmp_problems))
					return ecRpcFailed;	
			}
		}
		tmp_propvals.ppropval[tmp_propvals.count++] = pv;
		poriginal_indices.emplace_back(i);
	}
	if (tmp_propvals.count == 0)
		return ecSuccess;

	if (!exmdb_client->set_instance_properties(pmessage->pstore->get_dir(),
	    pmessage->instance_id, &tmp_propvals, &tmp_problems))
		return ecRpcFailed;
	if (tmp_problems.count > 0) {
		tmp_problems.transform(poriginal_indices);
		problems += std::move(tmp_problems);
	}
	if (pmessage->b_new || pmessage->message_id == 0) {
		/* save() flushes nothing otherwise; emsmdb marks it here too */
		pmessage->b_touched = TRUE;
		return ecSuccess;
	}

	for (unsigned int i = 0; i < ppropvals->count; ++i) {
		if (problems.have_index(i))
			continue;
		pmessage->b_touched = TRUE;
		const auto proptag = ppropvals->ppropval[i].proptag;
		erase_first(pmessage->removed_proptags, proptag);
		pmessage->changed_proptags.emplace_back(proptag);
	}
	sort_unique(pmessage->changed_proptags);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return ecServerOOM;
}

ec_error_t message_object::set_properties(TPROPVAL_ARRAY *ppropvals)
{
	return message_object_set_properties_internal(this, true, ppropvals);
}

ec_error_t message_object::remove_properties(proptag_cspan pproptags) try
{
	auto pmessage = this;
	PROBLEM_ARRAY problems;
	PROBLEM_ARRAY tmp_problems;
	PROPTAG_ARRAY tmp_proptags;
	
	if (!pmessage->b_writable)
		return ecAccessDenied;
	problems.count = 0;
	problems.pproblem = cu_alloc<PROPERTY_PROBLEM>(pproptags.size());
	if (problems.pproblem == nullptr)
		return ecServerOOM;
	tmp_proptags.count = 0;
	tmp_proptags.pproptag = cu_alloc<proptag_t>(pproptags.size());
	if (tmp_proptags.pproptag == nullptr)
		return ecServerOOM;
	std::vector<uint16_t> poriginal_indices;
	for (unsigned int i = 0; i < pproptags.size(); ++i) {
		const auto tag = pproptags[i];
		/* New messages may set PR_CREATION_TIME, but not lose it */
		if (msgo_is_readonly_prop(pmessage, tag) ||
		    tag == PR_CREATION_TIME) {
			problems.pproblem[problems.count++].index = i;
			continue;
		}
		tmp_proptags.emplace_back(tag);
		poriginal_indices.emplace_back(i);
	}
	if (tmp_proptags.count == 0)
		return ecSuccess;

	if (!exmdb_client->remove_instance_properties(pmessage->pstore->get_dir(),
	    pmessage->instance_id, tmp_proptags, &tmp_problems))
		return ecRpcFailed;
	if (tmp_problems.count > 0) {
		tmp_problems.transform(poriginal_indices);
		problems += std::move(tmp_problems);
	}
	if (pmessage->b_new || pmessage->message_id == 0) {
		/* as in set_properties */
		pmessage->b_touched = TRUE;
		return ecSuccess;
	}

	for (unsigned int i = 0; i < pproptags.size(); ++i) {
		if (problems.have_index(i))
			continue;
		pmessage->b_touched = TRUE;
		const auto proptag = pproptags[i];
		erase_first(changed_proptags, proptag);
		removed_proptags.emplace_back(proptag);
	}
	sort_unique(removed_proptags);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ecServerOOM;
}

ec_error_t message_object::copy_to(message_object *pmessage_src,
    proptag_cspan pexcluded_proptags, BOOL b_force, BOOL *pb_cycle) try
{
	auto pmessage = this;
	PROPTAG_ARRAY proptags;
	MESSAGE_CONTENT msgctnt;
	PROBLEM_ARRAY tmp_problems;
	
	*pb_cycle = false;
	if (strcmp(pstore->get_dir(), pmessage_src->pstore->get_dir()) == 0 &&
	    !exmdb_client->is_descendant_instance(pmessage->pstore->get_dir(),
	    pmessage_src->instance_id, pmessage->instance_id, pb_cycle))
		return ecRpcFailed;
	if (*pb_cycle)
		return ecSuccess;
	if (!exmdb_client->read_message_instance(pmessage_src->pstore->get_dir(),
	    pmessage_src->instance_id, &msgctnt))
		return ecRpcFailed;
	for (auto t : trimtags)
		common_util_remove_propvals(&msgctnt.proplist, t);
	for (unsigned int i = 0; i < msgctnt.proplist.count; ) {
		if (pexcluded_proptags.has(msgctnt.proplist.ppropval[i].proptag)) {
			common_util_remove_propvals(&msgctnt.proplist,
					msgctnt.proplist.ppropval[i].proptag);
			continue;
		}
		i ++;
	}
	if (pexcluded_proptags.has(PR_MESSAGE_RECIPIENTS))
		msgctnt.children.prcpts = NULL;
	if (pexcluded_proptags.has(PR_MESSAGE_ATTACHMENTS))
		msgctnt.children.pattachments = NULL;
	if (!exmdb_client->write_message_instance(pmessage->pstore->get_dir(),
	    pmessage->instance_id, &msgctnt, b_force, &proptags, &tmp_problems))
		return ecRpcFailed;
	if (pmessage->b_new || pmessage->message_id == 0)
		return ecSuccess;
	for (unsigned int i = 0; i < proptags.count; ++i)
		changed_proptags.emplace_back(proptags.pproptag[i]);
	sort_unique(changed_proptags);
	return ecSuccess;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __PRETTY_FUNCTION__);
	return ecServerOOM;
}

ec_error_t message_object::set_readflag(uint8_t read_flag, BOOL *pb_changed)
{
	auto pmessage = this;
	void *pvalue;
	BOOL b_notify;
	uint32_t result;
	uint64_t read_cn;
	uint8_t tmp_byte;
	PROBLEM_ARRAY problems;
	TAGGED_PROPVAL propval;
	MESSAGE_CONTENT *pbrief;
	TPROPVAL_ARRAY propvals;
	static const uint8_t fake_false = false;
	TAGGED_PROPVAL propval_buff[2];
	
	read_flag &= ~rfReserved;
	const char *username = nullptr;
	if (!pmessage->pstore->b_private) {
		auto pinfo = zs_get_info();
		username = pinfo->get_username();
	}
	b_notify = FALSE;
	*pb_changed = FALSE;
	auto dir = pmessage->pstore->get_dir();
	switch (read_flag) {
	case rfDefault:
	case rfSuppressReceipt:
		if (!exmdb_client_get_instance_property(dir,
		    pmessage->instance_id, PR_READ, &pvalue))
			return ecRpcFailed;
		if (pvb_enabled(pvalue))
			break;
		tmp_byte = 1;
		*pb_changed = TRUE;
		if (read_flag != rfDefault)
			break;
		if (!exmdb_client_get_instance_property(dir,
		    pmessage->instance_id,
		    PR_READ_RECEIPT_REQUESTED, &pvalue))
			return ecRpcFailed;
		if (pvb_enabled(pvalue))
			b_notify = TRUE;
		break;
	case rfClearReadFlag:
	case rfClearReadFlag | rfSuppressReceipt:
		if (!exmdb_client_get_instance_property(dir,
		    pmessage->instance_id, PR_READ, &pvalue))
			return ecRpcFailed;
		if (!pvb_enabled(pvalue))
			break;
		tmp_byte = 0;
		*pb_changed = TRUE;
		break;
	case rfGenerateReceiptOnly:
		if (!exmdb_client_get_instance_property(dir,
		    pmessage->instance_id, PR_READ_RECEIPT_REQUESTED,
		    &pvalue))
			return ecRpcFailed;
		if (pvb_enabled(pvalue))
			b_notify = TRUE;
		break;
	case rfClearNotifyRead:
	case rfClearNotifyUnread:
	case rfClearNotifyRead | rfClearNotifyUnread: {
		if (read_flag & rfClearNotifyRead) {
			if (!exmdb_client_remove_instance_property(dir,
			    pmessage->instance_id, PR_READ_RECEIPT_REQUESTED,
			    &result))
				return ecRpcFailed;
			if (exmdb_client_get_message_property(dir, username, CP_ACP,
			    pmessage->message_id, PR_READ_RECEIPT_REQUESTED,
			    &pvalue) && pvb_enabled(pvalue) &&
			    !exmdb_client_remove_message_property(dir,
			    pmessage->cpid, pmessage->message_id,
			    PR_READ_RECEIPT_REQUESTED))
				return ecRpcFailed;
		}
		if (read_flag & rfClearNotifyUnread) {
			if (!exmdb_client_remove_instance_property(dir,
			    pmessage->instance_id, PR_NON_RECEIPT_NOTIFICATION_REQUESTED,
			    &result))
				return ecRpcFailed;
			if (exmdb_client_get_message_property(dir, username, CP_ACP,
			    pmessage->message_id, PR_NON_RECEIPT_NOTIFICATION_REQUESTED,
			    &pvalue) && pvb_enabled(pvalue) &&
			    !exmdb_client_remove_message_property(dir,
			    pmessage->cpid, pmessage->message_id,
			    PR_NON_RECEIPT_NOTIFICATION_REQUESTED))
				return ecRpcFailed;
		}
		if (!exmdb_client_get_instance_property(dir,
		    pmessage->instance_id, PR_MESSAGE_FLAGS,
		    &pvalue) || pvalue == nullptr)
			return ecRpcFailed;
		auto v = static_cast<uint32_t *>(pvalue);
		if (!(*v & MSGFLAG_UNMODIFIED))
			return ecSuccess;
		*v &= ~MSGFLAG_UNMODIFIED;
		propval.proptag = PR_MESSAGE_FLAGS;
		propval.pvalue = v;
		if (!exmdb_client_set_instance_property(dir,
		    pmessage->instance_id, &propval, &result))
			return ecRpcFailed;
		if (!exmdb_client->mark_modified(dir, pmessage->message_id))
			return ecRpcFailed;
		return ecSuccess;
	}
	default:
		return ecSuccess;
	}
	if (*pb_changed) {
		if (!exmdb_client->set_message_read_state(dir, username,
		    pmessage->message_id, tmp_byte, &read_cn))
			return ecRpcFailed;
		propval.proptag = PR_READ;
		propval.pvalue = &tmp_byte;
		if (!exmdb_client_set_instance_property(dir,
		    pmessage->instance_id, &propval, &result))
			return ecRpcFailed;
		if (result != 0)
			return ecSuccess;
	}
	if (b_notify) {
		if (!exmdb_client->get_message_brief(dir, pmessage->cpid,
		    pmessage->message_id, &pbrief))
			return ecRpcFailed;
		if (pbrief != nullptr)
			common_util_notify_receipt(*pmessage->pstore,
				NOTIFY_RECEIPT_READ, *pbrief);
		propvals.count = 2;
		propvals.ppropval = propval_buff;
		propval_buff[0].proptag = PR_READ_RECEIPT_REQUESTED;
		propval_buff[0].pvalue = deconst(&fake_false);
		propval_buff[1].proptag = PR_NON_RECEIPT_NOTIFICATION_REQUESTED;
		propval_buff[1].pvalue = deconst(&fake_false);
		if (!exmdb_client->set_instance_properties(dir,
		    pmessage->instance_id, &propvals, &problems))
			return ecRpcFailed;
		if (!exmdb_client->set_message_properties(dir, username,
		    CP_ACP, pmessage->message_id, &propvals, &problems))
			return ecRpcFailed;
	}
	return ecSuccess;
}
