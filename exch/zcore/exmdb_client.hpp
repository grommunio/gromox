#pragma once
#include <cstdint>
#include <memory>
#include <gromox/defs.h>
#include <gromox/element_data.hpp>
#include <gromox/exmdb_client.hpp>
#include <gromox/mapi_types.hpp>

extern int exmdb_client_run_front(const char *);
extern bool exmdb_client_get_named_propid(const char *dir, bool b_create, const PROPERTY_NAME *ppropname, gromox::propid_t *);
extern BOOL exmdb_client_get_folder_property(const char *dir, cpid_t, eid_t folder_id, gromox::proptag_t, void **val);
extern BOOL exmdb_client_get_message_property(const char *dir, const char *username, cpid_t, eid_t msg_id, gromox::proptag_t, void **val);
extern BOOL exmdb_client_get_instance_property(const char *dir, uint32_t instance_id, gromox::proptag_t, void **val);
BOOL exmdb_client_set_instance_property(
	const char *dir, uint32_t instance_id,
	const TAGGED_PROPVAL *ppropval, uint32_t *presult);
extern BOOL exmdb_client_remove_instance_property(const char *dir, uint32_t instance_id, gromox::proptag_t, uint32_t *result);
extern BOOL exmdb_client_check_message_owner(const char *dir, eid_t msg_id, const char *username, BOOL *pb_owner);
extern BOOL exmdb_client_remove_message_property(const char *dir, cpid_t, eid_t msg_id, gromox::proptag_t);
