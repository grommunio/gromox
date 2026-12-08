#pragma once
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>
#include <gromox/element_data.hpp>
#include <gromox/mapi_types.hpp>

struct store_object {
	protected:
	store_object() = default;
	NOMOVE(store_object);

	public:
	static std::unique_ptr<store_object> create(BOOL b_private, int account_id, const char *account, const char *dir);
	GUID guid() const;
	bool owner_mode() const;
	bool primary_mode() const;
	const char *get_account() const { return account; }
	const char *get_dir() const { return dir; }
	ec_error_t get_named_propnames(std::span<const gromox::propid_t>, PROPNAME_ARRAY *);
	ec_error_t get_named_propids(BOOL create, std::span<const property_name>, PROPID_ARRAY *);
	ec_error_t get_all_proptags(PROPTAG_ARRAY *);
	ec_error_t get_props(proptag_cspan, TPROPVAL_ARRAY *);
	ec_error_t set_props(const TPROPVAL_ARRAY *);
	ec_error_t remove_props(proptag_cspan);
	ec_error_t get_perms(PERMISSION_SET *);

	BOOL b_private = false;
	int account_id = 0;
	char account[UADDR_SIZE]{};
	char dir[256]{};
	GUID mailbox_guid{}, mapping_signature{};
	std::unordered_map<gromox::propid_t, PROPERTY_XNAME> propid_hash;
	std::unordered_map<std::string, gromox::propid_t> propname_hash;
};
