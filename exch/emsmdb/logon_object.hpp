#pragma once
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>
#include <gromox/mapi_types.hpp>

enum class logon_mode {
	owner, delegate, guest,
};

struct logon_object {
	protected:
	logon_object() = default;
	NOMOVE(logon_object);

	public:
	~logon_object();
	static std::unique_ptr<logon_object> create(uint8_t logon_flags, uint32_t open_flags, enum logon_mode, int account_id, int dom_id, const char *account, const char *dir, GUID mailbox_guid, GUID mapping_sig);
	bool is_private() const { return logon_flags & LOGON_FLAG_PRIVATE; }
	GUID guid() const;
	const char *get_account() const { return account; }
	const char *get_dir() const { return dir; }
	ec_error_t get_named_propname(gromox::propid_t, PROPERTY_NAME *);
	ec_error_t get_named_propnames(std::span<const gromox::propid_t>, PROPNAME_ARRAY *);
	ec_error_t get_named_propid(BOOL create, const property_name &, gromox::propid_t *);
	ec_error_t get_named_propids(BOOL create, std::span<const property_name>, PROPID_ARRAY *);
	ec_error_t get_all_proptags(PROPTAG_ARRAY *) const;
	ec_error_t get_props(proptag_cspan, TPROPVAL_ARRAY *) const;
	ec_error_t set_props(const TPROPVAL_ARRAY *, PROBLEM_ARRAY *);
	ec_error_t remove_props(proptag_cspan, PROBLEM_ARRAY *);
	const char *eff_user() const;
	const char *readstate_user() const;

	uint8_t logon_flags = 0;
	uint32_t open_flags = 0;
	enum logon_mode logon_mode = logon_mode::owner;
	int account_id = 0, domain_id = 0;
	char account[UADDR_SIZE]{};
	char dir[256]{};
	GUID mailbox_guid{}, mapping_signature{};
	std::unordered_map<gromox::propid_t, PROPERTY_XNAME> propid_hash;
	std::unordered_map<std::string, gromox::propid_t> propname_hash;
};
