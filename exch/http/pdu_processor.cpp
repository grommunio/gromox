// SPDX-License-Identifier: GPL-2.0-only WITH linking exception
// SPDX-FileCopyrightText: 2021–2026 grommunio GmbH
// This file is part of Gromox.
#ifdef HAVE_CONFIG_H
#	include "config.h"
#endif
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <list>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <typeinfo>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <libHX/endian.h>
#include <libHX/scope.hpp>
#include <libHX/string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <gromox/algorithm.hpp>
#include <gromox/config_file.hpp>
#include <gromox/mapidefs.h>
#include <gromox/paths.h>
#include <gromox/svc_loader.hpp>
#include <gromox/util.hpp>
#include "hpm_processor.hpp"
#include "http_parser.hpp"
#include "pdu_processor.hpp"
#include "resource.hpp"
#define ASSOC_GROUP_HASH_SIZE			10000
#define ASSOC_GROUP_HASH_GROWING		1000

#define MAX_CONTEXTS_PER_CONNECTION		100

#define MAX_FRAGMENTED_CALLS			100
#define MAX_SYNC_PER_CONTEXT			10

/* this is only used when the client asks for an unknown interface */
#define DUMMY_ASSOC_GROUP 0x0FFFFFFF

#define NDR_STACK_IN					0
#define NDR_STACK_OUT					1
#define TRY(expr) do { pack_result klfdv{expr}; if (klfdv != pack_result::ok) return klfdv; } while (false)

using namespace std::string_literals;
using namespace gromox;

namespace {

struct ndr_stack_root {
	alloc_context in_stack, out_stack;
};

struct ASYNC_NODE {
	DOUBLE_LIST_NODE node;
	BOOL b_cancelled;
	uint32_t async_id;
	dcerpc_call *pcall;
	ndr_stack_root* pstack_root;
	char vconn_host[UDOM_SIZE];
	uint16_t vconn_port;
	char vconn_cookie[64];
};

class endpoint_eq {
	public:
	constexpr endpoint_eq(const char *h, uint16_t p) : host(h), port(p) {}
	bool operator()(const dcerpc_endpoint &e) const {
		return e.tcp_port == port && strcasecmp(e.host, host) == 0;
	}
	protected:
	const char *host = nullptr;
	uint16_t port = 0;
};

class endpoint_mt : public endpoint_eq {
	public:
	using endpoint_eq::endpoint_eq;
	bool operator()(const dcerpc_endpoint &e) const {
		return e.tcp_port == port && wildcard_match(host, e.host, TRUE) > 0;
	}
};

class interface_eq {
	public:
	constexpr interface_eq(const GUID &g, uint32_t v) : uuid(g), ver(v) {}
	bool operator()(const DCERPC_INTERFACE &i) const {
		return i.uuid == uuid && i.version == ver;
	}
	protected:
	GUID uuid{};
	uint32_t ver = 0;
};

}

static DCERPC_INFO pdu_processor_get_rpc_info();
static uint64_t pdu_processor_get_binding_handle();

unsigned int g_msrpc_debug;
static bool g_bigendian;
static unsigned int g_connection_num;
static char g_dns_name[128];
static BOOL g_header_signing;
static int g_connection_ratio;
static char g_dns_domain[128];
static char g_netbios_name[128];
static size_t g_max_request_mem;
static std::atomic<uint32_t> g_last_async_id;
static thread_local dcerpc_call *g_call_key;
static thread_local ndr_stack_root *g_stack_key;
static thread_local PROC_PLUGIN *g_cur_plugin;
static std::list<PROC_PLUGIN> g_plugin_list;
static std::mutex g_async_lock; /* protects g_async_hash */
/*
 * The endpoint list is lockless: only written during startup/shutdown (with
 * guaranteed serial execution), otherwise only read.
 */
static std::list<dcerpc_endpoint> g_endpoint_list;
static bool support_negotiate = false; /* possibly nonfunctional */
static std::unordered_map<int, ASYNC_NODE *> g_async_hash;
static std::span<const generic_module> g_plugin_names;
static const SYNTAX_ID g_transfer_syntax_ndr = 
	/* {8a885d04-1ceb-11c9-9fe8-08002b104860} */
	{{0x8a885d04, 0x1ceb, 0x11c9, {0x9f, 0xe8}, {0x08,0x00,0x2b,0x10,0x48,0x60}}, 2};

static const SYNTAX_ID g_transfer_syntax_ndr64 =
	/* {71710533-beba-4937-8319-b5dbef9ccc36} */
	{{0x71710533, 0xbeba, 0x4937, {0x83, 0x19}, {0xb5,0xdb,0xef,0x9c,0xcc,0x36}}, 1};

static const char *pkttype_to_name(unsigned int type)
{
#define E(n) case n: return #n;
	switch (type) {
	E(DCERPC_PKT_REQUEST)
	E(DCERPC_PKT_PING)
	E(DCERPC_PKT_RESPONSE)
	E(DCERPC_PKT_FAULT)
	E(DCERPC_PKT_WORKING)
	E(DCERPC_PKT_NOCALL)
	E(DCERPC_PKT_REJECT)
	E(DCERPC_PKT_ACK)
	E(DCERPC_PKT_CL_CANCEL)
	E(DCERPC_PKT_FACK)
	E(DCERPC_PKT_CANCEL_ACK)
	E(DCERPC_PKT_BIND)
	E(DCERPC_PKT_BIND_ACK)
	E(DCERPC_PKT_BIND_NAK)
	E(DCERPC_PKT_ALTER)
	E(DCERPC_PKT_ALTER_ACK)
	E(DCERPC_PKT_AUTH3)
	E(DCERPC_PKT_SHUTDOWN)
	E(DCERPC_PKT_CO_CANCEL)
	E(DCERPC_PKT_ORPHANED)
	E(DCERPC_PKT_RTS)
	E(DCERPC_PKT_INVALID)
	default: return "??";
	}
#undef E
}

static int pdu_processor_load_library(const generic_module &);

static bool is_negotiate_uuid(GUID i)
{
	memset(i.clock_seq, 0, sizeof(i.clock_seq));
	memset(i.node, 0, sizeof(i.node));
	/* MS-RPCE v33 §3.3.1.5.3 / {6cb71c2c-9812-4540-xxxx-xxxxxxxxxxxx} */
	static constexpr GUID nego = {0x6cb71c2c, 0x9812, 0x4540};
	return i == nego;
}

static bool is_negotiate_syntax(const SYNTAX_ID &i)
{
	return i.version == 1 && is_negotiate_uuid(i.uuid);
}

static bool is_negotiate_ctx(const dcerpc_ctx_list &c)
{
	return c.transfer_syntaxes.size() == 1 &&
	       is_negotiate_syntax(c.transfer_syntaxes[0]);
}

static bool is_requesting_negotiate(const dcerpc_bind &b)
{
	if (!support_negotiate || b.ctx_list.size() <= 1)
		return false;
	auto &first  = b.ctx_list[b.ctx_list.size()-2];
	auto &second = b.ctx_list[b.ctx_list.size()-1];
	return first.abstract_syntax == second.abstract_syntax &&
	       second.transfer_syntaxes.size() == 1 &&
	       is_negotiate_syntax(second.transfer_syntaxes[0]);
}

bool dcerpc_ctx_list::contains(const SYNTAX_ID &o) const
{
	return ct_contains(transfer_syntaxes, o);
}

dcerpc_call::dcerpc_call() :
	pkt(b_bigendian)
{
	/*
	 * b_bigendian is false => pkt(false) => pkt.drep[0]=LE. That's ok
	 * because: If and when we read a packet from the wire, then e.g.
	 * pdu_processor_rts_input will set b_bigendian based on peeking into
	 * the packet before ndr_pull_init is called.
	 */
	node.pdata = this;
	double_list_init(&reply_list);
}

static ndr_stack_root *pdu_processor_new_stack_root() try
{
	return new ndr_stack_root();
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2389: ENOMEM");
	return nullptr;
}

void* pdu_processor_ndr_stack_alloc(int type, size_t size)
{
	auto proot = g_stack_key;
	if (proot == nullptr)
		return NULL;
	if (type == NDR_STACK_IN)
		return proot->in_stack.alloc(size);
	else if (type == NDR_STACK_OUT)
		return proot->out_stack.alloc(size);
	return NULL;
}

static void pdu_processor_free_stack_root(ndr_stack_root *pstack_root)
{
	if (g_stack_key == pstack_root)
		g_stack_key = nullptr;
	delete pstack_root;
}

void pdu_processor_init(int connection_num, const char *netbios_name,
    const char *dns_name, const char *dns_domain, BOOL header_signing,
    size_t max_request_mem, std::span<const generic_module> &&names)
{
	static constexpr unsigned int connection_ratio = 10;
	union {
		uint32_t i;
		char c[4];
    } e;

	e.i = 0xFF000000;
	g_bigendian = e.c[0] != 0;
	g_last_async_id = 0;
	g_connection_ratio = connection_ratio;
	g_connection_num = connection_num;
	g_max_request_mem = max_request_mem;
	gx_strlcpy(g_netbios_name, netbios_name, std::size(g_netbios_name));
	gx_strlcpy(g_dns_name, dns_name, std::size(g_dns_name));
	gx_strlcpy(g_dns_domain, dns_domain, std::size(g_dns_domain));
	g_header_signing = header_signing;
	g_plugin_names = std::move(names);
}

int pdu_processor_run()
{
	for (const auto &i : g_plugin_names) {
		int ret = pdu_processor_load_library(i);
		if (ret != PLUGIN_LOAD_OK)
			return -1;
	}
	return 0;
}

dcerpc_call::~dcerpc_call()
{
	auto pcall = this;
	DOUBLE_LIST_NODE *pnode;
	
	while ((pnode = double_list_pop_front(&pcall->reply_list)) != nullptr) {
		auto pblob_node = static_cast<BLOB_NODE *>(pnode->pdata);
		free(pblob_node->blob.pb);
		delete pblob_node;
	}
	double_list_free(&pcall->reply_list);
	if (g_call_key == pcall)
		g_call_key = nullptr;
}

/*
 * Pending calls keep their context alive, so this cannot be left to
 * the destructor.
 */
void dcerpc_context::reclaim_asyncs()
{
	auto pcontext = this;
	DOUBLE_LIST_NODE *pnode;
	
	while (true) {
		ASYNC_NODE *pasync_node;
		{
			std::unique_lock as_hold(g_async_lock);
			pnode = double_list_pop_front(&pcontext->async_list);
			if (pnode == nullptr)
				break;
			pasync_node = static_cast<ASYNC_NODE *>(pnode->pdata);
			g_async_hash.erase(pasync_node->async_id);
		}
		if (pcontext->pinterface->reclaim != nullptr)
			pcontext->pinterface->reclaim(pasync_node->async_id);
		pdu_processor_free_stack_root(pasync_node->pstack_root);
		delete pasync_node->pcall;
		delete pasync_node;
	}
}

dcerpc_context::~dcerpc_context()
{
	double_list_free(&async_list);
}

void pdu_processor_stop()
{
	while (!g_plugin_list.empty())
		g_plugin_list.pop_back();
	g_endpoint_list.clear();
	g_async_hash.clear();
}

static uint16_t pdu_processor_find_secondary(const char *host,
    uint16_t tcp_port, const GUID *puuid, uint32_t version)
{
	auto ei = ct_find_if(g_endpoint_list, endpoint_eq(host, tcp_port));
	if (ei == g_endpoint_list.cend())
		return tcp_port;
	auto &lst = ei->interface_list;
	auto ix = ct_find_if(lst, interface_eq(*puuid, version));
	return ix != lst.cend() ? ei->tcp_port : tcp_port;
}

/*
 * DCE/RPC remote management interface, C706 Appendix Q. Windows serves it
 * for every endpoint. Clients like MS RCA use it to ping a server.
 */
namespace {

enum {
	mgmt_inq_if_ids = 0,
	mgmt_inq_stats = 1,
	mgmt_is_server_listening = 2,
};

/* calls in, calls out, pkts in, pkts out */
constexpr uint32_t MGMT_STATS_MAX = 4;

struct mgmt_inq_stats_in final : public rpc_request {
	uint32_t count = 0;
};

struct mgmt_out final : public rpc_response {
	std::vector<SYNTAX_ID> if_ids;
	uint32_t count = 0;
};

}

static pack_result mgmt_ndr_pull(unsigned int op, NDR_PULL &x,
    std::unique_ptr<rpc_request> &in) try
{
	switch (op) {
	case mgmt_inq_if_ids:
	case mgmt_is_server_listening:
		in = std::make_unique<rpc_request>();
		return pack_result::ok;
	case mgmt_inq_stats: {
		auto r = std::make_unique<mgmt_inq_stats_in>();
		TRY(x.g_uint32(&r->count));
		in = std::move(r);
		return pack_result::ok;
	}
	default:
		return pack_result::bad_switch;
	}
} catch (const std::bad_alloc &) {
	return pack_result::alloc;
}

static int mgmt_dispatch(unsigned int op, const GUID *, uint64_t,
    const rpc_request *in, std::unique_ptr<rpc_response> &out,
    ec_error_t *) try
{
	auto r = std::make_unique<mgmt_out>();
	if (op == mgmt_inq_if_ids) {
		auto &ep = *g_call_key->pprocessor->pendpoint;
		for (const auto &i : ep.interface_list)
			r->if_ids.emplace_back(i.uuid, i.version);
	} else if (op == mgmt_inq_stats) {
		auto &rq = *static_cast<const mgmt_inq_stats_in *>(in);
		r->count = std::min(rq.count, MGMT_STATS_MAX);
	}
	out = std::move(r);
	return DISPATCH_SUCCESS;
} catch (const std::bad_alloc &) {
	return DISPATCH_FAIL;
}

static pack_result mgmt_ndr_push(unsigned int op, NDR_PUSH &x,
    const rpc_response *pout)
{
	auto &r = *static_cast<const mgmt_out *>(pout);
	switch (op) {
	case mgmt_inq_if_ids:
		TRY(x.p_unique_ptr(&r.if_ids));
		TRY(x.p_ulong(r.if_ids.size()));
		TRY(x.p_uint32(r.if_ids.size()));
		for (const auto &i : r.if_ids)
			TRY(x.p_unique_ptr(&i));
		for (const auto &i : r.if_ids) {
			TRY(x.p_guid(i.uuid));
			TRY(x.p_uint16(i.version & 0xffff));
			TRY(x.p_uint16(i.version >> 16));
		}
		break;
	case mgmt_inq_stats:
		/* Counters are not kept, report zeroes */
		TRY(x.p_uint32(r.count));
		TRY(x.p_ulong(r.count));
		for (uint32_t i = 0; i < r.count; ++i)
			TRY(x.p_uint32(0));
		break;
	case mgmt_is_server_listening:
		/* status, then the result, which Exchange also sends as 0 */
		TRY(x.p_uint32(0));
		return x.p_uint32(0);
	default:
		return pack_result::bad_switch;
	}
	return x.p_uint32(0); /* status */
}

static constexpr DCERPC_INTERFACE g_mgmt_interface = {
	"mgmt",
	/* {afa8bd80-7d8a-11c9-bef4-08002b102989} */
	{0xafa8bd80, 0x7d8a, 0x11c9, {0xbe, 0xf4}, {0x08, 0x00, 0x2b, 0x10, 0x29, 0x89}},
	1, mgmt_ndr_pull, mgmt_dispatch, mgmt_ndr_push,
};

/* find the interface operations on an endpoint by uuid */
static const DCERPC_INTERFACE *
pdu_processor_find_interface_by_uuid(const dcerpc_endpoint *pendpoint,
    const GUID *puuid, uint32_t if_version)
{
	if (interface_eq(*puuid, if_version)(g_mgmt_interface))
		return &g_mgmt_interface;
	auto &lst = pendpoint->interface_list;
	auto ix = ct_find_if(lst, interface_eq(*puuid, if_version));
	return ix != lst.end() ? &*ix : nullptr;
}

std::unique_ptr<pdu_processor>
pdu_processor::create(const char *host, uint16_t tcp_port) try
{
	auto proc = std::make_unique<pdu_processor>();
	/* verify that EP&INTF exists */
	auto ei = ct_find_if(g_endpoint_list, endpoint_mt(host, tcp_port));
	if (ei == g_endpoint_list.end())
		return nullptr;
	double_list_init(&proc->fragmented_list);
	proc->pendpoint = &*ei;
	return proc;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "%s: ENOMEM", __func__);
	return nullptr;
}

pdu_processor::~pdu_processor()
{
	auto pprocessor = this;
	uint64_t handle;
	dcerpc_call fake_call;
	DOUBLE_LIST_NODE *pnode;
	
	while (context_list.size() > 0) {
		auto &pcontext = context_list.front();
		if (NULL != pcontext->pinterface->unbind) {
			fake_call.pprocessor = pprocessor;
			fake_call.pcontext = pcontext;
			g_call_key = &fake_call;
			handle = pcontext->assoc_group_id;
			handle <<= 32;
			handle |= pcontext->context_id;
			pcontext->pinterface->unbind(handle);
			g_call_key = nullptr;
		}
		pcontext->reclaim_asyncs();
		context_list.erase(context_list.begin());
	}
	context_list.clear();
	auth_list.clear();
	while ((pnode = double_list_pop_front(&pprocessor->fragmented_list)) != nullptr) {
		auto pcall = static_cast<dcerpc_call *>(pnode->pdata);
		delete pcall;
	}
	double_list_free(&pprocessor->fragmented_list);
	
	pprocessor->cli_max_recv_frag = 0;
	pprocessor->pendpoint = NULL;
}

void pdu_processor::wait_for_asyncs()
{
	auto pprocessor = this;
	for (;; usleep(100000)) {
		std::unique_lock as_hold(g_async_lock);
		if (pprocessor->async_num <= 0) {
			pprocessor->async_num = -1;
			break;
		}
	}
}

static void pdu_processor_set_frag_length(DATA_BLOB *pblob, uint16_t v)
{
	auto r = &pblob->pb[DCERPC_FRAG_LEN_OFFSET];
	if (pblob->pb[DCERPC_DREP_OFFSET] & DCERPC_DREP_LE)
		cpu_to_le16p(r, v);
	else
		cpu_to_be16p(r, v);
}

static void pdu_processor_set_auth_length(DATA_BLOB *pblob, uint16_t v)
{
	auto r = &pblob->pb[DCERPC_AUTH_LEN_OFFSET];
	if (pblob->pb[DCERPC_DREP_OFFSET] & DCERPC_DREP_LE)
		cpu_to_le16p(r, v);
	else
		cpu_to_be16p(r, v);
}

void dcerpc_call::output_pdus(STREAM &stream)
{
	auto pcall = this;
	auto pstream = &stream;
	DOUBLE_LIST_NODE *pnode;
	
	while ((pnode = double_list_pop_front(&pcall->reply_list)) != nullptr) {
		auto pblob_node = static_cast<BLOB_NODE *>(pnode->pdata);
		pstream->write(pblob_node->blob.pb, pblob_node->blob.cb);
		free(pblob_node->blob.pb);
		delete pblob_node;
	}
}

void dcerpc_call::move_pdus(DOUBLE_LIST &pdu_list)
{
	auto pcall = this;
	auto ppdu_list = &pdu_list;
	DOUBLE_LIST_NODE *pnode;

	while ((pnode = double_list_pop_front(&pcall->reply_list)) != nullptr)
		double_list_append_as_tail(ppdu_list, pnode);
}

void pdu_processor_free_blob(BLOB_NODE *pbnode)
{
	delete pbnode;
}

dcerpc_call *pdu_processor::pop_frag_call(uint32_t call_id)
{
	auto pprocessor = this;
	DOUBLE_LIST_NODE *pnode;
	
	for (pnode=double_list_get_head(&pprocessor->fragmented_list); NULL!=pnode;
		pnode=double_list_get_after(&pprocessor->fragmented_list, pnode)) {
		auto pcall = static_cast<dcerpc_call *>(pnode->pdata);
		if (pcall->pkt.call_id == call_id) {
			double_list_remove(&pprocessor->fragmented_list, pnode);
			return pcall;
		}
	}
	return NULL;
}

static uint32_t pdu_processor_allocate_group_id(dcerpc_endpoint *pendpoint)
{
	auto &last = pendpoint->last_group_id;
	do {
		uint32_t curr = last;
		uint32_t next = curr < INT32_MAX ? curr + 1 : 1;
		if (last.compare_exchange_weak(curr, next))
			return next;
	} while (true);
}

/* find a registered context_id from a bind or alter_context */
std::shared_ptr<dcerpc_context> pdu_processor::find_ctx(uint32_t id) const
{
	auto it = ct_find_if(context_list,
	          [=](const std::shared_ptr<dcerpc_context> &c) {
	          	return c->context_id == id;
	          });
	return it != context_list.end() ? *it : nullptr;
}

std::shared_ptr<dcerpc_auth_context> pdu_processor::find_auth_ctx(uint32_t id) const
{
	auto it = ct_find_if(auth_list,
	          [=](const std::shared_ptr<dcerpc_auth_context> &c) {
	          	return c->auth_info.auth_context_id == id;
	          });
	return it != auth_list.end() ? *it : nullptr;
}

static BOOL pdu_processor_pull_auth_trailer(dcerpc_ncacn_packet *ppkt,
    std::string_view trailer, DCERPC_AUTH *pauth, uint32_t *pauth_length,
	BOOL auth_data_only)
{
	NDR_PULL ndr;
	uint32_t flags;
	uint32_t data_and_pad = trailer.size() -
	                        (DCERPC_AUTH_TRAILER_LENGTH + ppkt->auth_length);
	if (data_and_pad > trailer.size())
		return FALSE;
	*pauth_length = trailer.size() - data_and_pad;
	flags = 0;
	if (!(ppkt->drep[0] & DCERPC_DREP_LE))
		flags = NDR_FLAG_BIGENDIAN;
	ndr.init(trailer.data(), trailer.size(), flags);
	if (ndr.advance(data_and_pad) != pack_result::ok)
		return FALSE;
	if (pdu_ndr_pull_dcerpc_auth(&ndr, pauth) != pack_result::success)
		return FALSE;
	if (auth_data_only && data_and_pad != pauth->auth_pad_length) {
		mlog(LV_DEBUG, "pdu_processor: WARNING: pad length mismatch, "
			"calculated %u got %u", data_and_pad, pauth->auth_pad_length);
		return FALSE;
	}
	
	return TRUE;
}

#ifndef ENABLE_RPCNTLM
static bool warn_rpcntlm()
{
	static bool warned = false;
	if (warned)
		return false;
	warned = true;
	mlog(LV_ERR, "A client tried to use RPC_C_AUTHN_LEVEL_PKT_PRIVACY/INTEGRITY, but NTLM-in-RPC support is not enabled");
	return false;
}
#endif

/* check credentials on a request */
static BOOL pdu_processor_auth_request(dcerpc_call *pcall, DATA_BLOB *pblob)
{
	DCERPC_AUTH auth;
	uint32_t auth_length;
	dcerpc_ncacn_packet *ppkt;
	
	ppkt = &pcall->pkt;
	auto prequest = static_cast<dcerpc_request *>(ppkt->payload.get());
	if (0 == ppkt->auth_length) {
		if (pcall->pprocessor->auth_list.empty())
			return FALSE;
		pcall->pauth_ctx = pcall->pprocessor->auth_list.back();
		switch (pcall->pauth_ctx->auth_info.auth_level) {
		case RPC_C_AUTHN_LEVEL_DEFAULT:
		case RPC_C_AUTHN_LEVEL_CONNECT:
		case RPC_C_AUTHN_LEVEL_NONE:
			return TRUE;
		default:
			return FALSE;
		}
	}
	if (!pdu_processor_pull_auth_trailer(ppkt, prequest->stub_and_verifier,
	    &auth, &auth_length, false))
		return FALSE;
	auto pauth_ctx = pcall->pprocessor->find_auth_ctx(auth.auth_context_id);
	if (NULL == pauth_ctx) {
		return FALSE;
	}
	pcall->pauth_ctx = pauth_ctx;

#ifdef ENABLE_RPCNTLM
	size_t hdr_size = DCERPC_REQUEST_LENGTH;
	if (ppkt->pfc_flags & DCERPC_PFC_FLAG_OBJECT_UUID)
		hdr_size += 16;
#endif
	
	switch (pauth_ctx->auth_info.auth_level) {
	case RPC_C_AUTHN_LEVEL_DEFAULT:
		return TRUE;
	case RPC_C_AUTHN_LEVEL_PKT_PRIVACY:
	case RPC_C_AUTHN_LEVEL_PKT_INTEGRITY:
	case RPC_C_AUTHN_LEVEL_CONNECT:
		break;
	case RPC_C_AUTHN_LEVEL_NONE:
		return FALSE;
	default:
		return FALSE;
	}
	
	if (prequest->stub_and_verifier.size() >= auth_length)
		prequest->stub_and_verifier.erase(prequest->stub_and_verifier.size() - auth_length);
	else
		prequest->stub_and_verifier.clear();

	/* check signature or unseal the packet */
	switch (pauth_ctx->auth_info.auth_level) {
#ifdef ENABLE_RPCNTLM
	case RPC_C_AUTHN_LEVEL_PKT_PRIVACY: {
		std::string_view whole_pdu = *pblob;
		whole_pdu.remove_suffix(auth.credentials.size());
		if (!pauth_ctx->pntlmssp->unseal_packet(&pblob->pb[hdr_size],
		    prequest->stub_and_verifier.size(),
		    whole_pdu, auth.credentials))
			return FALSE;
		prequest->stub_and_verifier.assign(&pblob->pc[hdr_size],
			prequest->stub_and_verifier.size());
		break;
	}
	case RPC_C_AUTHN_LEVEL_PKT_INTEGRITY: {
		std::string_view whole_pdu = *pblob;
		whole_pdu.remove_suffix(auth.credentials.size());
		if (!pauth_ctx->pntlmssp->check_packet(prequest->stub_and_verifier,
		    whole_pdu, auth.credentials))
			return FALSE;
		break;
	}
#else
	case RPC_C_AUTHN_LEVEL_PKT_PRIVACY:
	case RPC_C_AUTHN_LEVEL_PKT_INTEGRITY: {
		return warn_rpcntlm();
	}
#endif
	case RPC_C_AUTHN_LEVEL_CONNECT:
		/* ignore possible signatures here */
		break;
	default:
		return FALSE;
	}
	
	/* remove the indicated amount of padding */
	if (prequest->stub_and_verifier.size() < auth.auth_pad_length)
		return FALSE;
	prequest->stub_and_verifier.erase(prequest->stub_and_verifier.size() - auth.auth_pad_length);
	return TRUE;
}

static BOOL pdu_processor_ncacn_push_with_auth(DATA_BLOB *pblob,
	dcerpc_ncacn_packet *ppkt, DCERPC_AUTH *pauth_info)
{
	uint32_t flags;
	std::unique_ptr<uint8_t, stdlib_delete> pdata(me_alloc<uint8_t>(DCERPC_BASE_MARSHALL_SIZE));
	if (pdata == nullptr)
		return FALSE;
	flags = 0;
	if (!(ppkt->drep[0] & DCERPC_DREP_LE))
		flags = NDR_FLAG_BIGENDIAN;
	if (ppkt->pfc_flags & DCERPC_PFC_FLAG_OBJECT_UUID)
		flags |= NDR_FLAG_OBJECT_PRESENT;
	NDR_PUSH ndr;
	ndr.init(pdata.get(), DCERPC_BASE_MARSHALL_SIZE, flags);
	ppkt->auth_length = pauth_info != nullptr ? pauth_info->credentials.size() : 0;
	if (pdu_ndr_push_ncacnpkt(&ndr, ppkt) != pack_result::ok)
		return FALSE;
	if (NULL != pauth_info) {
		pauth_info->auth_pad_length = 0;
		if (pdu_ndr_push_dcerpc_auth(&ndr, pauth_info) != pack_result::ok)
			return FALSE;
	}
	
	pblob->pb = pdata.release(); /* ndr.data */
	pblob->cb = ndr.offset;
	/* fill in the frag length */
	pdu_processor_set_frag_length(pblob, pblob->cb);
	return TRUE;
}

static BOOL pdu_processor_fault(dcerpc_call *pcall, uint32_t fault_code) try
{
	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	
	pkt.call_id = pcall->pkt.call_id;
	pkt.pkt_type = DCERPC_PKT_FAULT;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	pkt.payload = std::make_unique<dcerpc_fault>();
	auto fault = static_cast<dcerpc_fault *>(pkt.payload.get());
	fault->alloc_hint = 0;
	fault->context_id = 0;
	fault->cancel_count = 0;
	fault->status = fault_code;
	fault->pad.assign(4, '\0');

	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = FALSE;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
		&pkt, NULL)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2388: ENOMEM");
	return false;
}

/*
  parse any auth information from a dcerpc bind request
  return false if we can't handle the auth request for some 
  reason (in which case we send a bind_nak)
*/
static BOOL pdu_processor_auth_bind(dcerpc_call *pcall) try
{
	uint32_t auth_length;
	dcerpc_ncacn_packet *ppkt = &pcall->pkt;
	auto pbind = static_cast<dcerpc_bind *>(ppkt->payload.get());
	
	if (pcall->pprocessor->auth_list.size() > MAX_CONTEXTS_PER_CONNECTION) {
		mlog(LV_DEBUG, "pdu_processor: maximum auth contexts number of connection reached");
		return FALSE;
	}
	auto pauth_ctx = std::make_shared<dcerpc_auth_context>();
	if (pbind->auth_info.empty()) {
		pauth_ctx->auth_info.auth_type = RPC_C_AUTHN_NONE;
		pauth_ctx->auth_info.auth_level = RPC_C_AUTHN_LEVEL_DEFAULT;
		pcall->pprocessor->auth_list.emplace_back(std::move(pauth_ctx));
		return TRUE;
	}
	if (!pdu_processor_pull_auth_trailer(ppkt, pbind->auth_info,
		&pauth_ctx->auth_info, &auth_length, FALSE)) {
		return FALSE;
	}
	
	if (pcall->pprocessor->find_auth_ctx(pauth_ctx->auth_info.auth_context_id) != nullptr) {
		return FALSE;
	}
	
	if (pauth_ctx->auth_info.auth_type == RPC_C_AUTHN_NONE) {
		pcall->pprocessor->auth_list.emplace_back(std::move(pauth_ctx));
		return TRUE;
	} else if (pauth_ctx->auth_info.auth_type == RPC_C_AUTHN_NTLMSSP) {
		/*
		 * In Outlook 2010, it is possible to configure both the RPC
		 * authentication and the RPCPROXY (HTTP) authentication
		 * individually. It appears that some OL installations default
		 * to using NTLM for RPC.
		 */
#ifdef ENABLE_RPCNTLM
		if (pauth_ctx->auth_info.auth_level <= RPC_C_AUTHN_LEVEL_CONNECT)
			pauth_ctx->pntlmssp = ntlmssp_ctx::create(g_netbios_name,
									g_dns_name, g_dns_domain, TRUE,
									NTLMSSP_NEGOTIATE_128|
									NTLMSSP_NEGOTIATE_56|
									NTLMSSP_NEGOTIATE_NTLM2|
									NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
									http_parser_get_password);
		else
			pauth_ctx->pntlmssp = ntlmssp_ctx::create(g_netbios_name,
									g_dns_name, g_dns_domain, TRUE,
									NTLMSSP_NEGOTIATE_128|
									NTLMSSP_NEGOTIATE_56|
									NTLMSSP_NEGOTIATE_KEY_EXCH|
									NTLMSSP_NEGOTIATE_NTLM2|
									NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
									http_parser_get_password);
#else
		return warn_rpcntlm();
#endif
		if (NULL == pauth_ctx->pntlmssp) {
			return FALSE;
		}
		pcall->pprocessor->auth_list.emplace_back(std::move(pauth_ctx));
		return TRUE;
	}
	mlog(LV_DEBUG, "pdu_processor: unsupported authentication type");
	return FALSE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2387: ENOMEM");
	return false;
}

/*
  add any auth information needed in a bind ack, and 
  process the authentication information found in the bind.
*/
static BOOL pdu_processor_auth_bind_ack(dcerpc_call *pcall)
{
	if (pcall->pprocessor->auth_list.empty())
		return TRUE;
	auto pauth_ctx = pcall->pprocessor->auth_list.back();
	switch (pauth_ctx->auth_info.auth_type) {
	case RPC_C_AUTHN_NONE:
		return pauth_ctx->auth_info.auth_level == RPC_C_AUTHN_LEVEL_DEFAULT ||
		       pauth_ctx->auth_info.auth_level == RPC_C_AUTHN_LEVEL_NONE;
	case RPC_C_AUTHN_NTLMSSP: {
#ifdef ENABLE_RPCNTLM
		if (!pauth_ctx->pntlmssp->update(pauth_ctx->auth_info.credentials))
			return FALSE;
		if (pauth_ctx->pntlmssp->expected_state == NTLMSSP_PROCESS_AUTH) {
			pauth_ctx->auth_info.auth_pad_length = 0;
			pauth_ctx->auth_info.auth_reserved = 0;
			return TRUE;
		}
		return pauth_ctx->pntlmssp->session_info(&pauth_ctx->session_info) ? TRUE : false;
#else
		return warn_rpcntlm();
#endif
	}
	default:
		return false;
	}
}

/* return a dcerpc bind_nak */
static BOOL pdu_processor_bind_nak(dcerpc_call *pcall, uint32_t reason) try
{
	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	
	pkt.call_id = pcall->pkt.call_id;
	pkt.pkt_type = DCERPC_PKT_BIND_NAK;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	pkt.payload = std::make_unique<dcerpc_bind_nak>();
	auto bind_nak = static_cast<dcerpc_bind_nak *>(pkt.payload.get());
	bind_nak->reject_reason = reason;

	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = FALSE;
	if (!pdu_processor_ncacn_push_with_auth(
		&pblob_node->blob, &pkt, NULL)) {
		delete pblob_node;
		return FALSE;
	}

	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2386: ENOMEM");
	return false;
}

static BOOL pdu_processor_process_bind(dcerpc_call *pcall)
{
	GUID uuid;
	BOOL b_ndr64;
	uint32_t context_id;
	uint32_t if_version;
	uint32_t extra_flags;
	auto pbind = static_cast<dcerpc_bind *>(pcall->pkt.payload.get());
	auto pendpoint = pcall->pprocessor->pendpoint;

	if (pbind->ctx_list.size() < 1 || pbind->ctx_list[0].transfer_syntaxes.size() < 1)
		return pdu_processor_bind_nak(pcall, 0);

	/* can not bind twice on the same connection */
	if (pcall->pprocessor->assoc_group_id != 0)
		return pdu_processor_bind_nak(pcall, 0);

	/* bind only there's no context, otherwise, use alter */
	if (pcall->pprocessor->context_list.size() > 0)
		return pdu_processor_bind_nak(pcall, 0);

	auto ctx_intf = [&](const dcerpc_ctx_list &c) {
		return pdu_processor_find_interface_by_uuid(pendpoint,
		       &c.abstract_syntax.uuid, c.abstract_syntax.version);
	};
	/* Accept the first context with a known interface and NDR/NDR64 */
	const dcerpc_ctx_list *acc = nullptr;
	const DCERPC_INTERFACE *pinterface = nullptr;
	b_ndr64 = FALSE;
	for (const auto &c : pbind->ctx_list) {
		if (is_negotiate_ctx(c))
			continue;
		auto intf = ctx_intf(c);
		if (intf == nullptr)
			continue;
		if (c.contains(g_transfer_syntax_ndr))
			b_ndr64 = FALSE;
		else if (c.contains(g_transfer_syntax_ndr64))
			b_ndr64 = TRUE;
		else
			continue;
		acc = &c;
		pinterface = intf;
		break;
	}
	context_id = acc != nullptr ? acc->context_id :
	             pbind->ctx_list[0].context_id;
	if_version = pbind->ctx_list[0].abstract_syntax.version;
	uuid = pbind->ctx_list[0].abstract_syntax.uuid;
	bool b_negotiate = acc != nullptr && is_requesting_negotiate(*pbind);
	std::shared_ptr<dcerpc_context> pcontext;
	if (NULL == pinterface) {
		char uuid_str[GUIDSTR_SIZE];
		uuid.to_str(uuid_str, std::size(uuid_str));
		mlog(LV_DEBUG, "pdu_processor: interface %s/%d unknown when binding",
			uuid_str, if_version);
	} else {
		/* add this context to the list of available context_ids */
		try {
			pcontext = std::make_shared<dcerpc_context>();
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "E-2385: ENOMEM");
			return pdu_processor_bind_nak(pcall, 0);
		}
		pcontext->pinterface = pinterface;
		pcontext->context_id = context_id;
		pcontext->b_ndr64 = b_ndr64;
		pcontext->stat_flags = 0;
		pcontext->pendpoint = pcall->pprocessor->pendpoint;
		pcall->pprocessor->assoc_group_id =
			pbind->assoc_group_id != 0 ? pbind->assoc_group_id :
			pdu_processor_allocate_group_id(pcall->pprocessor->pendpoint);
		pcontext->assoc_group_id = pcall->pprocessor->assoc_group_id;
		double_list_init(&pcontext->async_list);
		pcall->pcontext = pcontext;
	}

	/* pcontext will only be set when a new ctx was made */

	if (pcall->pprocessor->cli_max_recv_frag == 0)
		pcall->pprocessor->cli_max_recv_frag = std::min(pbind->max_recv_frag, static_cast<uint16_t>(0x2000));
	extra_flags = 0;
	if (pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_SUPPORT_HEADER_SIGN &&
	    g_header_signing) {
		if (pcontext != nullptr)
			pcontext->stat_flags |= DCERPC_CALL_STAT_FLAG_HEADER_SIGNING;
		extra_flags |= DCERPC_PFC_FLAG_SUPPORT_HEADER_SIGN;
	}

	if (pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_CONC_MPX) {
		if (pcontext != nullptr)
			pcontext->stat_flags |= DCERPC_CALL_STAT_FLAG_MULTIPLEXED;
		extra_flags |= DCERPC_PFC_FLAG_CONC_MPX;
	}

	/* handle any authentication that is being requested */
	if (!pdu_processor_auth_bind(pcall)) {
		return pdu_processor_bind_nak(pcall,
					DCERPC_BIND_REASON_INVALID_AUTH_TYPE);
	}
	if (!pdu_processor_auth_bind_ack(pcall)) {
		return pdu_processor_bind_nak(pcall, 0);
	}

	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	pkt.call_id = pcall->pkt.call_id;
	pkt.pkt_type = DCERPC_PKT_BIND_ACK;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST | extra_flags;
	pkt.payload = std::make_unique<dcerpc_bind_ack>();
	auto bind_ack = static_cast<dcerpc_bind_ack *>(pkt.payload.get());
	bind_ack->max_xmit_frag = pcall->pprocessor->cli_max_recv_frag;
	bind_ack->max_recv_frag = 0x2000;
	bind_ack->pad.clear();
	bind_ack->assoc_group_id = pcall->pcontext != nullptr ?
		pcall->pcontext->assoc_group_id : DUMMY_ASSOC_GROUP;
	if (NULL != pinterface) {
		auto port2 = pdu_processor_find_secondary(
					pcall->pprocessor->pendpoint->host,
					pcall->pprocessor->pendpoint->tcp_port,
					&pinterface->uuid, pinterface->version);
		snprintf(bind_ack->secondary_address, 64, "%hu", port2);
	} else {
		bind_ack->secondary_address[0] = '\0';
	}
	/* One result per presentation context */
	try {
		bind_ack->ctx_list.resize(pbind->ctx_list.size());
	} catch (const std::bad_alloc &) {
		return pdu_processor_bind_nak(pcall, 0);
	}
	for (size_t i = 0; i < pbind->ctx_list.size(); ++i) {
		auto &in  = pbind->ctx_list[i];
		auto &out = bind_ack->ctx_list[i];
		out.syntax = {};
		if (&in == acc) {
			out.result = 0;
			out.reason = 0;
			out.syntax = b_ndr64 ? g_transfer_syntax_ndr64 :
			             g_transfer_syntax_ndr;
		} else if (b_negotiate && is_negotiate_ctx(in)) {
			auto &u = in.transfer_syntaxes[0].uuid;
			auto big = pcall->b_bigendian;
			uint8_t bm = big ? u.node[5] : u.clock_seq[0];
			out.result = DCERPC_BIND_RESULT_NEGOTIATE_ACK;
			out.reason = bm & DCERPC_SECURITY_CONTEXT_MULTIPLEXING;
		} else {
			auto known = is_negotiate_ctx(in) ||
			             ctx_intf(in) != nullptr;
			out.result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
			out.reason = known ? DCERPC_BIND_REASON_TSYNTAX :
			             DCERPC_BIND_REASON_ASYNTAX;
		}
	}
	bind_ack->auth_info.clear();
	
	if (pcall->pprocessor->auth_list.empty()) {
		mlog(LV_DEBUG, "Error in %s. Cannot get auth_context from list.", __PRETTY_FUNCTION__);
		return pdu_processor_bind_nak(pcall, 0);
	}
	auto pauth_ctx = pcall->pprocessor->auth_list.back();
	BLOB_NODE *pblob_node;
	try {
		pblob_node = new BLOB_NODE();
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-2384: ENOMEM");
		return pdu_processor_bind_nak(pcall, 0);
	}
	
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = FALSE;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
		&pkt, &pauth_ctx->auth_info)) {
		delete pblob_node;
		return pdu_processor_bind_nak(pcall, 0);
	}
	if (pcontext != nullptr) {
		auto &lst = pcall->pprocessor->context_list;
		lst.insert(lst.begin(), pcall->pcontext);
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
}

/**
 * This is a fake authentication. It compares the provided NTLM hash with the
 * password supplied in the HTTP Basic Authentication header — both are
 * user-controlled.
 */
static BOOL pdu_processor_process_auth3(dcerpc_call *pcall)
{
	if (pcall->pprocessor->auth_list.empty())
		return TRUE;

#ifdef ENABLE_RPCNTLM
	auto ppkt = &pcall->pkt;
	uint32_t auth_length;
	auto pauth_ctx = pcall->pprocessor->auth_list.back();
	const auto &auth3 = *static_cast<dcerpc_auth3 *>(ppkt->payload.get());
	/* can't work without an existing state, and an new blob to feed it */
	if ((pauth_ctx->auth_info.auth_type == RPC_C_AUTHN_NONE &&
	    pauth_ctx->auth_info.auth_level == RPC_C_AUTHN_LEVEL_DEFAULT) ||
		NULL == pauth_ctx->pntlmssp ||
	    auth3.auth_info.size() == 0)
		goto AUTH3_FAIL;
	
	pauth_ctx->auth_info.clear();
	if (!pdu_processor_pull_auth_trailer(ppkt, auth3.auth_info,
	    &pauth_ctx->auth_info, &auth_length, TRUE))
		goto AUTH3_FAIL;
	if (!pauth_ctx->pntlmssp->update(pauth_ctx->auth_info.credentials))
		goto AUTH3_FAIL;
	if (!pauth_ctx->pntlmssp->session_info(&pauth_ctx->session_info)) {
		mlog(LV_DEBUG, "pdu_processor: failed to establish session_info");
		goto AUTH3_FAIL;
	}
	if (pauth_ctx->auth_info.auth_type != RPC_C_AUTHN_NONE)
		pauth_ctx->is_login = TRUE;
	return TRUE;
	
 AUTH3_FAIL:
	std::erase(pcall->pprocessor->auth_list, pauth_ctx);
	return TRUE;
#else
	return warn_rpcntlm();
#endif
}

static BOOL pdu_processor_auth_alter(dcerpc_call *pcall)
{
	return pdu_processor_auth_bind(pcall);
}

static BOOL pdu_processor_auth_alter_ack(dcerpc_call *pcall)
{
	return pdu_processor_auth_bind_ack(pcall);
}

static BOOL pdu_processor_process_alter(dcerpc_call *pcall)
{
	GUID uuid;
	BOOL b_ndr64;
	uint32_t result = 0, reason = 0;
	uint32_t if_version;
	uint32_t context_id;
	uint32_t extra_flags;
	auto palter = static_cast<dcerpc_bind *>(pcall->pkt.payload.get());
	std::shared_ptr<dcerpc_context> pcontext;
	auto pprocessor = pcall->pprocessor;
	
	
	if (palter->ctx_list.size() < 1 ||
	    palter->ctx_list[0].transfer_syntaxes.size() < 1) {
		result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
		reason = DCERPC_BIND_REASON_ASYNTAX;
		goto ALTER_ACK;
	}
	
	/* cannot process alter before bind */
	if (0 == pcall->pprocessor->assoc_group_id) {
		result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
		reason = DCERPC_BIND_REASON_ASYNTAX;
		goto ALTER_ACK;
	}
		
	if_version = palter->ctx_list[0].abstract_syntax.version;
	uuid = palter->ctx_list[0].abstract_syntax.uuid;
	context_id = palter->ctx_list[0].context_id;

	/* check if they are asking for a new interface */
	pcall->pcontext = pprocessor->find_ctx(context_id);
	if (NULL == pcall->pcontext) {
		b_ndr64 = FALSE;
		auto b_found = palter->ctx_list[0].contains(g_transfer_syntax_ndr);
		if (!b_found) {
			b_found = palter->ctx_list[0].contains(g_transfer_syntax_ndr64);
			if (!b_found) {
				mlog(LV_DEBUG, "pdu_processor: only NDR or NDR64 transfer syntax "
					"can be accepted by system");
				result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
				reason = DCERPC_BIND_REASON_ASYNTAX;
				goto ALTER_ACK;
			}
			b_ndr64 = TRUE;
		}

		auto pinterface = pdu_processor_find_interface_by_uuid(pprocessor->pendpoint,
						&uuid, if_version);
		if (NULL == pinterface) {
			char uuid_str[GUIDSTR_SIZE];
			uuid.to_str(uuid_str, std::size(uuid_str));
			mlog(LV_DEBUG, "pdu_processor: interface %s/%d unknown when altering",
				uuid_str, if_version);
			result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
			reason = DCERPC_BIND_REASON_ASYNTAX;
			goto ALTER_ACK;
		}

		if (pprocessor->context_list.size() > MAX_CONTEXTS_PER_CONNECTION) {
			mlog(LV_DEBUG, "pdu_processor: maximum rpc contexts number of connection reached");
			result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
			reason = DECRPC_BIND_REASON_LOCAL_LIMIT_EXCEEDED;
			goto ALTER_ACK;
		}
		/* add this context to the list of available context_ids */
		try {
			pcontext = std::make_shared<dcerpc_context>();
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "E-2383: ENOMEM");
			result = DCERPC_BIND_RESULT_PROVIDER_REJECT;
			reason = DECRPC_BIND_REASON_LOCAL_LIMIT_EXCEEDED;
			goto ALTER_ACK;
		}
		pcontext->pinterface = pinterface;
		pcontext->context_id = context_id;
		pcontext->b_ndr64 = b_ndr64;
		pcontext->pendpoint = pprocessor->pendpoint;
		pcontext->assoc_group_id = pprocessor->assoc_group_id;
		
		double_list_init(&pcontext->async_list);
		pcall->pcontext = pcontext;
		result = 0;
		reason = 0;
	}

	/* pcontext will only be set when a new ctx was made */
	
 ALTER_ACK:
	extra_flags = 0;
	if (0 == result) {
		if (pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_SUPPORT_HEADER_SIGN &&
		    g_header_signing) {
			if (pcontext != nullptr)
				pcontext->stat_flags |= DCERPC_CALL_STAT_FLAG_HEADER_SIGNING;
			extra_flags |= DCERPC_PFC_FLAG_SUPPORT_HEADER_SIGN;
		} else {
			if (pcontext != nullptr)
				pcontext->stat_flags &= ~DCERPC_CALL_STAT_FLAG_HEADER_SIGNING;
		}
		if (pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_CONC_MPX) {
			if (pcontext != nullptr)
				pcontext->stat_flags |= DCERPC_CALL_STAT_FLAG_MULTIPLEXED;
			extra_flags |= DCERPC_PFC_FLAG_CONC_MPX;
		} else {
			if (pcontext != nullptr)
				pcontext->stat_flags &= ~DCERPC_CALL_STAT_FLAG_MULTIPLEXED;
		}
	}
	if (!pdu_processor_auth_alter(pcall)) {
		return FALSE;
	}
	if (!pdu_processor_auth_alter_ack(pcall)) {
		return FALSE;
	}
	
	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	pkt.call_id = pcall->pkt.call_id;
	pkt.pkt_type = DCERPC_PKT_ALTER_ACK;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST | extra_flags;
	pkt.payload = std::make_unique<dcerpc_bind_ack>();
	auto alter_ack = static_cast<dcerpc_bind_ack *>(pkt.payload.get());
	alter_ack->max_xmit_frag = 0x2000;
	alter_ack->max_recv_frag = 0x2000;
	alter_ack->pad.clear();
	alter_ack->assoc_group_id = pcontext != nullptr ?
		pcall->pcontext->assoc_group_id : DUMMY_ASSOC_GROUP;
	alter_ack->secondary_address[0] = '\0';
	
	try {
		alter_ack->ctx_list.resize(1);
	} catch (const std::bad_alloc &) {
		return FALSE;
	}
	alter_ack->ctx_list[0].result = result;
	alter_ack->ctx_list[0].reason = reason;
	alter_ack->ctx_list[0].syntax = g_transfer_syntax_ndr;
	alter_ack->auth_info.clear();
	
	if (pcall->pprocessor->auth_list.empty()) {
		mlog(LV_DEBUG, "Error in %s. Cannot get auth_context from list.", __PRETTY_FUNCTION__);
		return FALSE;
	}
	auto pauth_ctx = pcall->pprocessor->auth_list.back();
	BLOB_NODE *pblob_node;
	try {
		pblob_node = new BLOB_NODE();
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-2382: ENOMEM");
		return FALSE;
	}
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = FALSE;
	if (!pdu_processor_ncacn_push_with_auth(
		&pblob_node->blob, &pkt, &pauth_ctx->auth_info)) {
		delete pblob_node;
		return FALSE;
	}
	if (pcontext != nullptr) {
		auto &lst = pprocessor->context_list;
		lst.insert(lst.begin(), std::move(pcontext));
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
}

/* push a signed or sealed dcerpc request packet into a blob */
static BOOL pdu_processor_auth_response(dcerpc_call *pcall,
	DATA_BLOB *pblob, size_t sig_size, dcerpc_ncacn_packet *ppkt)
{
	NDR_PUSH ndr;
	uint32_t flags;
	DATA_BLOB creds2;
	uint8_t creds2_buff[16];
	char ndr_buff[DCERPC_BASE_MARSHALL_SIZE];

	creds2.pb = creds2_buff;
	creds2.cb = 0;
	auto pauth_ctx = pcall->pauth_ctx;
	/* non-signed packets are simple */
	if (sig_size == 0)
		return pdu_processor_ncacn_push_with_auth(pblob, ppkt, NULL);

	switch (pauth_ctx->auth_info.auth_level) {
	case RPC_C_AUTHN_LEVEL_PKT_PRIVACY:
	case RPC_C_AUTHN_LEVEL_PKT_INTEGRITY:
		break;
	case RPC_C_AUTHN_LEVEL_CONNECT:
	case RPC_C_AUTHN_LEVEL_NONE:
	case RPC_C_AUTHN_LEVEL_DEFAULT:
		return pdu_processor_ncacn_push_with_auth(pblob, ppkt, NULL);
	default:
		return FALSE;
	}
	
	flags = 0;
	if (pcall->b_bigendian)
		flags |= NDR_FLAG_BIGENDIAN;
	if (pcall->pcontext->b_ndr64)
		flags |= NDR_FLAG_NDR64;
	ndr.init(ndr_buff, DCERPC_BASE_MARSHALL_SIZE, flags);
	if (pdu_ndr_push_ncacnpkt(&ndr, ppkt) != pack_result::success)
		return FALSE;
	const auto &response = *static_cast<dcerpc_response *>(ppkt->payload.get());
	pauth_ctx->auth_info.auth_pad_length =
		(16 - (response.stub_and_verifier.size() & 15)) & 15;
	if (ndr.p_zero(pauth_ctx->auth_info.auth_pad_length) != pack_result::ok)
		return FALSE;

#ifdef ENABLE_RPCNTLM
	uint32_t payload_length = response.stub_and_verifier.size() +
	                 pauth_ctx->auth_info.auth_pad_length;
#endif

	/* start without signature, will be appended later */
	pauth_ctx->auth_info.credentials.clear();
	
	/* change back into NDR */
	if (pcall->pcontext->b_ndr64)
		ndr.flags &= ~NDR_FLAG_NDR64;
	/* add the auth verifier */
	if (pdu_ndr_push_dcerpc_auth(&ndr, &pauth_ctx->auth_info) != pack_result::success)
		return FALSE;

	/* extract the whole packet as a blob */
	pblob->pb = ndr.data;
	pblob->cb = ndr.offset;
	pdu_processor_set_frag_length(pblob, pblob->cb + sig_size);
	pdu_processor_set_auth_length(pblob, sig_size);

	/* sign or seal the packet */
	switch (pauth_ctx->auth_info.auth_level) {
	case RPC_C_AUTHN_LEVEL_PKT_PRIVACY:
#ifdef ENABLE_RPCNTLM
		if (!pauth_ctx->pntlmssp->seal_packet(&ndr.data[DCERPC_REQUEST_LENGTH],
		    payload_length, *pblob, &creds2))
			return FALSE;
		break;
#else
		return warn_rpcntlm();
#endif
	case RPC_C_AUTHN_LEVEL_PKT_INTEGRITY: {
#ifdef ENABLE_RPCNTLM
		std::string_view data(&ndr.cdata[DCERPC_REQUEST_LENGTH], payload_length);
		if (!pauth_ctx->pntlmssp->sign_packet(data, *pblob, &creds2))
			return FALSE;
		break;
#else
		return warn_rpcntlm();
#endif
	}
	default:
		return FALSE;
	}

	if (creds2.cb != sig_size) {
		mlog(LV_DEBUG, "pdu_processor: auth_response: creds2.cb[%u] != "
			"sig_size[%zu] pad[%u] stub[%zu]", creds2.cb,
			sig_size,
			pauth_ctx->auth_info.auth_pad_length,
			response.stub_and_verifier.size());
		pdu_processor_set_frag_length(pblob, pblob->cb + creds2.cb);
		pdu_processor_set_auth_length(pblob, creds2.cb);
	}

	auto pdata = me_alloc<uint8_t>(pblob->cb + creds2.cb);
	if (pdata == nullptr)
		return FALSE;
	memcpy(pdata, pblob->pb, pblob->cb);
	memcpy(&pdata[pblob->cb], creds2.pb, creds2.cb);
	pblob->pb = pdata;
	pblob->cb += creds2.cb;
	return TRUE;
}

static dcerpc_call* pdu_processor_get_call()
{
	return g_call_key;
}

static BOOL pdu_processor_reply_request(dcerpc_call *pcall,
    ndr_stack_root *pstack_root, const rpc_response *pout)
{
	uint32_t flags;
	uint32_t length;
	size_t sig_size;
	uint32_t chunk_size;
	uint32_t total_length;
	
	flags = 0;
	if (pcall->b_bigendian)
		flags |= NDR_FLAG_BIGENDIAN;
	if (pcall->pcontext->b_ndr64)
		flags |= NDR_FLAG_NDR64;
	auto prequest = static_cast<dcerpc_request *>(pcall->pkt.payload.get());
	NDR_PUSH ndr_push;
	if (!ndr_push.init(nullptr, 0, flags)) {
		pdu_processor_free_stack_root(pstack_root);
		return pdu_processor_fault(pcall, DCERPC_FAULT_NDR);
	}
	ndr_push.set_ptrcnt(pcall->ptr_cnt);
	
	/* marshaling the NDR out param data */
	auto ret = pcall->pcontext->pinterface->ndr_push(prequest->opnum, ndr_push, pout);
	if (ret != pack_result::ok) {
		mlog(LV_ERR, "E-1918: ndr_push(%s,%u) failed with pack_result::%u",
			pcall->pcontext->pinterface->name,
			prequest->opnum,
			static_cast<unsigned int>(ret));
		pdu_processor_free_stack_root(pstack_root);
		return pdu_processor_fault(pcall, DCERPC_FAULT_NDR);
	}
	pdu_processor_free_stack_root(pstack_root);
	DATA_BLOB stub;
	stub.pb = ndr_push.data;
	stub.cb = ndr_push.offset;
	total_length = stub.cb;
	sig_size = 0;
	
	/* full max_recv_frag size minus the dcerpc request header size */
	chunk_size = pcall->pprocessor->cli_max_recv_frag;
	chunk_size -= DCERPC_REQUEST_LENGTH;
	if (pcall->pauth_ctx->auth_info.auth_type != RPC_C_AUTHN_NONE &&
	    pcall->pauth_ctx->auth_info.auth_level != RPC_C_AUTHN_LEVEL_DEFAULT &&
	    pcall->pauth_ctx->auth_info.auth_level != RPC_C_AUTHN_LEVEL_NONE &&
		NULL != pcall->pauth_ctx->pntlmssp) {
		sig_size = pcall->pauth_ctx->pntlmssp->sig_size();
		if (0 != sig_size) {
			chunk_size -= DCERPC_AUTH_TRAILER_LENGTH;
			chunk_size -= sig_size;
		}
	}
	chunk_size -= chunk_size % 16;

	/* Fragmentation into Transport Service Data Units (TSDU) */
	do {
		BLOB_NODE *pblob_node;
		try {
			pblob_node = new BLOB_NODE();
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "E-2381: ENOMEM");
			return pdu_processor_fault(pcall, DCERPC_FAULT_OTHER);
		}
		pblob_node->node.pdata = pblob_node;
		pblob_node->b_rts = FALSE;
		length = std::min(stub.cb, chunk_size);

		/* form the dcerpc response packet */
		dcerpc_ncacn_packet pkt(pcall->b_bigendian);
		pkt.call_id = pcall->pkt.call_id;
		pkt.pkt_type = DCERPC_PKT_RESPONSE;
		pkt.pfc_flags = 0;
		if (stub.cb == total_length)
			pkt.pfc_flags |= DCERPC_PFC_FLAG_FIRST;
		if (stub.cb == length)
			pkt.pfc_flags |= DCERPC_PFC_FLAG_LAST;
		try {
			pkt.payload = std::make_unique<dcerpc_response>();
			auto response = static_cast<dcerpc_response *>(
			                pkt.payload.get());
			response->alloc_hint = stub.cb;
			response->context_id = prequest->context_id;
			response->cancel_count = 0;
			response->pad = prequest->pad;
			response->stub_and_verifier.assign(stub.pc, length);
		} catch (const std::bad_alloc &) {
			mlog(LV_ERR, "%s:%u: ENOMEM", __func__, __LINE__);
			delete pblob_node;
			return pdu_processor_fault(pcall, DCERPC_FAULT_OTHER);
		}

		if (!pdu_processor_auth_response(pcall,
			&pblob_node->blob, sig_size, &pkt)) {
			delete pblob_node;
			return pdu_processor_fault(pcall, DCERPC_FAULT_OTHER);
		}

		double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
		stub.pb += length;
		stub.cb -= length;
	} while (stub.cb != 0);
	return TRUE;
}

static uint32_t get_next_async_id()
{
	do {
		uint32_t curr = g_last_async_id;
		uint32_t next = curr + 1;
		if (next >= INT32_MAX)
			next = 1; /* 0 stands for "none" */
		if (g_last_async_id.compare_exchange_weak(curr, next))
			return next;
	} while (true);
}

static uint32_t pdu_processor_apply_async_id()
{
	dcerpc_call *pcall;
	
	pcall = pdu_processor_get_call();
	if (pcall == nullptr)
		return 0;
	auto pstack_root = g_stack_key;
	if (pstack_root == nullptr)
		return 0;
	if (double_list_get_nodes_num(&pcall->pcontext->async_list) >= MAX_SYNC_PER_CONTEXT) {
		mlog(LV_DEBUG, "pdu_processor: maximum async contexts number of connection reached");
		return 0;
	}
	auto pcontext = http_parser_get_context();
	if (pcontext == nullptr)
		return 0;
	auto &ctx = *pcontext;
	if (pcontext->channel_type != hchannel_type::in)
		return 0;
	auto pchannel_in = ctx.chan_in();
	ASYNC_NODE *pasync_node;
	try {
		pasync_node = new ASYNC_NODE();
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-2380: ENOMEM");
		return 0;
	}
	pasync_node->node.pdata = pasync_node;
	pasync_node->b_cancelled = FALSE;
	pasync_node->pcall = pcall;
	pasync_node->pstack_root = pstack_root;
	gx_strlcpy(pasync_node->vconn_host, pcontext->host, std::size(pasync_node->vconn_host));
	pasync_node->vconn_port = pcontext->port;
	gx_strlcpy(pasync_node->vconn_cookie, pchannel_in->connection_cookie, std::size(pasync_node->vconn_cookie));
	
	auto ctx_num = g_connection_num * g_connection_ratio;
	auto async_id = get_next_async_id();
	std::unique_lock as_hold(g_async_lock);
	if (g_async_hash.size() >= 2 * ctx_num) {
		as_hold.unlock();
		delete pasync_node;
		mlog(LV_ERR, "E-2045: g_async_hash reached maximum fill level (influenced by http.cfg:context_num,connection_ratio)");
		cov_retake(as_hold);
		return 0;
	}
	try {
		g_async_hash.emplace(async_id, nullptr);
	} catch (const std::bad_alloc &) {
		as_hold.unlock();
		delete pasync_node;
		mlog(LV_ERR, "E-2044: ENOMEM");
		cov_retake(as_hold);
		return 0;
	}
	pasync_node->async_id = async_id;
	double_list_append_as_tail(&pcall->pcontext->async_list,
		&pasync_node->node);
	return async_id;
}

static void pdu_processor_activate_async_id(uint32_t async_id)
{
	dcerpc_call *pcall;
	DOUBLE_LIST_NODE *pnode;
	
	pcall = pdu_processor_get_call();
	if (pcall == nullptr)
		return;
	std::lock_guard as_hold(g_async_lock);
	auto iter = g_async_hash.find(async_id);
	if (iter == g_async_hash.end() || iter->second != nullptr)
		return;
	for (pnode=double_list_get_head(&pcall->pcontext->async_list); NULL!=pnode;
		pnode=double_list_get_after(&pcall->pcontext->async_list, pnode)) {
		auto pasync_node = static_cast<ASYNC_NODE *>(pnode->pdata);
		if (pasync_node->async_id == async_id) {
			iter->second = pasync_node;
			break;
		}
	}
}

static void pdu_processor_cancel_async_id(uint32_t async_id)
{
	dcerpc_call *pcall;
	DOUBLE_LIST_NODE *pnode;
	ASYNC_NODE *pasync_node;
	
	pcall = pdu_processor_get_call();
	if (pcall == nullptr)
		return;
	std::unique_lock as_hold(g_async_lock);
	auto iter = g_async_hash.find(async_id);
	if (iter == g_async_hash.end() || iter->second != nullptr)
		return;
	for (pnode=double_list_get_head(&pcall->pcontext->async_list); NULL!=pnode;
		pnode=double_list_get_after(&pcall->pcontext->async_list, pnode)) {
		pasync_node = static_cast<ASYNC_NODE *>(pnode->pdata);
		if (pasync_node->async_id == async_id) {
			g_async_hash.erase(iter);
			double_list_remove(&pcall->pcontext->async_list, pnode);
			break;
		}
	}
	as_hold.unlock();
	/*
	 * pnode now indicates whether the end of list was reached (pasync_node
	 * does not!—it has its last value).
	 */
	if (pnode != nullptr)
		delete pasync_node;
	cov_retake(as_hold);
}

/* to check if the async_id is still available and
   then lock the async_id in async hash table */
static bool pdu_processor_rpc_build_environment(int async_id)
{
 BUILD_BEGIN:
	std::unique_lock as_hold(g_async_lock);
	auto iter = g_async_hash.find(async_id);
	if (iter == g_async_hash.end()) {
		return FALSE;
	} else if (iter->second == nullptr) {
		as_hold.unlock();
		usleep(10000);
		cov_retake(as_hold);
		goto BUILD_BEGIN;
	}
	auto pasync_node = iter->second;
	auto pprocessor = pasync_node->pcall->pprocessor;
	/* The processor is going away and reclaims the call itself. */
	if (pprocessor->async_num < 0)
		return false;
	/*
	 * Remove from async hash table to forbid cancelling the PDU while
	 * asynchronously replying.
	 */
	g_async_hash.erase(iter);
	/* Keep the processor until async_reply has finished executing. */
	++pprocessor->async_num;
	as_hold.unlock();
	g_call_key = pasync_node->pcall;
	g_stack_key = pasync_node->pstack_root;
	/* Later unset by calling free_call */

	cov_retake(as_hold);
	return TRUE;
}

/* only can be invoked in non-rpc thread */
bool pdu_processor_rpc_new_stack()
{
	ndr_stack_root *pstack_root;
	
	pstack_root = pdu_processor_new_stack_root();
	if (pstack_root == nullptr)
		return FALSE;
	g_stack_key = pstack_root;
	return TRUE;
}

/* only can be invoked in non-rpc thread */
void pdu_processor_rpc_free_stack()
{
	auto pstack_root = g_stack_key;
	if (NULL != pstack_root) {
		g_stack_key = nullptr;
		pdu_processor_free_stack_root(pstack_root);
	}
}

static void pdu_processor_async_reply(uint32_t async_id, const rpc_response *pout)
{
	dcerpc_call *pcall;
	DOUBLE_LIST_NODE *pnode;
	ASYNC_NODE *pasync_node = nullptr;
	
	/* Caller needs to have invoked rpc_build_environment */
	pcall = pdu_processor_get_call();
	if (pcall == nullptr)
		return;
	std::unique_lock as_hold(g_async_lock);
	for (pnode=double_list_get_head(&pcall->pcontext->async_list); NULL!=pnode;
		pnode=double_list_get_after(&pcall->pcontext->async_list, pnode)) {
		pasync_node = static_cast<ASYNC_NODE *>(pnode->pdata);
		if (pasync_node->async_id == async_id)
			break;
	}
	if (pnode == nullptr || pasync_node == nullptr)
		return;
	double_list_remove(&pcall->pcontext->async_list, pnode);
	if (pasync_node->b_cancelled) {
		--pcall->pprocessor->async_num;
		as_hold.unlock();
		pdu_processor_free_stack_root(pasync_node->pstack_root);
		delete pasync_node->pcall;
		delete pasync_node;
		cov_retake(as_hold);
		return;
	}
	as_hold.unlock();
	bool ok = false;
	try {
		/* stack root will be freed in pdu_processor_reply_request */
		ok = pdu_processor_reply_request(pcall,
		     pasync_node->pstack_root, pout);
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "%s: ENOMEM", __func__);
	}
	if (ok) {
		as_hold.lock();
		pcall->pprocessor->async_num --;
		as_hold.unlock();
		http_parser_vconnection_async_reply(pasync_node->vconn_host,
			pasync_node->vconn_port, pasync_node->vconn_cookie,
			pasync_node->pcall);
	} else {
		as_hold.lock();
		pcall->pprocessor->async_num --;
		as_hold.unlock();
	}
	delete pasync_node->pcall;
	delete pasync_node;
	cov_retake(as_hold);
}

static pduproc_result pdu_processor_process_request(dcerpc_call *pcall)
{
	GUID *pobject;
	uint32_t flags;
	uint64_t handle;
	NDR_PULL ndr_pull;
	ndr_stack_root *pstack_root;
	
	auto pprocessor = pcall->pprocessor;
	auto prequest = static_cast<dcerpc_request *>(pcall->pkt.payload.get());
	auto pcontext = pprocessor->find_ctx(prequest->context_id);
	if (pcontext == nullptr)
		return pdu_processor_fault(pcall, DCERPC_FAULT_UNK_IF) ?
		       PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
	
	/* normally, stack root will be freed in pdu_processor_reply_request */
	pstack_root = pdu_processor_new_stack_root();
	if (pstack_root == nullptr)
		return pdu_processor_fault(pcall, DCERPC_FAULT_OTHER) ?
		       PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
	
	g_call_key = pcall;
	g_stack_key = pstack_root;
	auto cl_0 = HX::make_scope_exit([]() STATIC_IN_CXX23 {
		g_stack_key = nullptr;
		g_call_key = nullptr;
	});
	flags = 0;
	if (pcall->b_bigendian)
		flags |= NDR_FLAG_BIGENDIAN;
	if (pcontext->b_ndr64)
		flags |= NDR_FLAG_NDR64;
	ndr_pull.init(prequest->stub_and_verifier.data(),
		prequest->stub_and_verifier.size(), flags);
	pcall->pcontext	= pcontext;
	
	/* unmarshaling the NDR in param data */
	std::unique_ptr<rpc_request> pin;
	if (pcontext->pinterface->ndr_pull(prequest->opnum, ndr_pull, pin) != pack_result::ok) {
		pdu_processor_free_stack_root(pstack_root);
		mlog(LV_DEBUG, "pdu_processor: pull fail on RPC call %u on %s",
			prequest->opnum, pcontext->pinterface->name);
		return pdu_processor_fault(pcall, DCERPC_FAULT_NDR) ?
		       PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
	}
	
	pcall->ptr_cnt = ndr_pull.get_ptrcnt();
	pobject = (pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_OBJECT_UUID) ?
	          &prequest->object.object : nullptr;
	handle = pcall->pcontext->assoc_group_id;
	handle <<= 32;
	handle |= pcall->pcontext->context_id;
	/* call the dispatch function */
	ec_error_t ecode = ecSuccess;
	std::unique_ptr<rpc_response> pout;
	auto ret = pcontext->pinterface->dispatch(prequest->opnum,
	           pobject, handle, pin.get(), pout, &ecode);
	bool dbg = g_msrpc_debug >= 2;
	if (g_msrpc_debug >= 1 &&
	    (ret != DISPATCH_SUCCESS || ecode != ecSuccess))
		dbg = true;
	if (dbg) {
		char e1[32];
		mlog(LV_DEBUG, "rpc_dispatch(%s, %u)=%d EC=%s",
		        pcontext->pinterface->name, prequest->opnum, ret,
		        mapi_errname_r(ecode, e1, std::size(e1)));
	}
	switch (ret) {
	case DISPATCH_FAIL:
		pdu_processor_free_stack_root(pstack_root);
		mlog(LV_DEBUG, "pdu_processor: RPC execution fault in call %s:%02x",
			pcontext->pinterface->name, prequest->opnum);
		return pdu_processor_fault(pcall, DCERPC_FAULT_OP_RNG_ERROR) ?
		       PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
	case DISPATCH_PENDING:
		return PDU_PROCESSOR_INPUT;
	case DISPATCH_SUCCESS:
		return pdu_processor_reply_request(pcall, pstack_root, pout.get()) ?
		       PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
	default:
		pdu_processor_free_stack_root(pstack_root);
		mlog(LV_DEBUG, "pdu_processor: unknown return value by %s:%02x",
			pcontext->pinterface->name, prequest->opnum);
		return pdu_processor_fault(pcall, DCERPC_FAULT_OP_RNG_ERROR) ?
		       PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
	}
}

static void pdu_processor_process_cancel(const dcerpc_call *pcall)
{
	int async_id;
	BOOL b_cancel;
	DOUBLE_LIST_NODE *pnode1 = nullptr;
	std::shared_ptr<dcerpc_context> pcontext;
	ASYNC_NODE *pasync_node = nullptr;
	
	async_id = 0;
	b_cancel = FALSE;
	std::unique_lock as_hold(g_async_lock);
	for (const auto &ctx : pcall->pprocessor->context_list) {
		pcontext = ctx;
		for (pnode1=double_list_get_head(&pcontext->async_list); NULL!=pnode1;
			pnode1=double_list_get_after(&pcontext->async_list, pnode1)) {
			pasync_node = static_cast<ASYNC_NODE *>(pnode1->pdata);
			if (pasync_node->pcall->pkt.call_id == pcall->pkt.call_id) {
				async_id = pasync_node->async_id;
				pasync_node->b_cancelled = TRUE;
				break;
			}
		}
		if (pnode1 != nullptr)
			break;
	}
	if (0 != async_id) {
		auto iter = g_async_hash.find(async_id);
		if (iter != g_async_hash.end() && iter->second != nullptr) {
			b_cancel = TRUE;
			g_async_hash.erase(iter);
			double_list_remove(&pcontext->async_list, pnode1);
		}
	}
	as_hold.unlock();
	if (b_cancel) {
		if (pcontext->pinterface->reclaim != nullptr)
			pcontext->pinterface->reclaim(async_id);
		pdu_processor_free_stack_root(pasync_node->pstack_root);
		delete pasync_node->pcall;
		delete pasync_node;
	}
	cov_retake(as_hold);
}

static void pdu_processor_process_orphaned(const dcerpc_call *pcall)
{
	delete pcall->pprocessor->pop_frag_call(pcall->pkt.call_id);
}

void pdu_processor_rts_echo(char *pbuff)
{
	int flags;
	dcerpc_ncacn_packet pkt(g_bigendian);
	
	pkt.pkt_type = DCERPC_PKT_RTS;
	pkt.frag_length = 20;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	pkt.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(pkt.payload.get());
	rts->flags = RTS_FLAG_ECHO;
	rts->commands.clear();
	if (g_bigendian)
		flags = NDR_FLAG_BIGENDIAN;
	else
		flags = 0;
	NDR_PUSH ndr;
	ndr.init(pbuff, 20, flags);
	pdu_ndr_push_ncacnpkt(&ndr, &pkt);
}

BOOL dcerpc_call::rts_ping() try
{
	auto pcall = this;
	dcerpc_ncacn_packet dnp(pcall->b_bigendian);

	dnp.call_id = pcall->pkt.call_id;
	dnp.pkt_type = DCERPC_PKT_RTS;
	dnp.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	dnp.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(dnp.payload.get());
	rts->flags = RTS_FLAG_PING;
	rts->commands.clear();

	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
	    &dnp, nullptr)) {
		delete pblob_node;
		return FALSE;
	}

	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2379: ENOMEM");
	return false;
}

static BOOL pdu_processor_retrieve_conn_b1(const dcerpc_call *pcall,
    char *conn_cookie, size_t conn_ck_size, char *chan_cookie,
    size_t chan_ck_size, uint32_t *plife_time, time_duration *pclient_keepalive,
    char *associationgroupid, size_t gid_size)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 6 ||
	    prts->commands[1].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[1].command.cookie.to_str(conn_cookie, conn_ck_size);
	if (prts->commands[2].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[2].command.cookie.to_str(chan_cookie, chan_ck_size);
	if (prts->commands[3].command_type != RTS_CMD_CHANNEL_LIFETIME)
		return FALSE;
	*plife_time = prts->commands[3].command.channellifetime;
	if (prts->commands[4].command_type != RTS_CMD_CLIENT_KEEPALIVE)
		return FALSE;
	*pclient_keepalive = std::chrono::milliseconds(prts->commands[4].command.clientkeepalive);
	if (prts->commands[5].command_type != RTS_CMD_ASSOCIATION_GROUP_ID)
		return FALSE;
	prts->commands[5].command.associationgroupid.to_str(associationgroupid, gid_size);
	return TRUE;
}

static BOOL pdu_processor_retrieve_conn_a1(const dcerpc_call *pcall,
    char *conn_cookie, size_t conn_ck_size, char *chan_cookie,
    size_t chan_ck_size, uint32_t *pwindow_size)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 4 ||
	    prts->commands[1].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[1].command.cookie.to_str(conn_cookie, conn_ck_size);
	if (prts->commands[2].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[2].command.cookie.to_str(chan_cookie, chan_ck_size);
	if (prts->commands[3].command_type != RTS_CMD_RECEIVE_WINDOW_SIZE)
		return FALSE;
	*pwindow_size = prts->commands[3].command.receivewindowsize;
	
	return TRUE;
}

static BOOL pdu_processor_retrieve_inr2_a1(const dcerpc_call *pcall,
    char *conn_cookie, size_t conn_ck_size, char *pred_cookie,
    size_t pred_ck_size, char *succ_cookie, size_t succ_ck_size)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 4 ||
	    prts->commands[0].command_type != RTS_CMD_VERSION ||
	    prts->commands[1].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[1].command.cookie.to_str(conn_cookie, conn_ck_size);
	if (prts->commands[2].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[2].command.cookie.to_str(pred_cookie, pred_ck_size);
	if (prts->commands[3].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[3].command.cookie.to_str(succ_cookie, succ_ck_size);
	return TRUE;
}

static BOOL pdu_processor_retrieve_inr2_a5(const dcerpc_call *pcall,
    char *succ_cookie, size_t succ_ck_size)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 1 ||
	    prts->commands[0].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[0].command.cookie.to_str(succ_cookie, succ_ck_size);
	return TRUE;
}

static BOOL pdu_processor_retrieve_outr2_a7(const dcerpc_call *pcall,
    char *succ_cookie, size_t succ_ck_size)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 3 ||
	    prts->commands[0].command_type != RTS_CMD_DESTINATION ||
	    prts->commands[1].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[1].command.cookie.to_str(succ_cookie, succ_ck_size);
	if (prts->commands[2].command_type != RTS_CMD_VERSION)
		return FALSE;
	return TRUE;
}

static BOOL pdu_processor_retrieve_outr2_a3(const dcerpc_call *pcall,
    char *conn_cookie, size_t conn_ck_size, char *pred_cookie,
    size_t pred_ck_size, char *succ_cookie, size_t succ_ck_size,
    uint32_t *pwindow_size)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 5 ||
	    prts->commands[0].command_type != RTS_CMD_VERSION ||
	    prts->commands[1].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[1].command.cookie.to_str(conn_cookie, conn_ck_size);
	if (prts->commands[2].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[2].command.cookie.to_str(pred_cookie, pred_ck_size);
	if (prts->commands[3].command_type != RTS_CMD_COOKIE)
		return FALSE;
	prts->commands[3].command.cookie.to_str(succ_cookie, succ_ck_size);
	if (prts->commands[4].command_type != RTS_CMD_RECEIVE_WINDOW_SIZE)
		return FALSE;
	*pwindow_size = prts->commands[4].command.receivewindowsize;
	
	return TRUE;
}

static BOOL pdu_processor_retrieve_outr2_c1(const dcerpc_call *pcall)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 1)
		return FALSE;
	if (prts->commands[0].command_type != RTS_CMD_EMPTY &&
	    prts->commands[0].command_type != RTS_CMD_PADDING)
		return FALSE;
	return TRUE;
	
}

static BOOL pdu_processor_retrieve_keep_alive(const dcerpc_call *pcall,
    time_duration *pkeep_alive)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 1 ||
	    prts->commands[0].command_type != RTS_CMD_CLIENT_KEEPALIVE)
		return FALSE;
	*pkeep_alive = std::chrono::milliseconds(prts->commands[0].command.clientkeepalive);
	return TRUE;
}

static BOOL pdu_processor_retrieve_flowcontrolack_withdestination(const dcerpc_call *pcall)
{
	if (pcall->pkt.pkt_type != DCERPC_PKT_RTS)
		return FALSE;
	auto prts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (prts->num() != 2)
		return FALSE;
	if (prts->commands[0].command_type != RTS_CMD_DESTINATION ||
	    prts->commands[1].command_type != RTS_CMD_FLOW_CONTROL_ACK)
		return FALSE;
	return TRUE;
}

static BOOL pdu_processor_rts_conn_a3(dcerpc_call *pcall) try
{
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	pkt.call_id = pcall->pkt.call_id;
	pkt.pkt_type = DCERPC_PKT_RTS;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	pkt.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(pkt.payload.get());
	rts->flags = RTS_FLAG_NONE;
	try {
		rts->commands.resize(1);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	rts->commands[0].command_type = RTS_CMD_CONNECTION_TIMEOUT;
	rts->commands[0].command.connectiontimeout =
		http_parser_get_param(HTTP_SESSION_TIMEOUT) * 1000;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
		&pkt, NULL)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2378: ENOMEM");
	return false;
}

BOOL dcerpc_call::rts_conn_c2(uint32_t in_window_size) try
{
	auto pcall = this;
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet dnp(pcall->b_bigendian);
	dnp.call_id = pcall->pkt.call_id;
	dnp.pkt_type = DCERPC_PKT_RTS;
	dnp.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	dnp.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(dnp.payload.get());
	rts->flags = RTS_FLAG_NONE;
	try {
		rts->commands.resize(3);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	rts->commands[0].command_type = RTS_CMD_VERSION;
	rts->commands[0].command.version = 1;
	rts->commands[1].command_type = RTS_CMD_RECEIVE_WINDOW_SIZE;
	rts->commands[1].command.receivewindowsize = in_window_size;
	rts->commands[2].command_type = RTS_CMD_CONNECTION_TIMEOUT;
	rts->commands[2].command.connectiontimeout =
		http_parser_get_param(HTTP_SESSION_TIMEOUT) * 1000;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
	    &dnp, nullptr)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2377: ENOMEM");
	return false;
}

static BOOL pdu_processor_rts_inr2_a4(dcerpc_call *pcall) try
{
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	pkt.auth_length = 0;
	pkt.call_id = pcall->pkt.call_id;
	pkt.pkt_type = DCERPC_PKT_RTS;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	pkt.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(pkt.payload.get());
	rts->flags = RTS_FLAG_NONE;
	try {
		rts->commands.resize(1);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	
	rts->commands[0].command_type = RTS_CMD_DESTINATION;
	rts->commands[0].command.destination = FD_CLIENT;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
		&pkt, NULL)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2376: ENOMEM");
	return false;
}

BOOL dcerpc_call::rts_outr2_a2() try
{
	auto pcall = this;
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet dnp(pcall->b_bigendian);
	dnp.call_id = pcall->pkt.call_id;
	dnp.pkt_type = DCERPC_PKT_RTS;
	dnp.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	dnp.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(dnp.payload.get());
	rts->flags = RTS_FLAG_RECYCLE_CHANNEL;
	try {
		rts->commands.resize(1);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	
	rts->commands[0].command_type = RTS_CMD_DESTINATION;
	rts->commands[0].command.destination = FD_CLIENT;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
	    &dnp, nullptr)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2375: ENOMEM");
	return false;
}

BOOL dcerpc_call::rts_outr2_a6() try
{
	auto pcall = this;
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet dnp(pcall->b_bigendian);
	dnp.call_id = pcall->pkt.call_id;
	dnp.pkt_type = DCERPC_PKT_RTS;
	dnp.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	dnp.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(dnp.payload.get());
	rts->flags = RTS_FLAG_NONE;
	try {
		rts->commands.resize(2);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	
	rts->commands[0].command_type = RTS_CMD_DESTINATION;
	rts->commands[0].command.destination = FD_CLIENT;
	
	rts->commands[1].command_type = RTS_CMD_ANCE;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
	    &dnp, nullptr)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2374: ENOMEM");
	return false;
}

BOOL dcerpc_call::rts_outr2_b3() try
{
	auto pcall = this;
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet dnp(pcall->b_bigendian);
	dnp.call_id = pcall->pkt.call_id;
	dnp.pkt_type = DCERPC_PKT_RTS;
	dnp.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	dnp.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(dnp.payload.get());
	rts->flags = RTS_FLAG_EOF;
	try {
		rts->commands.resize(1);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	
	rts->commands[0].command_type = RTS_CMD_ANCE;
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
	    &dnp, nullptr)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2373: ENOMEM");
	return false;
}

BOOL pdu_processor_rts_flowcontrolack_withdestination(dcerpc_call *pcall,
    uint32_t bytes_received, uint32_t available_window,
    const char *channel_cookie) try
{
	auto pblob_node = new BLOB_NODE();
	pblob_node->node.pdata = pblob_node;
	pblob_node->b_rts = TRUE;

	dcerpc_ncacn_packet pkt(pcall->b_bigendian);
	pkt.pkt_type = DCERPC_PKT_RTS;
	pkt.pfc_flags = DCERPC_PFC_FLAG_FIRST | DCERPC_PFC_FLAG_LAST;
	pkt.payload = std::make_unique<dcerpc_rts>();
	auto rts = static_cast<dcerpc_rts *>(pkt.payload.get());
	rts->flags = RTS_FLAG_OTHER_CMD;
	try {
		rts->commands.resize(2);
	} catch (const std::bad_alloc &) {
		delete pblob_node;
		return FALSE;
	}
	
	rts->commands[0].command_type = RTS_CMD_DESTINATION;
	rts->commands[0].command.destination = FD_CLIENT;
	
	rts->commands[1].command_type = RTS_CMD_FLOW_CONTROL_ACK;
	auto &fc = rts->commands[1].command.flowcontrolack;
	fc.bytes_received = bytes_received;
	fc.available_window = available_window;
	if (!fc.channel_cookie.from_str(channel_cookie)) {
		delete pblob_node;
		return FALSE;
	}
	if (!pdu_processor_ncacn_push_with_auth(&pblob_node->blob,
		&pkt, NULL)) {
		delete pblob_node;
		return FALSE;
	}
	double_list_append_as_tail(&pcall->reply_list, &pblob_node->node);
	
	return TRUE;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2372: ENOMEM");
	return false;
}

int pdu_processor_rts_input(const char *pbuff, uint16_t length,
	dcerpc_call **ppcall)
{
	NDR_PULL ndr;
	uint32_t flags;
	BOOL b_bigendian;
	
	/* only rts pdu can be processed by this function */
	if (pbuff[DCERPC_PTYPE_OFFSET] != DCERPC_PKT_RTS)
		return PDU_PROCESSOR_FORWARD;
	flags = 0;
	if (!(pbuff[DCERPC_DREP_OFFSET] & DCERPC_DREP_LE)) {
		flags |= NDR_FLAG_BIGENDIAN;
		b_bigendian = TRUE;
	} else {
		b_bigendian = FALSE;
	}
	if (pbuff[DCERPC_PFC_OFFSET] & DCERPC_PFC_FLAG_OBJECT_UUID)
		flags |= NDR_FLAG_OBJECT_PRESENT;
	auto pcontext = http_parser_get_context();
	if (pcontext == nullptr)
		return PDU_PROCESSOR_ERROR;
	auto &ctx = *pcontext;
	ndr.init(pbuff, length, flags);
	dcerpc_call *pcall;
	try {
		pcall = new dcerpc_call();
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-2371: ENOMEM");
		return PDU_PROCESSOR_ERROR;
	}
	pcall->b_bigendian = b_bigendian;
	if (pdu_ndr_pull_ncacnpkt(&ndr, &pcall->pkt) != pack_result::ok) {
		delete pcall;
		return PDU_PROCESSOR_ERROR;
	}
	
	auto rts = static_cast<const dcerpc_rts *>(pcall->pkt.payload.get());
	if (pcontext->channel_type == hchannel_type::out) {
		auto pchannel_out = ctx.chan_out();
		if (length == 76) {
			if (pchannel_out->channel_stat != hchannel_stat::openstart) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags != RTS_FLAG_NONE) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (!pdu_processor_retrieve_conn_a1(pcall,
			    pchannel_out->connection_cookie, std::size(pchannel_out->connection_cookie),
			    pchannel_out->channel_cookie, std::size(pchannel_out->channel_cookie),
			    &pchannel_out->window_size)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			pchannel_out->available_window = pchannel_out->window_size;
			if (!pcontext->try_create_vconnection()) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (!pdu_processor_rts_conn_a3(pcall)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			*ppcall = pcall;
			return PDU_PROCESSOR_OUTPUT;
		} else if (length == 96) {
			if (pchannel_out->channel_stat != hchannel_stat::openstart) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags != RTS_FLAG_RECYCLE_CHANNEL) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			
			/* process outr2/a3 rts pdu and do recycling */
			char channel_cookie[GUIDSTR_SIZE];
			if (!pdu_processor_retrieve_outr2_a3(pcall,
			    pchannel_out->connection_cookie, std::size(pchannel_out->connection_cookie),
			    channel_cookie, std::size(channel_cookie),
			    pchannel_out->channel_cookie, std::size(pchannel_out->channel_cookie),
			    &pchannel_out->window_size)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			pchannel_out->available_window = pchannel_out->window_size;
			delete pcall;
			if (!pcontext->recycle_outchannel(channel_cookie))
				return PDU_PROCESSOR_ERROR;
			pchannel_out->channel_stat = hchannel_stat::recycling;
			return PDU_PROCESSOR_INPUT;
		} else if (length == 24) {
			if (pchannel_out->channel_stat != hchannel_stat::recycling) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags != RTS_FLAG_PING) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (!pdu_processor_retrieve_outr2_c1(pcall)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			*ppcall = pcall;
			return PDU_PROCESSOR_OUTPUT;
		}
	} else if (pcontext->channel_type == hchannel_type::in) {
		auto pchannel_in = ctx.chan_in();
		if (length == 104) {
			if (pchannel_in->channel_stat != hchannel_stat::openstart) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags != RTS_FLAG_NONE) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			
			/* process conn/b1 rts pdu and do connection to out channel */ 
			if (!pdu_processor_retrieve_conn_b1(pcall,
			    pchannel_in->connection_cookie, std::size(pchannel_in->connection_cookie),
			    pchannel_in->channel_cookie, std::size(pchannel_in->channel_cookie),
			    &pchannel_in->life_time, &pchannel_in->client_keepalive,
			    pchannel_in->assoc_group_id, std::size(pchannel_in->assoc_group_id))) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			delete pcall;
			/* notify out channel to send conn/c2 to client */
			if (!pcontext->try_create_vconnection())
				return PDU_PROCESSOR_ERROR;
			pchannel_in->channel_stat = hchannel_stat::opened;
			return PDU_PROCESSOR_INPUT;
		} else if (length == 88) {
			if (pchannel_in->channel_stat != hchannel_stat::openstart) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags != RTS_FLAG_RECYCLE_CHANNEL) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			
			/* process inr2/a1 rts pdu and do recycling */
			char channel_cookie[GUIDSTR_SIZE];
			if (!pdu_processor_retrieve_inr2_a1(pcall,
			    pchannel_in->connection_cookie, std::size(pchannel_in->connection_cookie),
			    channel_cookie, std::size(channel_cookie),
			    pchannel_in->channel_cookie, std::size(pchannel_in->channel_cookie))) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (!pcontext->recycle_inchannel(channel_cookie)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			pchannel_in->channel_stat = hchannel_stat::opened;
			pdu_processor_rts_inr2_a4(pcall);
			*ppcall = pcall;
			return PDU_PROCESSOR_OUTPUT;
		} else if (length == 28) {
			/*
			if (pchannel_in->channel_stat != hchannel_stat::opened) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			*/
			if (rts->flags != RTS_FLAG_OTHER_CMD) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}

			time_duration keep_alive;
			if (!pdu_processor_retrieve_keep_alive(pcall, &keep_alive)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			/* MS-RPCH 2.2.3.5.6 */
			using namespace std::chrono_literals;
			if (keep_alive == 0ms)
				keep_alive = 300000ms;
			else if (keep_alive < 60000ms)
				keep_alive = 60000ms;
			pchannel_in->client_keepalive = keep_alive;
			pcontext->set_keep_alive(keep_alive);
			delete pcall;
			return PDU_PROCESSOR_INPUT;
		} else if (length == 40) {
			if (pchannel_in->channel_stat != hchannel_stat::opened) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags != RTS_FLAG_NONE) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			
			char channel_cookie[GUIDSTR_SIZE];
			if (!pdu_processor_retrieve_inr2_a5(pcall,
			    channel_cookie, std::size(channel_cookie))) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			delete pcall;
			if (pcontext->activate_inrecycling(channel_cookie))
				return PDU_PROCESSOR_TERMINATE;
			return PDU_PROCESSOR_INPUT;
		} else if (length == 56) {
			if (pchannel_in->channel_stat != hchannel_stat::opened) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			if (rts->flags == RTS_FLAG_OTHER_CMD) {
				if (!pdu_processor_retrieve_flowcontrolack_withdestination(pcall)) {
					delete pcall;
					return PDU_PROCESSOR_ERROR;
				}
				pcontext->set_outchannel_flowcontrol(
					rts->commands[1].command.flowcontrolack.bytes_received,
					rts->commands[1].command.flowcontrolack.available_window);
				delete pcall;
				return PDU_PROCESSOR_INPUT;
			} else if (rts->flags == RTS_FLAG_OUT_CHANNEL) {
				char channel_cookie[GUIDSTR_SIZE];
				if (!pdu_processor_retrieve_outr2_a7(pcall,
				    channel_cookie, std::size(channel_cookie))) {
					delete pcall;
					return PDU_PROCESSOR_ERROR;
				}
				delete pcall;
				pcontext->activate_outrecycling(channel_cookie);
				return PDU_PROCESSOR_INPUT;
			} else {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
		} else if (length == 20) {
			if (rts->flags == RTS_FLAG_PING && rts->num() == 0) {
				delete pcall;
				return PDU_PROCESSOR_INPUT;
			}
		}
	}
	
	mlog(LV_DEBUG, "pdu_processor: unknown pdu in RTS process procedure");
	delete pcall;
	return PDU_PROCESSOR_ERROR;
}

int pdu_processor::input(const char *pbuff, uint16_t length,
    dcerpc_call **ppcall) try
{
	auto pprocessor = this;
	NDR_PULL ndr;
	uint32_t flags;
	BOOL b_bigendian;
	DATA_BLOB tmp_blob;
	dcerpc_call *pcallx;
	uint32_t alloc_size;
	
	flags = 0;
	*ppcall = NULL;
	if (!(pbuff[DCERPC_DREP_OFFSET] & DCERPC_DREP_LE)) {
		flags |= NDR_FLAG_BIGENDIAN;
		b_bigendian = TRUE;
	} else {
		b_bigendian = FALSE;
	}
	if (pbuff[DCERPC_PFC_OFFSET] & DCERPC_PFC_FLAG_OBJECT_UUID)
		flags |= NDR_FLAG_OBJECT_PRESENT;
	ndr.init(pbuff, length, flags);
	dcerpc_call *pcall;
	try {
		pcall = new dcerpc_call();
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-2370: ENOMEM");
		return PDU_PROCESSOR_ERROR;
	}
	pcall->pprocessor = pprocessor;
	pcall->b_bigendian = b_bigendian;
	if (pdu_ndr_pull_ncacnpkt(&ndr, &pcall->pkt) != pack_result::ok) {
		delete pcall;
		return PDU_PROCESSOR_ERROR;
	}
	if (pcall->pkt.frag_length != length) {
		delete pcall;
		return PDU_PROCESSOR_ERROR;
	}
	
	/* we only allow fragmented requests, no other packet types */
	if ((!(pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_FIRST) ||
	    !(pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_LAST)) &&
	    pcall->pkt.pkt_type != DCERPC_PKT_REQUEST) {
		if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
			delete pcall;
			return PDU_PROCESSOR_ERROR;
		}
		*ppcall = pcall;
		return PDU_PROCESSOR_OUTPUT;
	}
	
	if (DCERPC_PKT_REQUEST == pcall->pkt.pkt_type) {
		auto prequest = static_cast<dcerpc_request *>(pcall->pkt.payload.get());
		tmp_blob.pc = const_cast<char *>(pbuff);
		tmp_blob.cb = length;
		if (!pdu_processor_auth_request(pcall, &tmp_blob)) {
			if (!pdu_processor_fault(pcall, DCERPC_FAULT_ACCESS_DENIED)) {
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			*ppcall = pcall;
			return PDU_PROCESSOR_OUTPUT;
		}

		if (pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_FIRST) {
			if (!(pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_LAST)) {
				alloc_size = prequest->alloc_hint;
				if (alloc_size < prequest->stub_and_verifier.size())
					alloc_size = prequest->stub_and_verifier.size() * 8;
				if (alloc_size > g_max_request_mem) {
					if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
						delete pcall;
						return PDU_PROCESSOR_ERROR;
					}
					*ppcall = pcall;
					return PDU_PROCESSOR_OUTPUT;
				}
				alloc_size = std::min<size_t>(gx_capacity(alloc_size, 16 * 1024),
				             g_max_request_mem);
				try {
					prequest->stub_and_verifier.reserve(alloc_size);
				} catch (const std::bad_alloc &) {
					if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
						delete pcall;
						return PDU_PROCESSOR_ERROR;
					}
					*ppcall = pcall;
					return PDU_PROCESSOR_OUTPUT;
				}
				pcall->alloc_size = alloc_size;
			}
		} else {
			/* x = previously existing frame */
			pcallx = pprocessor->pop_frag_call(pcall->pkt.call_id);
			if (NULL == pcallx) {
				if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
					delete pcall;
					return PDU_PROCESSOR_ERROR;
				}
				*ppcall = pcall;
				return PDU_PROCESSOR_OUTPUT;
			}
			
			if (pcallx->pkt.pkt_type != pcall->pkt.pkt_type) {
				delete pcallx;
				if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
					delete pcall;
					return PDU_PROCESSOR_ERROR;
				}
				
				*ppcall = pcall;
				return PDU_PROCESSOR_OUTPUT;
			}
			
			auto prequestx = static_cast<dcerpc_request *>(pcallx->pkt.payload.get());
			alloc_size = prequestx->stub_and_verifier.size() +
			             prequest->stub_and_verifier.size();
			if (prequestx->alloc_hint > alloc_size) {
				alloc_size = prequestx->alloc_hint;
			}
			
			if (pcallx->alloc_size < alloc_size) {
				if (alloc_size > g_max_request_mem) {
					delete pcallx;
					if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
						delete pcall;
						return PDU_PROCESSOR_ERROR;
					}
					*ppcall = pcall;
					return PDU_PROCESSOR_OUTPUT;
				}	
				alloc_size = std::min<size_t>(gx_capacity(alloc_size, 16 * 1024),
				             g_max_request_mem);
				try {
					prequestx->stub_and_verifier.reserve(alloc_size);
				} catch (const std::bad_alloc &) {
					delete pcallx;
					if (!pdu_processor_fault(pcall, DCERPC_FAULT_OTHER)) {
						delete pcall;
						return PDU_PROCESSOR_ERROR;
					}
					*ppcall = pcall;
					return PDU_PROCESSOR_OUTPUT;
				}
				pcallx->alloc_size = alloc_size;
			}
				
			/* Merge current fragment into existing */
			prequestx->stub_and_verifier += prequest->stub_and_verifier;
			pcallx->pkt.pfc_flags |= pcall->pkt.pfc_flags&DCERPC_PFC_FLAG_LAST;
			delete pcall;
			pcall = pcallx;
		}
		

		/* this may not be the last pdu in the chain - if its isn't then
		just put it on the fragmented_list and wait for the rest */
		if (!(pcall->pkt.pfc_flags & DCERPC_PFC_FLAG_LAST)) {
			if (double_list_get_nodes_num(&pprocessor->fragmented_list) >
				MAX_FRAGMENTED_CALLS) {
				mlog(LV_DEBUG, "pdu_processor: maximum fragments number of call reached");
				delete pcall;
				return PDU_PROCESSOR_ERROR;
			}
			
			double_list_append_as_tail(&pprocessor->fragmented_list,
				&pcall->node);
			*ppcall = pcall;
			return PDU_PROCESSOR_INPUT;
		}
	}

	pduproc_result result = PDU_PROCESSOR_ERROR;
	auto pkt_type = pcall->pkt.pkt_type;
	switch (pkt_type) {
	case DCERPC_PKT_BIND:
		result = pdu_processor_process_bind(pcall) ? PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
		break;
	case DCERPC_PKT_AUTH3:
		result = pdu_processor_process_auth3(pcall) ? PDU_PROCESSOR_INPUT : PDU_PROCESSOR_ERROR;
		if (result == PDU_PROCESSOR_INPUT)
			delete pcall;
		break;
	case DCERPC_PKT_ALTER:
		result = pdu_processor_process_alter(pcall) ? PDU_PROCESSOR_OUTPUT : PDU_PROCESSOR_ERROR;
		break;
	case DCERPC_PKT_REQUEST: {
		result = pdu_processor_process_request(pcall);
		break;
	}
	case DCERPC_PKT_CO_CANCEL:
		pdu_processor_process_cancel(pcall);
		delete pcall;
		result = PDU_PROCESSOR_INPUT;
		break;
	case DCERPC_PKT_ORPHANED:
		pdu_processor_process_orphaned(pcall);
		delete pcall;
		result = PDU_PROCESSOR_INPUT;
		break;
	default:
		mlog(LV_DEBUG, "pdu_processor: invalid ncancn packet type in process procedure");
		break;
	}

	if (g_msrpc_debug >= 1 || result == PDU_PROCESSOR_ERROR)
		mlog(LV_DEBUG, "rpc_input(%s) = %u", pkttype_to_name(pkt_type), result);
	
	if (result == PDU_PROCESSOR_ERROR)
		delete pcall;
	else if (result == PDU_PROCESSOR_OUTPUT)
		*ppcall = pcall;
	return result;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-2058: ENOMEM");
	return PDU_PROCESSOR_ERROR;
}

static dcerpc_endpoint* pdu_processor_register_endpoint(const char *host,
    uint16_t tcp_port) try
{
	auto ei = ct_find_if(g_endpoint_list, endpoint_eq(host, tcp_port));
	if (ei != g_endpoint_list.end())
		return &*ei;
	auto &ep = g_endpoint_list.emplace_back();
	auto pendpoint = &ep;
	gx_strlcpy(pendpoint->host, host, std::size(pendpoint->host));
	pendpoint->tcp_port = tcp_port;
	pendpoint->last_group_id = 0;
	return pendpoint;
} catch (const std::bad_alloc &) {
	mlog(LV_ERR, "E-1575: ENOMEM");
	return nullptr;
}

static bool pdu_processor_register_interface(dcerpc_endpoint &ep,
    const dcerpc_interface &intf)
{
	auto pendpoint  = &ep;
	auto pinterface = &intf;
	if (NULL == pinterface->ndr_pull) {
		mlog(LV_ERR, "pdu_processor: ndr_pull of interface %s cannot be NULL",
			pinterface->name);
		return FALSE;
	}
	if (NULL == pinterface->dispatch) {
		mlog(LV_ERR, "pdu_processor: dispatch of interface %s cannot be NULL",
			pinterface->name);
		return FALSE;
	}
	if (NULL == pinterface->ndr_push) {
		mlog(LV_ERR, "pdu_processor: ndr_push of interface %s cannot be NULL",
			pinterface->name);
		return FALSE;
	}
	auto &lst = pendpoint->interface_list;
	if (std::any_of(lst.cbegin(), lst.cend(),
	    interface_eq(pinterface->uuid, pinterface->version))) {
		mlog(LV_ERR, "pdu_processor: interface already exists under "
		       "endpoint [%s]:%hu", pendpoint->host, pendpoint->tcp_port);
		return FALSE;
	}
	try {
		lst.emplace_back(*pinterface);
	} catch (const std::bad_alloc &) {
		mlog(LV_ERR, "E-1576: ENOMEM");
		return false;
	}
	return TRUE;
}

static constexpr struct dlfuncs pdu_funcs = {
	/* .get_config_path = */ []() STATIC_IN_CXX23 {
		auto r = g_config_file->get_value("config_file_path");
		return r != nullptr ? r : PKGSYSCONFDIR;
	},
	/* .get_data_path = */ []() STATIC_IN_CXX23 {
		auto r = g_config_file->get_value("data_file_path");
		return r != nullptr ? r : PKGDATADIR "/http:" PKGDATADIR;
	},
	/* .get_context_num = */ []() STATIC_IN_CXX23 { return g_connection_num; },
	/* .get_host_ID = */ []() STATIC_IN_CXX23 { return g_config_file->get_value("host_id"); },
	/* .ndr_stack_alloc = */ pdu_processor_ndr_stack_alloc,
	/* .rpc_new_stack = */ pdu_processor_rpc_new_stack,
	/* .rpc_free_stack = */ pdu_processor_rpc_free_stack,

	/* PROC_ */ {
	pdu_processor_register_endpoint,
	pdu_processor_register_interface,
	pdu_processor_get_binding_handle,
	pdu_processor_get_rpc_info,
	/* .rpc_is_bigendian = */ []() STATIC_IN_CXX23 -> bool {
		auto c = pdu_processor_get_call();
		return c != nullptr ? c->b_bigendian : g_bigendian;
	},
	pdu_processor_apply_async_id,
	pdu_processor_activate_async_id,
	pdu_processor_cancel_async_id,
	pdu_processor_rpc_build_environment,
	pdu_processor_async_reply,
	},
};

PROC_PLUGIN::~PROC_PLUGIN()
{
	PLUGIN_MAIN func;
	auto pplugin = this;
	
	if (pplugin->init_state == generic_module::state::init_done) {
		func = (PLUGIN_MAIN)pplugin->lib_main;
		if (func != nullptr)
			func(PLUGIN_FREE, pdu_funcs);
	}
}

/* this function can also be invoked from hpm_plugins,
	you should first set context TLS before call this
	function, if you don't do that, you will get nothing
*/
static DCERPC_INFO pdu_processor_get_rpc_info()
{
	DCERPC_INFO info;
	dcerpc_call *pcall;
	http_context *pcontext;
	
	pcall = pdu_processor_get_call();
	pcontext = http_parser_get_context();
	if (NULL != pcontext) {
		info.client_addr = pcontext->connection.client_addr;
		info.client_port = pcontext->connection.client_port;
		info.server_addr = pcontext->connection.server_addr;
		info.server_port = pcontext->connection.server_port;
		info.ep_host = pcontext->host;
		info.ep_port = pcontext->port;
		info.username = pcontext->username;
		info.maildir = pcontext->maildir;
		info.lang = pcontext->lang;
	}
	if (NULL != pcall) {
		info.is_login = pcall->pauth_ctx != nullptr ? pcall->pauth_ctx->is_login : false;
		if (NULL != pcall->pcontext) {
			info.stat_flags = pcall->pcontext->stat_flags;
		}
	} else {
		info.is_login = pcontext != nullptr && *pcontext->username != '\0' ? TRUE : false;
		info.stat_flags = 0;
	}
	return info;
}

static uint64_t pdu_processor_get_binding_handle()
{
	uint64_t handle;
	dcerpc_call *pcall;
	
	pcall = pdu_processor_get_call();
	if (NULL != pcall) {
		handle = pcall->pcontext->assoc_group_id;
		handle <<= 32;
		handle |= pcall->pcontext->context_id;
		return handle;
	}
	return 0;
}

/*
 *	load the hook plugin
 *	@param
 *		path [in]					plugin name
 *	@return
 *		PLUGIN_LOAD_OK				OK
 *		PLUGIN_ALREADY_LOADED		plugin is already loaded
 *		PLUGIN_FAIL_OPEN			fail to open share library
 *		PLUGIN_NO_MAIN				cannot find main entry
 *		PLUGIN_FAIL_ALLOCNODE		fail to allocate node for plugin
 *		PLUGIN_FAIL_EXECUTEMAIN		main entry in plugin returns FALSE
 */
static int pdu_processor_load_library(const generic_module &mod)
{
	PROC_PLUGIN plug;

	plug.lib_main = mod.lib_main;
	plug.file_name = std::move(mod.file_name);
	g_plugin_list.emplace_back(std::move(plug));
	g_cur_plugin = &g_plugin_list.back();
	
	/* append the pendpoint node into endpoint list */
    /* invoke the plugin's main function with the parameter of PLUGIN_INIT */
	g_cur_plugin->init_state = generic_module::state::init_start;
	if (!g_cur_plugin->lib_main(PLUGIN_INIT, pdu_funcs)) {
		mlog(LV_ERR, "pdu_processor: error executing the plugin's init "
			"function in %s", g_cur_plugin->file_name);
		g_plugin_list.pop_back();
		g_cur_plugin = NULL;
		return PLUGIN_FAIL_EXECUTEMAIN;
	}
	g_cur_plugin->init_state = generic_module::state::init_done;
	g_cur_plugin = NULL;
	return PLUGIN_LOAD_OK;
}

void pdu_processor_trigger(enum plugin_op ev)
{
	for (auto &p : g_plugin_list) {
		g_cur_plugin = &p;
		p.lib_main(ev, pdu_funcs);
	}
	g_cur_plugin = nullptr;
}
