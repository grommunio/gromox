#pragma once
#include <cstdint>
#include <memory>
#include <string_view>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
#	include <openssl/param_build.h>
#else
#	include <openssl/rsa.h>
#endif
#include <gromox/defs.h>

namespace gromox {

struct GX_EXPORT sslfree {
	STATIC_IN_CXX23 inline void operator()(BIGNUM *x) CONST_BEFORE_CXX23 { BN_free(x); }
	STATIC_IN_CXX23 inline void operator()(EVP_CIPHER_CTX *x) CONST_BEFORE_CXX23 { EVP_CIPHER_CTX_free(x); }
	STATIC_IN_CXX23 inline void operator()(EVP_MD_CTX *x) CONST_BEFORE_CXX23 { EVP_MD_CTX_free(x); }
	STATIC_IN_CXX23 inline void operator()(EVP_PKEY *x) CONST_BEFORE_CXX23 { EVP_PKEY_free(x); }
	STATIC_IN_CXX23 inline void operator()(EVP_PKEY_CTX *x) CONST_BEFORE_CXX23 { EVP_PKEY_CTX_free(x); }
	STATIC_IN_CXX23 inline void operator()(SSL *x) CONST_BEFORE_CXX23 { SSL_free(x); }
	STATIC_IN_CXX23 inline void operator()(SSL_CTX *x) CONST_BEFORE_CXX23 { SSL_CTX_free(x); }
	STATIC_IN_CXX23 inline void operator()(X509 *x) CONST_BEFORE_CXX23 { X509_free(x); }
	STATIC_IN_CXX23 inline void operator()(X509_NAME *x) CONST_BEFORE_CXX23 { X509_NAME_free(x); }
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
	STATIC_IN_CXX23 inline void operator()(OSSL_PARAM *x) CONST_BEFORE_CXX23 { OSSL_PARAM_free(x); }
	STATIC_IN_CXX23 inline void operator()(OSSL_PARAM_BLD *x) CONST_BEFORE_CXX23 { OSSL_PARAM_BLD_free(x); }
#else
	STATIC_IN_CXX23 inline void operator()(RSA *x) CONST_BEFORE_CXX23 { RSA_free(x); }
#endif
};

extern GX_EXPORT int tls_set_min_proto(SSL_CTX *, const char *);
extern GX_EXPORT void tls_set_renego(SSL_CTX *);
extern GX_EXPORT std::string sss_obf_reverse(std::string_view);

}
