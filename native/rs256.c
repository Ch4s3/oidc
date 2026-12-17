/* The only native OIDC operation. OpenSSL owns RSA parsing and verification. */
#include "march_ffi.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>

int64_t march_oidc_rs256_verify(march_value modulus, march_value input,
                                march_value signature) {
    march_slice n_bytes = march_str_borrow(modulus);
    march_slice message = march_str_borrow(input);
    march_slice sig = march_str_borrow(signature);
    if (n_bytes.len < 256 || n_bytes.len > 512 || n_bytes.ptr[0] == 0 ||
        sig.len != n_bytes.len || message.len == 0 || message.len > 12288) {
        return 0;
    }

    /* Keep a failed verification from leaving errors for later OpenSSL
       operations on the same scheduler thread. */
    int marked = ERR_set_mark();
    int valid = 0;
    BIGNUM *n = BN_bin2bn(n_bytes.ptr, (int)n_bytes.len, NULL);
    BIGNUM *e = BN_new();
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *key_ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *digest = EVP_MD_CTX_new();
    EVP_PKEY_CTX *verify_ctx = NULL;

    if (n && e && builder && key_ctx && digest &&
        BN_num_bits(n) >= 2048 && BN_is_odd(n) &&
        BN_set_word(e, RSA_F4) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) == 1 &&
        (params = OSSL_PARAM_BLD_to_param(builder)) != NULL &&
        EVP_PKEY_fromdata_init(key_ctx) == 1 &&
        EVP_PKEY_fromdata(key_ctx, &key, EVP_PKEY_PUBLIC_KEY, params) == 1 &&
        EVP_DigestVerifyInit(digest, &verify_ctx, EVP_sha256(), NULL, key) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(verify_ctx, RSA_PKCS1_PADDING) == 1) {
        valid = EVP_DigestVerify(digest, sig.ptr, sig.len,
                                 message.ptr, message.len) == 1;
    }

    EVP_MD_CTX_free(digest);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_free(e);
    BN_free(n);
    if (marked) {
        ERR_pop_to_mark();
    } else {
        ERR_clear_error();
    }
    return valid;
}
