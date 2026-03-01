/**
 * @file aes_crypto.c
 * @brief AES-256-GCM implementation using Windows CNG (BCrypt)
 */

#include "aes_crypto.h"
#include <bcrypt.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH ((NTSTATUS)0xC000A002L)
#endif

/* ============================================================================
 * Internal Structures
 * ============================================================================ */

struct AES_Context {
    BCRYPT_ALG_HANDLE hAesAlg;
    BCRYPT_ALG_HANDLE hSha256HmacAlg;
};

/* ============================================================================
 * Internal Helpers
 * ============================================================================ */

static ErrorCode MapBCryptStatus(NTSTATUS status, ErrorCode fallback) {
    if (BCRYPT_SUCCESS(status)) {
        return ERR_SUCCESS;
    }
    if (status == STATUS_AUTH_TAG_MISMATCH) {
        return ERR_AUTH_FAILED;
    }
    return fallback;
}

static ErrorCode CreateAesKey(BCRYPT_ALG_HANDLE hAesAlg,
                              const uint8_t* key,
                              BCRYPT_KEY_HANDLE* hKey,
                              uint8_t** keyObject,
                              DWORD* keyObjectLen) {
    NTSTATUS status;
    DWORD cbResult = 0;

    status = BCryptGetProperty(hAesAlg,
                               BCRYPT_OBJECT_LENGTH,
                               (PUCHAR)keyObjectLen,
                               sizeof(*keyObjectLen),
                               &cbResult,
                               0);
    if (!BCRYPT_SUCCESS(status) || *keyObjectLen == 0) {
        return ERR_CRYPTO_API;
    }

    *keyObject = (uint8_t*)malloc(*keyObjectLen);
    if (!*keyObject) {
        return ERR_MEMORY_ALLOC;
    }

    status = BCryptGenerateSymmetricKey(hAesAlg,
                                        hKey,
                                        *keyObject,
                                        *keyObjectLen,
                                        (PUCHAR)key,
                                        AES_KEY_SIZE,
                                        0);
    if (!BCRYPT_SUCCESS(status)) {
        SecureZeroMemory(*keyObject, *keyObjectLen);
        free(*keyObject);
        *keyObject = NULL;
        return ERR_CRYPTO_API;
    }

    return ERR_SUCCESS;
}

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

AES_Handle AES_Init(void) {
    struct AES_Context* ctx = (struct AES_Context*)calloc(1, sizeof(struct AES_Context));
    if (!ctx) {
        return NULL;
    }

    NTSTATUS status = BCryptOpenAlgorithmProvider(&ctx->hAesAlg,
                                                  BCRYPT_AES_ALGORITHM,
                                                  NULL,
                                                  0);
    if (!BCRYPT_SUCCESS(status)) {
        free(ctx);
        return NULL;
    }

    status = BCryptSetProperty(ctx->hAesAlg,
                               BCRYPT_CHAINING_MODE,
                               (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                               (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
                               0);
    if (!BCRYPT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(ctx->hAesAlg, 0);
        free(ctx);
        return NULL;
    }

    status = BCryptOpenAlgorithmProvider(&ctx->hSha256HmacAlg,
                                         BCRYPT_SHA256_ALGORITHM,
                                         NULL,
                                         BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!BCRYPT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(ctx->hAesAlg, 0);
        free(ctx);
        return NULL;
    }

    return ctx;
}

void AES_Cleanup(AES_Handle handle) {
    if (!handle) {
        return;
    }

    if (handle->hAesAlg) {
        BCryptCloseAlgorithmProvider(handle->hAesAlg, 0);
    }
    if (handle->hSha256HmacAlg) {
        BCryptCloseAlgorithmProvider(handle->hSha256HmacAlg, 0);
    }

    SecureZeroMemory(handle, sizeof(*handle));
    free(handle);
}

/* ============================================================================
 * Key Derivation
 * ============================================================================ */

ErrorCode AES_DeriveKey(AES_Handle handle,
                        const char* password,
                        size_t passwordLen,
                        const uint8_t* salt,
                        uint32_t iterations,
                        uint8_t* key) {
    if (!handle || !password || !salt || !key || passwordLen == 0) {
        return ERR_INVALID_PARAM;
    }

    if (passwordLen > 0xFFFFFFFFu) {
        return ERR_INVALID_PARAM;
    }

    uint32_t iter = iterations == 0 ? DEFAULT_KDF_ITERATIONS : iterations;

    NTSTATUS status = BCryptDeriveKeyPBKDF2(handle->hSha256HmacAlg,
                                            (PUCHAR)password,
                                            (ULONG)passwordLen,
                                            (PUCHAR)salt,
                                            SALT_SIZE,
                                            iter,
                                            key,
                                            AES_KEY_SIZE,
                                            0);

    return MapBCryptStatus(status, ERR_CRYPTO_API);
}

/* ============================================================================
 * Random Generation
 * ============================================================================ */

ErrorCode AES_GenerateRandom(AES_Handle handle, uint8_t* buffer, size_t len) {
    (void)handle;

    if (!buffer || len == 0 || len > 0xFFFFFFFFu) {
        return ERR_INVALID_PARAM;
    }

    NTSTATUS status = BCryptGenRandom(NULL,
                                      buffer,
                                      (ULONG)len,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    return MapBCryptStatus(status, ERR_CRYPTO_API);
}

/* ============================================================================
 * Encryption/Decryption
 * ============================================================================ */

size_t AES_GetCiphertextSize(size_t plaintextSize) {
    return plaintextSize;
}

ErrorCode AES_Encrypt(AES_Handle handle,
                      const uint8_t* plaintext,
                      size_t plaintextLen,
                      const uint8_t* key,
                      const uint8_t* nonce,
                      size_t nonceLen,
                      const uint8_t* aad,
                      size_t aadLen,
                      uint8_t* ciphertext,
                      size_t* ciphertextLen,
                      uint8_t* tag,
                      size_t tagLen) {
    if (!handle || !key || !nonce || !ciphertext || !ciphertextLen || !tag) {
        return ERR_INVALID_PARAM;
    }
    if (nonceLen != AES_GCM_NONCE_SIZE || tagLen != AES_GCM_TAG_SIZE) {
        return ERR_INVALID_PARAM;
    }
    if (plaintextLen > 0 && plaintext == NULL) {
        return ERR_INVALID_PARAM;
    }
    if (*ciphertextLen < plaintextLen || plaintextLen > 0xFFFFFFFFu || aadLen > 0xFFFFFFFFu) {
        return ERR_BUFFER_TOO_SMALL;
    }

    BCRYPT_KEY_HANDLE hKey = NULL;
    uint8_t* keyObject = NULL;
    DWORD keyObjectLen = 0;

    ErrorCode result = CreateAesKey(handle->hAesAlg, key, &hKey, &keyObject, &keyObjectLen);
    if (result != ERR_SUCCESS) {
        return result;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = (PUCHAR)nonce;
    authInfo.cbNonce = (ULONG)nonceLen;
    authInfo.pbAuthData = (PUCHAR)aad;
    authInfo.cbAuthData = (ULONG)aadLen;
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)tagLen;

    ULONG cbResult = 0;
    PUCHAR input = (PUCHAR)(plaintextLen > 0 ? plaintext : (const uint8_t*)"");

    NTSTATUS status = BCryptEncrypt(hKey,
                                    input,
                                    (ULONG)plaintextLen,
                                    &authInfo,
                                    NULL,
                                    0,
                                    ciphertext,
                                    (ULONG)(*ciphertextLen),
                                    &cbResult,
                                    0);

    if (BCRYPT_SUCCESS(status)) {
        *ciphertextLen = cbResult;
    }

    BCryptDestroyKey(hKey);
    SecureZeroMemory(keyObject, keyObjectLen);
    free(keyObject);

    return MapBCryptStatus(status, ERR_ENCRYPTION_FAILED);
}

ErrorCode AES_Decrypt(AES_Handle handle,
                      const uint8_t* ciphertext,
                      size_t ciphertextLen,
                      const uint8_t* key,
                      const uint8_t* nonce,
                      size_t nonceLen,
                      const uint8_t* aad,
                      size_t aadLen,
                      const uint8_t* tag,
                      size_t tagLen,
                      uint8_t* plaintext,
                      size_t* plaintextLen) {
    if (!handle || !key || !nonce || !plaintext || !plaintextLen || !tag) {
        return ERR_INVALID_PARAM;
    }
    if (nonceLen != AES_GCM_NONCE_SIZE || tagLen != AES_GCM_TAG_SIZE) {
        return ERR_INVALID_PARAM;
    }
    if (ciphertextLen > 0 && ciphertext == NULL) {
        return ERR_INVALID_PARAM;
    }
    if (*plaintextLen < ciphertextLen || ciphertextLen > 0xFFFFFFFFu || aadLen > 0xFFFFFFFFu) {
        return ERR_BUFFER_TOO_SMALL;
    }

    BCRYPT_KEY_HANDLE hKey = NULL;
    uint8_t* keyObject = NULL;
    DWORD keyObjectLen = 0;

    ErrorCode result = CreateAesKey(handle->hAesAlg, key, &hKey, &keyObject, &keyObjectLen);
    if (result != ERR_SUCCESS) {
        return result;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = (PUCHAR)nonce;
    authInfo.cbNonce = (ULONG)nonceLen;
    authInfo.pbAuthData = (PUCHAR)aad;
    authInfo.cbAuthData = (ULONG)aadLen;
    authInfo.pbTag = (PUCHAR)tag;
    authInfo.cbTag = (ULONG)tagLen;

    ULONG cbResult = 0;
    PUCHAR input = (PUCHAR)(ciphertextLen > 0 ? ciphertext : (const uint8_t*)"");

    NTSTATUS status = BCryptDecrypt(hKey,
                                    input,
                                    (ULONG)ciphertextLen,
                                    &authInfo,
                                    NULL,
                                    0,
                                    plaintext,
                                    (ULONG)(*plaintextLen),
                                    &cbResult,
                                    0);

    if (BCRYPT_SUCCESS(status)) {
        *plaintextLen = cbResult;
    }

    BCryptDestroyKey(hKey);
    SecureZeroMemory(keyObject, keyObjectLen);
    free(keyObject);

    if (status == STATUS_AUTH_TAG_MISMATCH) {
        return ERR_INVALID_PASSWORD;
    }

    return MapBCryptStatus(status, ERR_DECRYPTION_FAILED);
}
