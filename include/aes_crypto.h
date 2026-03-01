/**
 * @file aes_crypto.h
 * @brief AES-256-GCM interface using Windows CNG (BCrypt)
 */

#ifndef AES_CRYPTO_H
#define AES_CRYPTO_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * AES Context Handle
 * ============================================================================ */

typedef struct AES_Context* AES_Handle;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

AES_Handle AES_Init(void);
void AES_Cleanup(AES_Handle handle);

/* ============================================================================
 * Key Derivation
 * ============================================================================ */

ErrorCode AES_DeriveKey(AES_Handle handle,
                        const char* password,
                        size_t passwordLen,
                        const uint8_t* salt,
                        uint32_t iterations,
                        uint8_t* key);

/* ============================================================================
 * Encryption/Decryption (AES-256-GCM)
 * ============================================================================ */

size_t AES_GetCiphertextSize(size_t plaintextSize);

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
                      size_t tagLen);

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
                      size_t* plaintextLen);

/* ============================================================================
 * Random Generation
 * ============================================================================ */

ErrorCode AES_GenerateRandom(AES_Handle handle, uint8_t* buffer, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* AES_CRYPTO_H */
