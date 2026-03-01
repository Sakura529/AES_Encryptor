/**
 * @file common.h
 * @brief Common definitions and data structures for AES-256 encryption tool
 */

#ifndef COMMON_H
#define COMMON_H

#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants
 * ============================================================================ */

#define AES_KEY_SIZE                 32          // AES-256 key size in bytes
#define AES_GCM_NONCE_SIZE           12          // GCM nonce size in bytes
#define AES_GCM_TAG_SIZE             16          // GCM tag size in bytes
#define SALT_SIZE                    16          // PBKDF2 salt size in bytes
#define DEFAULT_KDF_ITERATIONS       100000      // PBKDF2 iteration count (speed profile)

#define FILE_MAGIC                   0x32534541  // "AES2" in little-endian
#define FILE_VERSION_V4              0x0004      // AES-GCM authenticated format version
#define CHUNK_SIZE                   (4 * 1024 * 1024)  // 4MB chunk size

/* File flags */
#define FILE_FLAG_CHUNKED            0x0001      // File uses chunked format

/* Format flags */
#define FILE_FORMAT_FLAG_HEADER_AUTH       0x0001 // Header tag is present
#define FILE_FORMAT_FLAG_NONCE_COUNTER     0x0002 // Nonce is prefix + chunk index
#define FILE_FORMAT_FLAG_ADAPTIVE_COMPRESS 0x0004 // Compressed payload can fallback to raw

/* Algorithms */
#define ALG_AES_256_GCM              0x0001
#define KDF_PBKDF2_SHA256            0x0001

#define MAX_PATH_LEN                 4096        // Maximum file path length
#define MAX_FILES                    10000       // Maximum files in list

/* ============================================================================
 * Error Codes
 * ============================================================================ */

typedef enum {
    ERR_SUCCESS = 0,
    ERR_INVALID_PARAM,
    ERR_MEMORY_ALLOC,
    ERR_FILE_OPEN,
    ERR_FILE_READ,
    ERR_FILE_WRITE,
    ERR_FILE_NOT_FOUND,
    ERR_FILE_EXISTS,
    ERR_INVALID_FORMAT,
    ERR_INVALID_PASSWORD,
    ERR_ENCRYPTION_FAILED,
    ERR_DECRYPTION_FAILED,
    ERR_COMPRESSION_FAILED,
    ERR_DECOMPRESSION_FAILED,
    ERR_CRYPTO_API,
    ERR_BUFFER_TOO_SMALL,
    ERR_OPERATION_CANCELLED,
    ERR_AUTH_FAILED,
    ERR_UNSUPPORTED_VERSION,
    ERR_COMPRESS_FAILED_DETAIL
} ErrorCode;

/* ============================================================================
 * File Header Structure
 * ============================================================================ */

#pragma pack(push, 1)

typedef struct {
    uint32_t magic;                     // Magic number: "AES2"
    uint16_t version;                   // File format version
    uint16_t flags;                     // Format flags
    uint16_t algorithmId;               // Encryption algorithm ID
    uint16_t kdfId;                     // KDF algorithm ID
    uint16_t formatFlags;               // V4 format feature flags
    uint16_t reserved0;                 // Reserved for alignment/future
    uint32_t kdfIterations;             // PBKDF2 iterations
    uint32_t chunkSize;                 // Expected chunk size for parsing
    uint32_t originalSizeLow;           // Low 32-bit of original size
    uint32_t encryptedSizeLow;          // Low 32-bit of encrypted payload size
    uint8_t  salt[SALT_SIZE];           // KDF salt
    uint8_t  noncePrefix[8];            // File-level nonce prefix
    uint8_t  headerNonce[AES_GCM_NONCE_SIZE]; // Header authentication nonce
    uint8_t  headerTag[AES_GCM_TAG_SIZE];     // Header authentication tag
    uint8_t  reserved[4];               // Reserved for future use
} FileHeader;

typedef struct {
    uint64_t totalOriginalSize;         // Full original size
    uint32_t chunkCount;                // Number of chunks
    uint32_t reserved;                  // Reserved
} ChunkedExtension;

typedef struct {
    uint32_t originalSize;              // Original size of this chunk
    uint32_t compressedSize;            // Compressed size of this chunk
    uint32_t ciphertextSize;            // Ciphertext size of this chunk
    uint8_t  tag[AES_GCM_TAG_SIZE];     // Per-chunk GCM tag
} ChunkHeader;

#pragma pack(pop)

/* ============================================================================
 * File Entry (for GUI file list)
 * ============================================================================ */

typedef enum {
    FILE_STATUS_READY,
    FILE_STATUS_PROCESSING,
    FILE_STATUS_SUCCESS,
    FILE_STATUS_ERROR
} FileStatus;

typedef struct {
    char    path[MAX_PATH_LEN];
    FileStatus status;
    ErrorCode lastError;
} FileEntry;

/* ============================================================================
 * Progress Callback
 * ============================================================================ */

typedef void (*ProgressCallback)(const char* filePath, int percent, void* userData);

/* ============================================================================
 * Utility Macros
 * ============================================================================ */

#define MIN(a, b)           ((a) < (b) ? (a) : (b))
#define MAX(a, b)           ((a) > (b) ? (a) : (b))

#define SAFE_FREE(p)        do { if (p) { free(p); (p) = NULL; } } while(0)
#define SAFE_CLOSE(h)       do { if ((h) != INVALID_HANDLE_VALUE) { CloseHandle(h); (h) = INVALID_HANDLE_VALUE; } } while(0)

/* ============================================================================
 * Error String Functions
 * ============================================================================ */

/**
 * @brief Get error message string for error code
 * @param code Error code
 * @return Error message string
 */
const char* GetErrorString(ErrorCode code);

#ifdef __cplusplus
}
#endif

#endif /* COMMON_H */
