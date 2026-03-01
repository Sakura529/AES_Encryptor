/**
 * @file compress.h
 * @brief Compression interface using XPRESS + fallback
 */

#ifndef COMPRESS_H
#define COMPRESS_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================ 
 * Compression Context
 * ============================================================================ */

typedef struct Compress_Context* Compress_Handle;

/**
 * @brief Create compression context for handle reuse.
 * @return Compression handle or NULL on failure.
 */
Compress_Handle Compress_Create(void);

/**
 * @brief Destroy compression context.
 * @param handle Compression handle.
 */
void Compress_Destroy(Compress_Handle handle);

/* ============================================================================
 * Compression Constants
 * ============================================================================ */

#define LZ77_WINDOW_SIZE        4096        // Deprecated
#define LZ77_MAX_MATCH_LEN      258         // Deprecated
#define LZ77_MIN_MATCH_LEN      3           // Deprecated

/* Compression flags */
#define COMPRESS_FLAG_UNCOMPRESSED  0x8000  // Data is stored uncompressed
#define COMPRESS_FLAG_XPRESS        0x0002  // XPRESS compressed format

/* ============================================================================
 * Compression Functions
 * ============================================================================ */

/**
 * @brief Compress data using XPRESS (or store uncompressed if not beneficial)
 * @param input Input data buffer
 * @param inputLen Length of input data
 * @param output Output buffer for compressed data
 * @param outputLen Input: buffer size, Output: actual compressed length
 * @return ERR_SUCCESS on success, error code otherwise
 */
ErrorCode Compress_Data(const uint8_t* input, size_t inputLen,
                        uint8_t* output, size_t* outputLen);

/**
 * @brief Compress data with a reusable compression handle.
 * @param handle Compression context, can be NULL to fallback to one-shot mode
 * @param input Input data buffer
 * @param inputLen Length of input data
 * @param output Output buffer for compressed data
 * @param outputLen Input: buffer size, Output: actual compressed length
 * @return ERR_SUCCESS on success, error code otherwise
 */
ErrorCode Compress_DataEx(Compress_Handle handle,
                          const uint8_t* input, size_t inputLen,
                          uint8_t* output, size_t* outputLen);

/**
 * @brief Decompress data compressed with Compress_Data
 * @param input Compressed data buffer
 * @param inputLen Length of compressed data
 * @param output Output buffer for decompressed data
 * @param outputLen Input: buffer size, Output: actual decompressed length
 * @return ERR_SUCCESS on success, error code otherwise
 */
ErrorCode Decompress_Data(const uint8_t* input, size_t inputLen,
                          uint8_t* output, size_t* outputLen);

/**
 * @brief Decompress data with a reusable compression handle.
 * @param handle Compression context, can be NULL to fallback to one-shot mode
 * @param input Compressed data buffer
 * @param inputLen Length of compressed data
 * @param output Output buffer for decompressed data
 * @param outputLen Input: buffer size, Output: actual decompressed length
 * @return ERR_SUCCESS on success, error code otherwise
 */
ErrorCode Decompress_DataEx(Compress_Handle handle,
                            const uint8_t* input, size_t inputLen,
                            uint8_t* output, size_t* outputLen);

/**
 * @brief Get maximum possible compressed size for given input size
 * @param inputLen Input data size
 * @return Maximum compressed buffer size needed
 */
size_t Compress_GetMaxCompressedSize(size_t inputLen);

/**
 * @brief Estimate decompressed size from compressed data header
 * @param input Compressed data buffer
 * @param inputLen Length of compressed data
 * @return Estimated decompressed size, or 0 if cannot determine
 */
size_t Compress_GetDecompressedSize(const uint8_t* input, size_t inputLen);

#ifdef __cplusplus
}
#endif

#endif /* COMPRESS_H */
