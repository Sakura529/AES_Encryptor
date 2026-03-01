/**
 * @file compress.c
 * @brief Compression implementation using XPRESS with adaptive fallback
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif

#include "compress.h"
#include <compressapi.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "cabinet.lib")

/* ============================================================================
 * Internal Structures
 * ============================================================================ */

struct Compress_Context {
    COMPRESSOR_HANDLE hCompressor;
    DECOMPRESSOR_HANDLE hDecompressor;
};

/* ============================================================================
 * Compressed Data Header
 * ============================================================================ */

#pragma pack(push, 1)

typedef struct {
    uint32_t originalSize;      // Original uncompressed size
    uint32_t compressedSize;    // Compressed size (excluding header)
    uint16_t flags;             // Compression flags
    uint16_t reserved;          // Reserved for future use
} CompressHeader;

#pragma pack(pop)

#define COMPRESS_HEADER_SIZE    sizeof(CompressHeader)

/* ============================================================================
 * Internal Helpers
 * ============================================================================ */

static ErrorCode Xpress_CompressWithHandle(COMPRESSOR_HANDLE hCompressor,
                                           const uint8_t* input,
                                           size_t inputLen,
                                           uint8_t* output,
                                           size_t* outputLen) {
    SIZE_T finalSize = 0;

    if (!Compress(hCompressor,
                  input,
                  inputLen,
                  output,
                  *outputLen,
                  &finalSize)) {
        DWORD err = GetLastError();
        if (err == ERROR_INSUFFICIENT_BUFFER) {
            return ERR_BUFFER_TOO_SMALL;
        }
        return ERR_COMPRESSION_FAILED;
    }

    *outputLen = finalSize;
    return ERR_SUCCESS;
}

static ErrorCode Xpress_DecompressWithHandle(DECOMPRESSOR_HANDLE hDecompressor,
                                             const uint8_t* input,
                                             size_t inputLen,
                                             uint8_t* output,
                                             size_t* outputLen) {
    SIZE_T finalSize = 0;

    if (!Decompress(hDecompressor,
                    input,
                    inputLen,
                    output,
                    *outputLen,
                    &finalSize)) {
        DWORD err = GetLastError();
        if (err == ERROR_INSUFFICIENT_BUFFER) {
            return ERR_BUFFER_TOO_SMALL;
        }
        return ERR_DECOMPRESSION_FAILED;
    }

    *outputLen = finalSize;
    return ERR_SUCCESS;
}

static ErrorCode Xpress_CompressInternal(Compress_Handle handle,
                                         const uint8_t* input,
                                         size_t inputLen,
                                         uint8_t* output,
                                         size_t* outputLen) {
    if (handle && handle->hCompressor) {
        return Xpress_CompressWithHandle(handle->hCompressor, input, inputLen, output, outputLen);
    }

    COMPRESSOR_HANDLE hCompressor = NULL;
    ErrorCode result;

    if (!CreateCompressor(COMPRESS_ALGORITHM_XPRESS, NULL, &hCompressor)) {
        return ERR_COMPRESSION_FAILED;
    }

    result = Xpress_CompressWithHandle(hCompressor, input, inputLen, output, outputLen);
    CloseCompressor(hCompressor);
    return result;
}

static ErrorCode Xpress_DecompressInternal(Compress_Handle handle,
                                           const uint8_t* input,
                                           size_t inputLen,
                                           uint8_t* output,
                                           size_t* outputLen) {
    if (handle && handle->hDecompressor) {
        return Xpress_DecompressWithHandle(handle->hDecompressor, input, inputLen, output, outputLen);
    }

    DECOMPRESSOR_HANDLE hDecompressor = NULL;
    ErrorCode result;

    if (!CreateDecompressor(COMPRESS_ALGORITHM_XPRESS, NULL, &hDecompressor)) {
        return ERR_DECOMPRESSION_FAILED;
    }

    result = Xpress_DecompressWithHandle(hDecompressor, input, inputLen, output, outputLen);
    CloseDecompressor(hDecompressor);
    return result;
}

/* ============================================================================
 * Context Lifecycle
 * ============================================================================ */

Compress_Handle Compress_Create(void) {
    struct Compress_Context* ctx = (struct Compress_Context*)calloc(1, sizeof(struct Compress_Context));
    if (!ctx) {
        return NULL;
    }

    if (!CreateCompressor(COMPRESS_ALGORITHM_XPRESS, NULL, &ctx->hCompressor)) {
        free(ctx);
        return NULL;
    }

    if (!CreateDecompressor(COMPRESS_ALGORITHM_XPRESS, NULL, &ctx->hDecompressor)) {
        CloseCompressor(ctx->hCompressor);
        free(ctx);
        return NULL;
    }

    return ctx;
}

void Compress_Destroy(Compress_Handle handle) {
    if (!handle) {
        return;
    }

    if (handle->hCompressor) {
        CloseCompressor(handle->hCompressor);
    }
    if (handle->hDecompressor) {
        CloseDecompressor(handle->hDecompressor);
    }

    SecureZeroMemory(handle, sizeof(*handle));
    free(handle);
}

/* ============================================================================
 * Public Compression Interface
 * ============================================================================ */

size_t Compress_GetMaxCompressedSize(size_t inputLen) {
    // Ensure uncompressed path always fits.
    if (inputLen > ((size_t)-1 - COMPRESS_HEADER_SIZE)) {
        return 0;
    }
    return inputLen + COMPRESS_HEADER_SIZE;
}

size_t Compress_GetDecompressedSize(const uint8_t* input, size_t inputLen) {
    if (!input || inputLen < COMPRESS_HEADER_SIZE) {
        return 0;
    }

    const CompressHeader* header = (const CompressHeader*)input;
    return header->originalSize;
}

ErrorCode Compress_DataEx(Compress_Handle handle,
                          const uint8_t* input, size_t inputLen,
                          uint8_t* output, size_t* outputLen) {
    if (!input || !output || !outputLen) {
        return ERR_INVALID_PARAM;
    }

    if (*outputLen < COMPRESS_HEADER_SIZE) {
        return ERR_BUFFER_TOO_SMALL;
    }
    if (inputLen > 0xFFFFFFFFu) {
        return ERR_INVALID_PARAM;
    }

    CompressHeader* header = (CompressHeader*)output;

    if (inputLen == 0) {
        header->originalSize = 0;
        header->compressedSize = 0;
        header->flags = COMPRESS_FLAG_UNCOMPRESSED;
        header->reserved = 0;
        *outputLen = COMPRESS_HEADER_SIZE;
        return ERR_SUCCESS;
    }

    if (inputLen > ((size_t)-1 - COMPRESS_HEADER_SIZE)) {
        return ERR_BUFFER_TOO_SMALL;
    }

    size_t uncompressedTotal = inputLen + COMPRESS_HEADER_SIZE;
    if (*outputLen < uncompressedTotal) {
        return ERR_BUFFER_TOO_SMALL;
    }

    size_t payloadCapacity = *outputLen - COMPRESS_HEADER_SIZE;
    size_t compressedSize = payloadCapacity;

    ErrorCode xpressResult = Xpress_CompressInternal(handle,
                                                     input,
                                                     inputLen,
                                                     output + COMPRESS_HEADER_SIZE,
                                                     &compressedSize);

    // Use compressed payload only when it is strictly smaller than raw input.
    if (xpressResult == ERR_SUCCESS && compressedSize < inputLen) {
        header->originalSize = (uint32_t)inputLen;
        header->compressedSize = (uint32_t)compressedSize;
        header->flags = COMPRESS_FLAG_XPRESS;
        header->reserved = 0;
        *outputLen = compressedSize + COMPRESS_HEADER_SIZE;
        return ERR_SUCCESS;
    }

    memcpy(output + COMPRESS_HEADER_SIZE, input, inputLen);
    header->originalSize = (uint32_t)inputLen;
    header->compressedSize = (uint32_t)inputLen;
    header->flags = COMPRESS_FLAG_UNCOMPRESSED;
    header->reserved = 0;
    *outputLen = uncompressedTotal;

    return ERR_SUCCESS;
}

ErrorCode Compress_Data(const uint8_t* input, size_t inputLen,
                        uint8_t* output, size_t* outputLen) {
    return Compress_DataEx(NULL, input, inputLen, output, outputLen);
}

ErrorCode Decompress_DataEx(Compress_Handle handle,
                            const uint8_t* input, size_t inputLen,
                            uint8_t* output, size_t* outputLen) {
    if (!input || !output || !outputLen) {
        return ERR_INVALID_PARAM;
    }

    if (inputLen < COMPRESS_HEADER_SIZE) {
        return ERR_INVALID_FORMAT;
    }

    const CompressHeader* header = (const CompressHeader*)input;
    size_t originalSize = header->originalSize;

    if (header->reserved != 0) {
        return ERR_INVALID_FORMAT;
    }

    if (*outputLen < originalSize) {
        return ERR_BUFFER_TOO_SMALL;
    }

    if (header->flags == COMPRESS_FLAG_UNCOMPRESSED) {
        if (header->compressedSize != originalSize ||
            inputLen != COMPRESS_HEADER_SIZE + originalSize) {
            return ERR_INVALID_FORMAT;
        }

        memcpy(output, input + COMPRESS_HEADER_SIZE, originalSize);
        *outputLen = originalSize;
        return ERR_SUCCESS;
    }

    if (header->flags == COMPRESS_FLAG_XPRESS) {
        if (inputLen != COMPRESS_HEADER_SIZE + header->compressedSize) {
            return ERR_INVALID_FORMAT;
        }

        size_t decodedLen = *outputLen;
        ErrorCode result = Xpress_DecompressInternal(handle,
                                                     input + COMPRESS_HEADER_SIZE,
                                                     header->compressedSize,
                                                     output,
                                                     &decodedLen);
        if (result != ERR_SUCCESS) {
            return result;
        }

        if (decodedLen != originalSize) {
            return ERR_INVALID_FORMAT;
        }

        *outputLen = decodedLen;
        return ERR_SUCCESS;
    }

    return ERR_INVALID_FORMAT;
}

ErrorCode Decompress_Data(const uint8_t* input, size_t inputLen,
                          uint8_t* output, size_t* outputLen) {
    return Decompress_DataEx(NULL, input, inputLen, output, outputLen);
}
