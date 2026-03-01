/**
 * @file file_processor.c
 * @brief File processing implementation with authenticated chunked streaming (V4)
 */

#include "file_processor.h"
#include "aes_crypto.h"
#include "compress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <limits.h>

/* ============================================================================
 * Internal Structures
 * ============================================================================ */

struct FileProcessor_Context {
    AES_Handle              aesHandle;
    FileProcessor_Config    config;
};

#define MIN_KDF_ITERATIONS_ALLOWED   10000u
#define MAX_KDF_ITERATIONS_ALLOWED   5000000u

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint16_t algorithmId;
    uint16_t kdfId;
    uint16_t formatFlags;
    uint16_t reserved0;
    uint32_t kdfIterations;
    uint32_t chunkSize;
    uint32_t originalSizeLow;
    uint32_t encryptedSizeLow;
    uint64_t totalOriginalSize;
    uint32_t chunkCount;
    uint32_t extReserved;
    uint8_t salt[SALT_SIZE];
    uint8_t noncePrefix[8];
    uint8_t headerNonce[AES_GCM_NONCE_SIZE];
} HeaderAAD;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint16_t algorithmId;
    uint16_t kdfId;
    uint16_t formatFlags;
    uint16_t reserved0;
    uint32_t kdfIterations;
    uint32_t chunkSize;
    uint32_t chunkIndex;
    uint32_t originalSize;
    uint32_t compressedSize;
    uint32_t ciphertextSize;
} ChunkAAD;
#pragma pack(pop)

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

const char* GetErrorString(ErrorCode code) {
    switch (code) {
        case ERR_SUCCESS:               return "Success";
        case ERR_INVALID_PARAM:         return "Invalid parameter";
        case ERR_MEMORY_ALLOC:          return "Memory allocation failed";
        case ERR_FILE_OPEN:             return "Failed to open file";
        case ERR_FILE_READ:             return "Failed to read file";
        case ERR_FILE_WRITE:            return "Failed to write file";
        case ERR_FILE_NOT_FOUND:        return "File not found";
        case ERR_FILE_EXISTS:           return "File already exists";
        case ERR_INVALID_FORMAT:        return "Invalid file format";
        case ERR_INVALID_PASSWORD:      return "Invalid password or auth tag";
        case ERR_ENCRYPTION_FAILED:     return "Encryption failed";
        case ERR_DECRYPTION_FAILED:     return "Decryption failed";
        case ERR_COMPRESSION_FAILED:    return "Compression failed";
        case ERR_DECOMPRESSION_FAILED:  return "Decompression failed";
        case ERR_CRYPTO_API:            return "Crypto API error";
        case ERR_BUFFER_TOO_SMALL:      return "Buffer too small";
        case ERR_OPERATION_CANCELLED:   return "Operation cancelled";
        case ERR_AUTH_FAILED:           return "Authentication failed";
        case ERR_UNSUPPORTED_VERSION:   return "Unsupported file version";
        case ERR_COMPRESS_FAILED_DETAIL:return "Compression failed (detail)";
        default:                        return "Unknown error";
    }
}

static ErrorCode BuildUniqueTempPath(const char* outputPath, char* tempPath, size_t tempPathSize) {
    if (!outputPath || !tempPath || tempPathSize == 0) {
        return ERR_INVALID_PARAM;
    }

    size_t len = strlen(outputPath);
    if (len + 24 >= tempPathSize) {
        return ERR_BUFFER_TOO_SMALL;
    }

    DWORD pid = GetCurrentProcessId();
    DWORD tick = GetTickCount();

    for (unsigned int i = 0; i < 128; i++) {
        if (sprintf_s(tempPath, tempPathSize,
                      "%s.tmp.%08X%02X",
                      outputPath,
                      (unsigned int)(pid ^ tick),
                      i) <= 0) {
            return ERR_BUFFER_TOO_SMALL;
        }

        DWORD attr = GetFileAttributesA(tempPath);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            return ERR_SUCCESS;
        }
    }

    return ERR_FILE_EXISTS;
}

static ErrorCode CommitTempFile(const char* tempPath,
                                const char* outputPath,
                                bool overwriteExisting) {
    DWORD flags = MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH;
    if (overwriteExisting) {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }

    if (MoveFileExA(tempPath, outputPath, flags)) {
        return ERR_SUCCESS;
    }

    if (!overwriteExisting && GetLastError() == ERROR_ALREADY_EXISTS) {
        return ERR_FILE_EXISTS;
    }

    return ERR_FILE_WRITE;
}

static void BuildChunkNonce(const uint8_t* noncePrefix,
                            uint32_t chunkIndex,
                            uint8_t* nonceOut) {
    memcpy(nonceOut, noncePrefix, 8);
    nonceOut[8] = (uint8_t)((chunkIndex >> 24) & 0xFF);
    nonceOut[9] = (uint8_t)((chunkIndex >> 16) & 0xFF);
    nonceOut[10] = (uint8_t)((chunkIndex >> 8) & 0xFF);
    nonceOut[11] = (uint8_t)(chunkIndex & 0xFF);
}

static void BuildHeaderAADData(const FileHeader* header,
                               const ChunkedExtension* ext,
                               HeaderAAD* aad) {
    memset(aad, 0, sizeof(*aad));
    aad->magic = header->magic;
    aad->version = header->version;
    aad->flags = header->flags;
    aad->algorithmId = header->algorithmId;
    aad->kdfId = header->kdfId;
    aad->formatFlags = header->formatFlags;
    aad->reserved0 = header->reserved0;
    aad->kdfIterations = header->kdfIterations;
    aad->chunkSize = header->chunkSize;
    aad->originalSizeLow = header->originalSizeLow;
    aad->encryptedSizeLow = header->encryptedSizeLow;
    aad->totalOriginalSize = ext->totalOriginalSize;
    aad->chunkCount = ext->chunkCount;
    aad->extReserved = ext->reserved;
    memcpy(aad->salt, header->salt, SALT_SIZE);
    memcpy(aad->noncePrefix, header->noncePrefix, sizeof(header->noncePrefix));
    memcpy(aad->headerNonce, header->headerNonce, AES_GCM_NONCE_SIZE);
}

static void BuildChunkAADData(const FileHeader* header,
                              uint32_t chunkIndex,
                              const ChunkHeader* chunkHeader,
                              ChunkAAD* aad) {
    memset(aad, 0, sizeof(*aad));
    aad->magic = header->magic;
    aad->version = header->version;
    aad->flags = header->flags;
    aad->algorithmId = header->algorithmId;
    aad->kdfId = header->kdfId;
    aad->formatFlags = header->formatFlags;
    aad->reserved0 = header->reserved0;
    aad->kdfIterations = header->kdfIterations;
    aad->chunkSize = header->chunkSize;
    aad->chunkIndex = chunkIndex;
    aad->originalSize = chunkHeader->originalSize;
    aad->compressedSize = chunkHeader->compressedSize;
    aad->ciphertextSize = chunkHeader->ciphertextSize;
}

static ErrorCode ComputeHeaderTag(AES_Handle aesHandle,
                                  const uint8_t* key,
                                  const FileHeader* header,
                                  const ChunkedExtension* ext,
                                  uint8_t* outTag) {
    HeaderAAD aad;
    BuildHeaderAADData(header, ext, &aad);

    uint8_t dummyOutput = 0;
    size_t dummyOutputLen = 0;

    return AES_Encrypt(aesHandle,
                       NULL,
                       0,
                       key,
                       header->headerNonce,
                       AES_GCM_NONCE_SIZE,
                       (const uint8_t*)&aad,
                       sizeof(aad),
                       &dummyOutput,
                       &dummyOutputLen,
                       outTag,
                       AES_GCM_TAG_SIZE);
}

static ErrorCode VerifyHeaderTag(AES_Handle aesHandle,
                                 const uint8_t* key,
                                 const FileHeader* header,
                                 const ChunkedExtension* ext) {
    HeaderAAD aad;
    BuildHeaderAADData(header, ext, &aad);

    uint8_t dummyPlain = 0;
    size_t dummyPlainLen = 0;

    ErrorCode result = AES_Decrypt(aesHandle,
                                   NULL,
                                   0,
                                   key,
                                   header->headerNonce,
                                   AES_GCM_NONCE_SIZE,
                                   (const uint8_t*)&aad,
                                   sizeof(aad),
                                   header->headerTag,
                                   AES_GCM_TAG_SIZE,
                                   &dummyPlain,
                                   &dummyPlainLen);

    if (result == ERR_INVALID_PASSWORD) {
        return ERR_AUTH_FAILED;
    }

    return result;
}

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

FileProcessor_Handle FileProcessor_Init(const FileProcessor_Config* config) {
    if (!config) {
        return NULL;
    }

    struct FileProcessor_Context* ctx = (struct FileProcessor_Context*)calloc(1, sizeof(struct FileProcessor_Context));
    if (!ctx) {
        return NULL;
    }

    ctx->aesHandle = AES_Init();
    if (!ctx->aesHandle) {
        free(ctx);
        return NULL;
    }

    memcpy(&ctx->config, config, sizeof(FileProcessor_Config));
    if (ctx->config.kdfIterations == 0) {
        ctx->config.kdfIterations = DEFAULT_KDF_ITERATIONS;
    }

    return ctx;
}

void FileProcessor_Cleanup(FileProcessor_Handle handle) {
    if (handle) {
        if (handle->aesHandle) {
            AES_Cleanup(handle->aesHandle);
        }
        SecureZeroMemory(&handle->config.password, sizeof(handle->config.password));
        free(handle);
    }
}

/* ============================================================================
 * Path Utilities
 * ============================================================================ */

ErrorCode FileProcessor_GetEncryptOutputPath(const char* inputPath,
                                             char* outputPath,
                                             size_t outputPathSize) {
    if (!inputPath || !outputPath || outputPathSize == 0) {
        return ERR_INVALID_PARAM;
    }

    size_t len = strlen(inputPath);
    if (len + 4 >= outputPathSize) {
        return ERR_BUFFER_TOO_SMALL;
    }

    strcpy_s(outputPath, outputPathSize, inputPath);
    strcat_s(outputPath, outputPathSize, ".aes");

    return ERR_SUCCESS;
}

ErrorCode FileProcessor_GetDecryptOutputPath(const char* inputPath,
                                             char* outputPath,
                                             size_t outputPathSize) {
    if (!inputPath || !outputPath || outputPathSize == 0) {
        return ERR_INVALID_PARAM;
    }

    size_t len = strlen(inputPath);

    if (len < 4 || _stricmp(inputPath + len - 4, ".aes") != 0) {
        return ERR_INVALID_FORMAT;
    }

    if (len - 4 >= outputPathSize) {
        return ERR_BUFFER_TOO_SMALL;
    }

    strncpy_s(outputPath, outputPathSize, inputPath, len - 4);
    outputPath[len - 4] = '\0';

    return ERR_SUCCESS;
}

bool FileProcessor_IsEncryptedFile(const char* filePath) {
    if (!filePath) {
        return false;
    }

    FILE* f = NULL;
    fopen_s(&f, filePath, "rb");
    if (!f) {
        return false;
    }

    FileHeader header;
    size_t read = fread(&header, 1, sizeof(FileHeader), f);
    fclose(f);

    if (read != sizeof(FileHeader)) {
        return false;
    }

    return (header.magic == FILE_MAGIC && header.version == FILE_VERSION_V4);
}

/* ============================================================================
 * Chunked File Encryption (Streaming)
 * ============================================================================ */

static ErrorCode EncryptFileChunked(FileProcessor_Handle handle,
                                    FILE* inputFile,
                                    FILE* outputFile,
                                    uint64_t fileSize,
                                    const uint8_t* key,
                                    const uint8_t* salt,
                                    const char* inputPath) {
    ErrorCode result = ERR_SUCCESS;

    if (fileSize > ((uint64_t)UINT32_MAX * (uint64_t)CHUNK_SIZE)) {
        return ERR_INVALID_PARAM;
    }

    uint32_t chunkCount = (uint32_t)((fileSize + CHUNK_SIZE - 1) / CHUNK_SIZE);
    if (chunkCount == 0) {
        chunkCount = 1;
    }

    const size_t maxCompressedSize = Compress_GetMaxCompressedSize(CHUNK_SIZE);
    uint8_t* chunkBuffer = (uint8_t*)malloc(CHUNK_SIZE);
    uint8_t* compressBuffer = (uint8_t*)malloc(maxCompressedSize);
    uint8_t* encryptBuffer = (uint8_t*)malloc(maxCompressedSize);
    Compress_Handle compressHandle = Compress_Create();

    if (!chunkBuffer || !compressBuffer || !encryptBuffer) {
        SAFE_FREE(chunkBuffer);
        SAFE_FREE(compressBuffer);
        SAFE_FREE(encryptBuffer);
        Compress_Destroy(compressHandle);
        return ERR_MEMORY_ALLOC;
    }

    FileHeader header;
    memset(&header, 0, sizeof(header));
    header.magic = FILE_MAGIC;
    header.version = FILE_VERSION_V4;
    header.flags = FILE_FLAG_CHUNKED;
    header.algorithmId = ALG_AES_256_GCM;
    header.kdfId = KDF_PBKDF2_SHA256;
    header.formatFlags = (uint16_t)(FILE_FORMAT_FLAG_HEADER_AUTH |
                                    FILE_FORMAT_FLAG_NONCE_COUNTER |
                                    FILE_FORMAT_FLAG_ADAPTIVE_COMPRESS);
    header.reserved0 = 0;
    header.kdfIterations = handle->config.kdfIterations;
    header.chunkSize = CHUNK_SIZE;
    header.originalSizeLow = (uint32_t)(fileSize & 0xFFFFFFFFu);
    header.encryptedSizeLow = 0;
    memcpy(header.salt, salt, SALT_SIZE);

    result = AES_GenerateRandom(handle->aesHandle, header.noncePrefix, sizeof(header.noncePrefix));
    if (result != ERR_SUCCESS) {
        goto cleanup;
    }

    result = AES_GenerateRandom(handle->aesHandle, header.headerNonce, AES_GCM_NONCE_SIZE);
    if (result != ERR_SUCCESS) {
        goto cleanup;
    }

    memset(header.headerTag, 0, sizeof(header.headerTag));

    if (fwrite(&header, 1, sizeof(header), outputFile) != sizeof(header)) {
        result = ERR_FILE_WRITE;
        goto cleanup;
    }

    ChunkedExtension ext;
    ext.totalOriginalSize = fileSize;
    ext.chunkCount = chunkCount;
    ext.reserved = 0;

    if (fwrite(&ext, 1, sizeof(ext), outputFile) != sizeof(ext)) {
        result = ERR_FILE_WRITE;
        goto cleanup;
    }

    uint64_t totalEncryptedSize = 0;
    uint64_t bytesProcessed = 0;

    for (uint32_t i = 0; i < chunkCount; i++) {
        size_t bytesToRead = CHUNK_SIZE;
        if (fileSize >= bytesProcessed && bytesToRead > (size_t)(fileSize - bytesProcessed)) {
            bytesToRead = (size_t)(fileSize - bytesProcessed);
        }

        size_t bytesRead = 0;
        if (bytesToRead > 0) {
            bytesRead = fread(chunkBuffer, 1, bytesToRead, inputFile);
            if (bytesRead != bytesToRead) {
                result = ERR_FILE_READ;
                break;
            }
        }

        size_t compressedSize = maxCompressedSize;
        result = Compress_DataEx(compressHandle,
                                 chunkBuffer,
                                 bytesRead,
                                 compressBuffer,
                                 &compressedSize);
        if (result != ERR_SUCCESS) {
            result = ERR_COMPRESS_FAILED_DETAIL;
            break;
        }

        ChunkHeader chunkHeader;
        memset(&chunkHeader, 0, sizeof(chunkHeader));
        chunkHeader.originalSize = (uint32_t)bytesRead;
        chunkHeader.compressedSize = (uint32_t)compressedSize;
        chunkHeader.ciphertextSize = (uint32_t)compressedSize;

        uint8_t chunkNonce[AES_GCM_NONCE_SIZE];
        BuildChunkNonce(header.noncePrefix, i, chunkNonce);

        ChunkAAD aad;
        BuildChunkAADData(&header, i, &chunkHeader, &aad);

        size_t ciphertextSize = chunkHeader.ciphertextSize;
        result = AES_Encrypt(handle->aesHandle,
                             compressBuffer,
                             compressedSize,
                             key,
                             chunkNonce,
                             AES_GCM_NONCE_SIZE,
                             (const uint8_t*)&aad,
                             sizeof(aad),
                             encryptBuffer,
                             &ciphertextSize,
                             chunkHeader.tag,
                             AES_GCM_TAG_SIZE);
        if (result != ERR_SUCCESS) {
            break;
        }

        if (ciphertextSize != chunkHeader.ciphertextSize) {
            result = ERR_ENCRYPTION_FAILED;
            break;
        }

        if (fwrite(&chunkHeader, 1, sizeof(chunkHeader), outputFile) != sizeof(chunkHeader)) {
            result = ERR_FILE_WRITE;
            break;
        }

        if (ciphertextSize > 0 &&
            fwrite(encryptBuffer, 1, ciphertextSize, outputFile) != ciphertextSize) {
            result = ERR_FILE_WRITE;
            break;
        }

        totalEncryptedSize += sizeof(ChunkHeader) + ciphertextSize;
        bytesProcessed += bytesRead;

        if (handle->config.callback) {
            int percent = 90;
            if (fileSize > 0) {
                percent = 20 + (int)((bytesProcessed * 70) / fileSize);
            }
            handle->config.callback(inputPath, percent, handle->config.userData);
        }
    }

    if (result == ERR_SUCCESS) {
        header.encryptedSizeLow = (uint32_t)(totalEncryptedSize & 0xFFFFFFFFu);

        result = ComputeHeaderTag(handle->aesHandle,
                                  key,
                                  &header,
                                  &ext,
                                  header.headerTag);
        if (result == ERR_SUCCESS) {
            if (_fseeki64(outputFile, 0, SEEK_SET) != 0 ||
                fwrite(&header, 1, sizeof(header), outputFile) != sizeof(header)) {
                result = ERR_FILE_WRITE;
            }
        }
    }

cleanup:
    SAFE_FREE(chunkBuffer);
    SAFE_FREE(compressBuffer);
    SAFE_FREE(encryptBuffer);
    Compress_Destroy(compressHandle);
    return result;
}

/* ============================================================================
 * Single File Encryption
 * ============================================================================ */

ErrorCode FileProcessor_EncryptFile(FileProcessor_Handle handle,
                                    const char* inputPath,
                                    const char* outputPath) {
    if (!handle || !inputPath) {
        return ERR_INVALID_PARAM;
    }

    ErrorCode result;
    FILE* inputFile = NULL;
    FILE* outputFile = NULL;

    char autoOutputPath[MAX_PATH_LEN];
    if (!outputPath) {
        result = FileProcessor_GetEncryptOutputPath(inputPath, autoOutputPath, sizeof(autoOutputPath));
        if (result != ERR_SUCCESS) {
            return result;
        }
        outputPath = autoOutputPath;
    }

    fopen_s(&inputFile, inputPath, "rb");
    if (!inputFile) {
        return ERR_FILE_OPEN;
    }

    if (_fseeki64(inputFile, 0, SEEK_END) != 0) {
        fclose(inputFile);
        return ERR_FILE_READ;
    }

    __int64 fileSizeSigned = _ftelli64(inputFile);
    if (fileSizeSigned < 0) {
        fclose(inputFile);
        return ERR_FILE_READ;
    }

    if (_fseeki64(inputFile, 0, SEEK_SET) != 0) {
        fclose(inputFile);
        return ERR_FILE_READ;
    }

    uint64_t fileSize = (uint64_t)fileSizeSigned;

    if (handle->config.callback) {
        handle->config.callback(inputPath, 5, handle->config.userData);
    }

    uint8_t salt[SALT_SIZE];
    uint8_t key[AES_KEY_SIZE];

    result = AES_GenerateRandom(handle->aesHandle, salt, SALT_SIZE);
    if (result != ERR_SUCCESS) {
        fclose(inputFile);
        return result;
    }

    if (handle->config.callback) {
        handle->config.callback(inputPath, 10, handle->config.userData);
    }

    result = AES_DeriveKey(handle->aesHandle,
                           handle->config.password,
                           strlen(handle->config.password),
                           salt,
                           handle->config.kdfIterations,
                           key);
    if (result != ERR_SUCCESS) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return result;
    }

    if (handle->config.callback) {
        handle->config.callback(inputPath, 20, handle->config.userData);
    }

    char tempOutputPath[MAX_PATH_LEN];
    result = BuildUniqueTempPath(outputPath, tempOutputPath, sizeof(tempOutputPath));
    if (result != ERR_SUCCESS) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return result;
    }

    fopen_s(&outputFile, tempOutputPath, "wb");
    if (!outputFile) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return ERR_FILE_OPEN;
    }

    result = EncryptFileChunked(handle, inputFile, outputFile, fileSize,
                                key, salt, inputPath);

    fclose(inputFile);
    inputFile = NULL;
    fclose(outputFile);
    outputFile = NULL;
    SecureZeroMemory(key, sizeof(key));

    if (result != ERR_SUCCESS) {
        DeleteFileA(tempOutputPath);
        return result;
    }

    result = CommitTempFile(tempOutputPath,
                            outputPath,
                            handle->config.overwriteExisting);
    if (result != ERR_SUCCESS) {
        DeleteFileA(tempOutputPath);
        return result;
    }

    if (handle->config.callback) {
        handle->config.callback(inputPath, 100, handle->config.userData);
    }

    if (handle->config.deleteOriginal) {
        DeleteFileA(inputPath);
    }

    return ERR_SUCCESS;
}

/* ============================================================================
 * Chunked File Decryption (Streaming)
 * ============================================================================ */

static ErrorCode DecryptFileChunked(FileProcessor_Handle handle,
                                    FILE* inputFile,
                                    FILE* outputFile,
                                    const FileHeader* header,
                                    const ChunkedExtension* ext,
                                    const uint8_t* key,
                                    const char* inputPath) {
    ErrorCode result = ERR_SUCCESS;
    if (ext->chunkCount == 0) {
        return ERR_INVALID_FORMAT;
    }

    const size_t maxCompressedSize = Compress_GetMaxCompressedSize(CHUNK_SIZE);
    uint8_t* encryptBuffer = (uint8_t*)malloc(maxCompressedSize);
    uint8_t* compressBuffer = (uint8_t*)malloc(maxCompressedSize);
    uint8_t* chunkBuffer = (uint8_t*)malloc(CHUNK_SIZE);
    Compress_Handle compressHandle = Compress_Create();

    if (!encryptBuffer || !compressBuffer || !chunkBuffer) {
        SAFE_FREE(encryptBuffer);
        SAFE_FREE(compressBuffer);
        SAFE_FREE(chunkBuffer);
        Compress_Destroy(compressHandle);
        return ERR_MEMORY_ALLOC;
    }

    uint64_t bytesWritten = 0;

    for (uint32_t i = 0; i < ext->chunkCount; i++) {
        ChunkHeader chunkHeader;
        if (fread(&chunkHeader, 1, sizeof(chunkHeader), inputFile) != sizeof(chunkHeader)) {
            result = ERR_FILE_READ;
            break;
        }

        uint64_t remaining = (ext->totalOriginalSize >= bytesWritten) ?
            (ext->totalOriginalSize - bytesWritten) : 0;
        uint32_t expectedOriginalSize = (remaining > CHUNK_SIZE) ? CHUNK_SIZE : (uint32_t)remaining;

        if (chunkHeader.originalSize > CHUNK_SIZE ||
            chunkHeader.compressedSize > maxCompressedSize ||
            chunkHeader.ciphertextSize > maxCompressedSize ||
            chunkHeader.ciphertextSize != chunkHeader.compressedSize ||
            chunkHeader.originalSize != expectedOriginalSize) {
            result = ERR_INVALID_FORMAT;
            break;
        }

        if (chunkHeader.ciphertextSize > 0 &&
            fread(encryptBuffer, 1, chunkHeader.ciphertextSize, inputFile) != chunkHeader.ciphertextSize) {
            result = ERR_FILE_READ;
            break;
        }

        uint8_t chunkNonce[AES_GCM_NONCE_SIZE];
        BuildChunkNonce(header->noncePrefix, i, chunkNonce);

        ChunkAAD aad;
        BuildChunkAADData(header, i, &chunkHeader, &aad);

        size_t decryptedSize = maxCompressedSize;
        result = AES_Decrypt(handle->aesHandle,
                             encryptBuffer,
                             chunkHeader.ciphertextSize,
                             key,
                             chunkNonce,
                             AES_GCM_NONCE_SIZE,
                             (const uint8_t*)&aad,
                             sizeof(aad),
                             chunkHeader.tag,
                             AES_GCM_TAG_SIZE,
                             compressBuffer,
                             &decryptedSize);
        if (result != ERR_SUCCESS) {
            break;
        }

        if (decryptedSize != chunkHeader.compressedSize) {
            result = ERR_INVALID_FORMAT;
            break;
        }

        size_t decompressedSize = chunkHeader.originalSize;
        result = Decompress_DataEx(compressHandle,
                                   compressBuffer,
                                   decryptedSize,
                                   chunkBuffer,
                                   &decompressedSize);
        if (result != ERR_SUCCESS) {
            break;
        }

        if (decompressedSize != chunkHeader.originalSize) {
            result = ERR_INVALID_FORMAT;
            break;
        }

        if (decompressedSize > 0 &&
            fwrite(chunkBuffer, 1, decompressedSize, outputFile) != decompressedSize) {
            result = ERR_FILE_WRITE;
            break;
        }

        bytesWritten += decompressedSize;

        if (handle->config.callback) {
            int percent = 90;
            if (ext->totalOriginalSize > 0) {
                percent = 30 + (int)((bytesWritten * 60) / ext->totalOriginalSize);
            }
            handle->config.callback(inputPath, percent, handle->config.userData);
        }
    }

    if (result == ERR_SUCCESS && bytesWritten != ext->totalOriginalSize) {
        result = ERR_INVALID_FORMAT;
    }

    SAFE_FREE(encryptBuffer);
    SAFE_FREE(compressBuffer);
    SAFE_FREE(chunkBuffer);
    Compress_Destroy(compressHandle);

    return result;
}

/* ============================================================================
 * Single File Decryption
 * ============================================================================ */

ErrorCode FileProcessor_DecryptFile(FileProcessor_Handle handle,
                                    const char* inputPath,
                                    const char* outputPath) {
    if (!handle || !inputPath) {
        return ERR_INVALID_PARAM;
    }

    ErrorCode result;
    FILE* inputFile = NULL;
    FILE* outputFile = NULL;

    char autoOutputPath[MAX_PATH_LEN];
    if (!outputPath) {
        result = FileProcessor_GetDecryptOutputPath(inputPath, autoOutputPath, sizeof(autoOutputPath));
        if (result != ERR_SUCCESS) {
            return result;
        }
        outputPath = autoOutputPath;
    }

    fopen_s(&inputFile, inputPath, "rb");
    if (!inputFile) {
        return ERR_FILE_OPEN;
    }

    FileHeader header;
    if (fread(&header, 1, sizeof(header), inputFile) != sizeof(header)) {
        fclose(inputFile);
        return ERR_FILE_READ;
    }

    if (header.magic != FILE_MAGIC) {
        fclose(inputFile);
        return ERR_INVALID_FORMAT;
    }

    if (header.version != FILE_VERSION_V4 ||
        !(header.flags & FILE_FLAG_CHUNKED) ||
        header.algorithmId != ALG_AES_256_GCM ||
        header.kdfId != KDF_PBKDF2_SHA256 ||
        header.chunkSize != CHUNK_SIZE) {
        fclose(inputFile);
        return ERR_UNSUPPORTED_VERSION;
    }

    const uint16_t requiredFormatFlags = (uint16_t)(FILE_FORMAT_FLAG_HEADER_AUTH |
                                                    FILE_FORMAT_FLAG_NONCE_COUNTER);
    if ((header.formatFlags & requiredFormatFlags) != requiredFormatFlags) {
        fclose(inputFile);
        return ERR_UNSUPPORTED_VERSION;
    }

    if (header.kdfIterations < MIN_KDF_ITERATIONS_ALLOWED ||
        header.kdfIterations > MAX_KDF_ITERATIONS_ALLOWED) {
        fclose(inputFile);
        return ERR_INVALID_FORMAT;
    }

    ChunkedExtension ext;
    if (fread(&ext, 1, sizeof(ext), inputFile) != sizeof(ext)) {
        fclose(inputFile);
        return ERR_FILE_READ;
    }

    if (ext.reserved != 0) {
        fclose(inputFile);
        return ERR_INVALID_FORMAT;
    }

    uint64_t expectedChunkCount = ext.totalOriginalSize / CHUNK_SIZE;
    if ((ext.totalOriginalSize % CHUNK_SIZE) != 0) {
        expectedChunkCount++;
    }
    if (expectedChunkCount == 0) {
        expectedChunkCount = 1;
    }
    if (ext.chunkCount == 0 || (uint64_t)ext.chunkCount != expectedChunkCount) {
        fclose(inputFile);
        return ERR_INVALID_FORMAT;
    }

    if (handle->config.callback) {
        handle->config.callback(inputPath, 10, handle->config.userData);
    }

    uint8_t key[AES_KEY_SIZE];
    result = AES_DeriveKey(handle->aesHandle,
                           handle->config.password,
                           strlen(handle->config.password),
                           header.salt,
                           header.kdfIterations,
                           key);
    if (result != ERR_SUCCESS) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return result;
    }

    result = VerifyHeaderTag(handle->aesHandle, key, &header, &ext);
    if (result != ERR_SUCCESS) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return result;
    }

    if (handle->config.callback) {
        handle->config.callback(inputPath, 30, handle->config.userData);
    }

    char tempOutputPath[MAX_PATH_LEN];
    result = BuildUniqueTempPath(outputPath, tempOutputPath, sizeof(tempOutputPath));
    if (result != ERR_SUCCESS) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return result;
    }

    fopen_s(&outputFile, tempOutputPath, "wb");
    if (!outputFile) {
        fclose(inputFile);
        SecureZeroMemory(key, sizeof(key));
        return ERR_FILE_OPEN;
    }

    result = DecryptFileChunked(handle, inputFile, outputFile, &header, &ext, key, inputPath);

    if (result == ERR_SUCCESS) {
        int tail = fgetc(inputFile);
        if (tail != EOF) {
            result = ERR_INVALID_FORMAT;
        }
    }

    fclose(inputFile);
    inputFile = NULL;
    fclose(outputFile);
    outputFile = NULL;
    SecureZeroMemory(key, sizeof(key));

    if (result != ERR_SUCCESS) {
        DeleteFileA(tempOutputPath);
        return result;
    }

    result = CommitTempFile(tempOutputPath,
                            outputPath,
                            handle->config.overwriteExisting);
    if (result != ERR_SUCCESS) {
        DeleteFileA(tempOutputPath);
        return result;
    }

    if (handle->config.callback) {
        handle->config.callback(inputPath, 100, handle->config.userData);
    }

    if (handle->config.deleteOriginal) {
        DeleteFileA(inputPath);
    }

    return ERR_SUCCESS;
}

/* ============================================================================
 * Directory Operations
 * ============================================================================ */

int FileProcessor_GetFilesInDirectory(const char* dirPath,
                                      char files[][MAX_PATH_LEN],
                                      int maxFiles,
                                      bool recursive,
                                      const char* filterExt) {
    if (!dirPath || !files || maxFiles <= 0) {
        return -1;
    }

    char searchPath[MAX_PATH_LEN];
    sprintf_s(searchPath, sizeof(searchPath), "%s\\*", dirPath);

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(searchPath, &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        return -1;
    }

    int count = 0;

    do {
        if (strcmp(findData.cFileName, ".") == 0 ||
            strcmp(findData.cFileName, "..") == 0) {
            continue;
        }

        char fullPath[MAX_PATH_LEN];
        sprintf_s(fullPath, sizeof(fullPath), "%s\\%s", dirPath, findData.cFileName);

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (recursive && count < maxFiles) {
                if (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    continue;
                }
                int subCount = FileProcessor_GetFilesInDirectory(fullPath,
                                                                 files + count,
                                                                 maxFiles - count,
                                                                 recursive,
                                                                 filterExt);
                if (subCount > 0) {
                    count += subCount;
                }
            }
        } else {
            if (filterExt) {
                char* ext = strrchr(findData.cFileName, '.');
                if (!ext || _stricmp(ext, filterExt) != 0) {
                    continue;
                }
            }

            if (count < maxFiles) {
                strcpy_s(files[count], MAX_PATH_LEN, fullPath);
                count++;
            }
        }
    } while (FindNextFileA(hFind, &findData) && count < maxFiles);

    FindClose(hFind);
    return count;
}

static int ProcessDirectory(FileProcessor_Handle handle,
                            const char* dirPath,
                            bool recursive,
                            bool encryptMode) {
    char searchPath[MAX_PATH_LEN];
    if (sprintf_s(searchPath, sizeof(searchPath), "%s\\*", dirPath) <= 0) {
        return -1;
    }

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(searchPath, &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        return -1;
    }

    int successCount = 0;

    do {
        if (strcmp(findData.cFileName, ".") == 0 ||
            strcmp(findData.cFileName, "..") == 0) {
            continue;
        }

        char fullPath[MAX_PATH_LEN];
        if (sprintf_s(fullPath, sizeof(fullPath), "%s\\%s", dirPath, findData.cFileName) <= 0) {
            continue;
        }

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (recursive) {
                if (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    continue;
                }
                int subCount = ProcessDirectory(handle, fullPath, recursive, encryptMode);
                if (subCount > 0) {
                    successCount += subCount;
                }
            }
            continue;
        }

        char* ext = strrchr(findData.cFileName, '.');
        if (encryptMode) {
            if (ext && _stricmp(ext, ".aes") == 0) {
                continue;
            }
            if (FileProcessor_EncryptFile(handle, fullPath, NULL) == ERR_SUCCESS) {
                successCount++;
            }
        } else {
            if (!ext || _stricmp(ext, ".aes") != 0) {
                continue;
            }
            if (FileProcessor_DecryptFile(handle, fullPath, NULL) == ERR_SUCCESS) {
                successCount++;
            }
        }
    } while (FindNextFileA(hFind, &findData));

    FindClose(hFind);
    return successCount;
}

int FileProcessor_EncryptDirectory(FileProcessor_Handle handle,
                                   const char* dirPath,
                                   bool recursive) {
    if (!handle || !dirPath) {
        return -1;
    }

    return ProcessDirectory(handle, dirPath, recursive, true);
}

int FileProcessor_DecryptDirectory(FileProcessor_Handle handle,
                                   const char* dirPath,
                                   bool recursive) {
    if (!handle || !dirPath) {
        return -1;
    }

    return ProcessDirectory(handle, dirPath, recursive, false);
}
