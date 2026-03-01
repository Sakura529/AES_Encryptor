/**
 * @file file_processor.h
 * @brief File processing interface for encryption and decryption
 */

#ifndef FILE_PROCESSOR_H
#define FILE_PROCESSOR_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * File Processor Context
 * ============================================================================ */

typedef struct FileProcessor_Context* FileProcessor_Handle;

/* ============================================================================
 * Configuration
 * ============================================================================ */

typedef struct {
    char        password[256];          // User password
    bool        deleteOriginal;         // Delete original files after processing
    bool        overwriteExisting;      // Overwrite existing output files
    uint32_t    kdfIterations;          // PBKDF2 iterations (0 = default)
    uint32_t    threads;                // Reserved for future parallel file processing
    ProgressCallback callback;          // Progress callback function
    void*       userData;               // User data for callback
} FileProcessor_Config;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

FileProcessor_Handle FileProcessor_Init(const FileProcessor_Config* config);
void FileProcessor_Cleanup(FileProcessor_Handle handle);

/* ============================================================================
 * Single File Operations
 * ============================================================================ */

ErrorCode FileProcessor_EncryptFile(FileProcessor_Handle handle,
                                    const char* inputPath,
                                    const char* outputPath);

ErrorCode FileProcessor_DecryptFile(FileProcessor_Handle handle,
                                    const char* inputPath,
                                    const char* outputPath);

/* ============================================================================
 * Directory Operations
 * ============================================================================ */

int FileProcessor_EncryptDirectory(FileProcessor_Handle handle,
                                   const char* dirPath,
                                   bool recursive);

int FileProcessor_DecryptDirectory(FileProcessor_Handle handle,
                                   const char* dirPath,
                                   bool recursive);

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

bool FileProcessor_IsEncryptedFile(const char* filePath);

ErrorCode FileProcessor_GetEncryptOutputPath(const char* inputPath,
                                             char* outputPath,
                                             size_t outputPathSize);

ErrorCode FileProcessor_GetDecryptOutputPath(const char* inputPath,
                                             char* outputPath,
                                             size_t outputPathSize);

int FileProcessor_GetFilesInDirectory(const char* dirPath,
                                      char files[][MAX_PATH_LEN],
                                      int maxFiles,
                                      bool recursive,
                                      const char* filterExt);

#ifdef __cplusplus
}
#endif

#endif /* FILE_PROCESSOR_H */
