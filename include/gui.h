/**
 * @file gui.h
 * @brief GUI interface using Win32 API
 */

#ifndef GUI_H
#define GUI_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * GUI Context
 * ============================================================================ */

typedef struct GUI_Context* GUI_Handle;

/* ============================================================================
 * GUI Functions
 * ============================================================================ */

/**
 * @brief Initialize and run the GUI application
 * @param hInstance Application instance handle
 * @param nCmdShow Show command
 * @return Application exit code
 */
int GUI_Run(HINSTANCE hInstance, int nCmdShow);

/**
 * @brief Add file to the file list
 * @param filePath File path to add
 */
void GUI_AddFile(const char* filePath);

/**
 * @brief Add all files in directory to the file list
 * @param dirPath Directory path
 */
void GUI_AddDirectory(const char* dirPath);

/**
 * @brief Remove selected files from the list
 */
void GUI_RemoveSelected(void);

/**
 * @brief Clear all files from the list
 */
void GUI_ClearFiles(void);

/**
 * @brief Start encryption process
 */
void GUI_StartEncrypt(void);

/**
 * @brief Start decryption process
 */
void GUI_StartDecrypt(void);

/**
 * @brief Update progress bar and status text
 * @param filePath Current file being processed
 * @param percent Progress percentage (0-100)
 */
void GUI_UpdateProgress(const char* filePath, int percent);

/**
 * @brief Show error message box
 * @param title Message box title
 * @param message Error message
 */
void GUI_ShowError(const char* title, const char* message);

/**
 * @brief Show info message box
 * @param title Message box title
 * @param message Info message
 */
void GUI_ShowInfo(const char* title, const char* message);

#ifdef __cplusplus
}
#endif

#endif /* GUI_H */
