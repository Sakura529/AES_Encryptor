/**
 * @file gui.c
 * @brief GUI implementation using Win32 API
 */

#include "gui.h"
#include "file_processor.h"
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(linker,"\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

/* ============================================================================
 * Control IDs
 * ============================================================================ */

#define ID_ADD_FILES        1001
#define ID_ADD_FOLDER       1002
#define ID_REMOVE           1003
#define ID_CLEAR_ALL        1004
#define ID_ENCRYPT          1005
#define ID_DECRYPT          1006
#define ID_FILE_LIST        1007
#define ID_PASSWORD         1008
#define ID_CONFIRM          1009
#define ID_DELETE_ORIG      1010
#define ID_PROGRESS         1011
#define ID_STATUS           1012
#define ID_LANG_COMBO       1013
#define ID_LABEL_PASSWORD   1014
#define ID_LABEL_CONFIRM    1015
#define WM_APP_PROCESS_DONE (WM_APP + 1)
#define WM_APP_PROGRESS     (WM_APP + 2)

/* ============================================================================
 * Window Dimensions
 * ============================================================================ */

#define WINDOW_WIDTH        920
#define WINDOW_HEIGHT       660
#define WINDOW_MIN_WIDTH    760
#define WINDOW_MIN_HEIGHT   560
#define MARGIN              14
#define GAP                 8
#define BUTTON_WIDTH        112
#define BUTTON_HEIGHT       34
#define EDIT_HEIGHT         28
#define LIST_HEIGHT         240
#define PROGRESS_HEIGHT     20

/* ============================================================================
 * Global State
 * ============================================================================ */

static HWND g_hWnd = NULL;
static HWND g_hListBox = NULL;
static HWND g_hPassword = NULL;
static HWND g_hConfirm = NULL;
static HWND g_hDeleteOrig = NULL;
static HWND g_hProgress = NULL;
static HWND g_hStatus = NULL;
static HWND g_hEncryptBtn = NULL;
static HWND g_hDecryptBtn = NULL;
static HWND g_hAddFilesBtn = NULL;
static HWND g_hAddFolderBtn = NULL;
static HWND g_hRemoveBtn = NULL;
static HWND g_hClearBtn = NULL;
static HWND g_hPasswordLabel = NULL;
static HWND g_hConfirmLabel = NULL;
static HWND g_hLangCombo = NULL;

static HINSTANCE g_hInstance = NULL;
static bool g_bProcessing = false;
static HFONT g_hFontUi = NULL;
static HFONT g_hFontUiBold = NULL;
static HBRUSH g_hBrushBg = NULL;
static HBRUSH g_hBrushStatus = NULL;

#define MAX_GUI_FILES   1000
static char g_files[MAX_GUI_FILES][MAX_PATH_LEN];
static int g_fileCount = 0;
static ErrorCode g_failCodes[3];
static char g_failPaths[3][MAX_PATH_LEN];
static int g_failDetailCount = 0;
static int g_lastProgressPosted = -1;
static bool g_bUpdatingLangCombo = false;

typedef enum {
    UI_LANG_ZH = 0,
    UI_LANG_EN = 1
} UiLanguage;

static UiLanguage g_uiLang = UI_LANG_ZH;

typedef struct {
    int percent;
    char fileName[260];
} ProgressMessage;

/* ============================================================================
 * Forward Declarations
 * ============================================================================ */

static LRESULT CALLBACK WindowProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
static void CreateControls(HWND hWnd);
static void OnAddFiles(void);
static void OnAddFolder(void);
static void OnRemove(void);
static void OnClearAll(void);
static void OnEncrypt(void);
static void OnDecrypt(void);
static void OnDropFiles(HDROP hDrop);
static DWORD WINAPI ProcessThread(LPVOID lpParam);
static bool IsDuplicateFile(const char* filePath);
static void AddDirectoryRecursive(const char* dirPath);
static void PostProgressUpdate(const char* filePath, int percent);
static bool IsWeakPassword(const char* password);
static UiLanguage DetectSystemLanguage(void);
static const char* L(const char* zh, const char* en);
static HFONT CreateUIFont(bool bold, int pointSize);
static void ApplyControlTheme(void);
static void LayoutControls(HWND hWnd);
static void ApplyLanguage(void);
static void OnLanguageComboChanged(void);

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

static UiLanguage DetectSystemLanguage(void) {
    LANGID uiLang = GetUserDefaultUILanguage();
    if (PRIMARYLANGID(uiLang) == LANG_CHINESE) {
        return UI_LANG_ZH;
    }
    return UI_LANG_EN;
}

static const char* L(const char* zh, const char* en) {
    return (g_uiLang == UI_LANG_ZH) ? zh : en;
}

static HFONT CreateUIFont(bool bold, int pointSize) {
    HDC hdc = GetDC(g_hWnd ? g_hWnd : GetDesktopWindow());
    int dpi = hdc ? GetDeviceCaps(hdc, LOGPIXELSY) : 96;
    if (hdc) {
        ReleaseDC(g_hWnd ? g_hWnd : GetDesktopWindow(), hdc);
    }

    int height = -MulDiv(pointSize, dpi, 72);
    return CreateFontA(height,
                       0,
                       0,
                       0,
                       bold ? FW_SEMIBOLD : FW_NORMAL,
                       FALSE,
                       FALSE,
                       FALSE,
                       DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS,
                       CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_DONTCARE,
                       "Microsoft YaHei UI");
}

static void ApplyControlTheme(void) {
    SetWindowTheme(g_hListBox, L"Explorer", NULL);
    SetWindowTheme(g_hLangCombo, L"Explorer", NULL);
    SetWindowTheme(g_hProgress, L"Explorer", NULL);
    SetWindowTheme(g_hPassword, L"Explorer", NULL);
    SetWindowTheme(g_hConfirm, L"Explorer", NULL);
    SetWindowTheme(g_hAddFilesBtn, L"Explorer", NULL);
    SetWindowTheme(g_hAddFolderBtn, L"Explorer", NULL);
    SetWindowTheme(g_hRemoveBtn, L"Explorer", NULL);
    SetWindowTheme(g_hClearBtn, L"Explorer", NULL);
    SetWindowTheme(g_hEncryptBtn, L"Explorer", NULL);
    SetWindowTheme(g_hDecryptBtn, L"Explorer", NULL);

    SendMessageA(g_hProgress, PBM_SETRANGE32, 0, 100);
    SendMessageA(g_hProgress, PBM_SETBKCOLOR, 0, (LPARAM)RGB(233, 236, 239));
    SendMessageA(g_hProgress, PBM_SETBARCOLOR, 0, (LPARAM)RGB(13, 110, 253));
}

static void LayoutControls(HWND hWnd) {
    if (!g_hAddFilesBtn || !g_hLangCombo || !g_hListBox) {
        return;
    }

    RECT rc;
    GetClientRect(hWnd, &rc);

    int clientW = rc.right - rc.left;
    int clientH = rc.bottom - rc.top;
    if (clientW <= 0 || clientH <= 0) {
        return;
    }

    int topY = MARGIN;
    int langW = 150;
    int toolBtnW = BUTTON_WIDTH;
    int toolBtnH = BUTTON_HEIGHT;
    int toolsTotalW = toolBtnW * 4 + GAP * 3;

    int langX = clientW - MARGIN - langW;
    int toolsStartX = MARGIN;
    if (toolsStartX + toolsTotalW + GAP > langX) {
        langW = 120;
        langX = clientW - MARGIN - langW;
    }

    MoveWindow(g_hAddFilesBtn, toolsStartX, topY, toolBtnW, toolBtnH, TRUE);
    MoveWindow(g_hAddFolderBtn, toolsStartX + (toolBtnW + GAP), topY, toolBtnW, toolBtnH, TRUE);
    MoveWindow(g_hRemoveBtn, toolsStartX + (toolBtnW + GAP) * 2, topY, toolBtnW, toolBtnH, TRUE);
    MoveWindow(g_hClearBtn, toolsStartX + (toolBtnW + GAP) * 3, topY, toolBtnW, toolBtnH, TRUE);
    MoveWindow(g_hLangCombo, langX, topY, langW, 260, TRUE);

    int listY = topY + toolBtnH + GAP + 2;
    int reserveBottom = 176;
    int listH = clientH - listY - reserveBottom - MARGIN;
    if (listH < 150) {
        listH = 150;
    }

    MoveWindow(g_hListBox, MARGIN, listY, clientW - MARGIN * 2, listH, TRUE);

    int formY = listY + listH + GAP + 2;
    int labelW = 92;
    int rightZoneW = 300;
    int maxEditW = 360;
    int editW = clientW - MARGIN * 2 - labelW - GAP - rightZoneW;
    if (editW > maxEditW) {
        editW = maxEditW;
    }
    if (editW < 180) {
        editW = 180;
    }

    int editX = MARGIN + labelW + GAP;
    int rightX = editX + editW + GAP;

    MoveWindow(g_hPasswordLabel, MARGIN, formY + 3, labelW, EDIT_HEIGHT, TRUE);
    MoveWindow(g_hPassword, editX, formY, editW, EDIT_HEIGHT, TRUE);

    int confirmY = formY + EDIT_HEIGHT + 6;
    MoveWindow(g_hConfirmLabel, MARGIN, confirmY + 3, labelW, EDIT_HEIGHT, TRUE);
    MoveWindow(g_hConfirm, editX, confirmY, editW, EDIT_HEIGHT, TRUE);

    MoveWindow(g_hDeleteOrig, rightX, confirmY + 1, clientW - MARGIN - rightX, EDIT_HEIGHT, TRUE);

    int progressY = confirmY + EDIT_HEIGHT + 10;
    MoveWindow(g_hProgress, MARGIN, progressY, clientW - MARGIN * 2, PROGRESS_HEIGHT, TRUE);

    int statusY = progressY + PROGRESS_HEIGHT + 8;
    MoveWindow(g_hStatus, MARGIN, statusY, clientW - MARGIN * 2, EDIT_HEIGHT, TRUE);

    int actionY = statusY + EDIT_HEIGHT + 10;
    int actionW = 132;
    int decryptX = clientW - MARGIN - actionW;
    int encryptX = decryptX - GAP - actionW;
    MoveWindow(g_hEncryptBtn, encryptX, actionY, actionW, BUTTON_HEIGHT + 2, TRUE);
    MoveWindow(g_hDecryptBtn, decryptX, actionY, actionW, BUTTON_HEIGHT + 2, TRUE);
}

static void SetStatus(const char* format, ...) {
    char buffer[512];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    SetWindowTextA(g_hStatus, buffer);
}

static void SetProgress(int percent) {
    SendMessage(g_hProgress, PBM_SETPOS, percent, 0);
}

static void EnableControls(bool enable) {
    EnableWindow(g_hEncryptBtn, enable);
    EnableWindow(g_hDecryptBtn, enable);
    EnableWindow(g_hAddFilesBtn, enable);
    EnableWindow(g_hAddFolderBtn, enable);
    EnableWindow(g_hRemoveBtn, enable);
    EnableWindow(g_hClearBtn, enable);
}

static void ApplyLanguage(void) {
    SetWindowTextA(g_hWnd, L("AES-256 文件加密/解密工具", "AES-256 File Encryptor/Decryptor"));

    SetWindowTextA(g_hAddFilesBtn, L("添加文件", "Add Files"));
    SetWindowTextA(g_hAddFolderBtn, L("添加文件夹", "Add Folder"));
    SetWindowTextA(g_hRemoveBtn, L("移除", "Remove"));
    SetWindowTextA(g_hClearBtn, L("清空列表", "Clear List"));
    SetWindowTextA(g_hPasswordLabel, L("密码:", "Password:"));
    SetWindowTextA(g_hConfirmLabel, L("确认密码:", "Confirm:"));
    SetWindowTextA(g_hDeleteOrig, L("处理后删除原文件", "Delete original files after processing"));
    SetWindowTextA(g_hEncryptBtn, L("加密", "Encrypt"));
    SetWindowTextA(g_hDecryptBtn, L("解密", "Decrypt"));

    if (!g_bProcessing) {
        SetWindowTextA(g_hStatus,
                       L("就绪，可拖拽文件或文件夹到窗口", "Ready. Drag files or folders into the window"));
    }

    g_bUpdatingLangCombo = true;
    SendMessageA(g_hLangCombo, CB_SETCURSEL, (WPARAM)g_uiLang, 0);
    g_bUpdatingLangCombo = false;
}

static void OnLanguageComboChanged(void) {
    if (g_bUpdatingLangCombo) {
        return;
    }

    int sel = (int)SendMessageA(g_hLangCombo, CB_GETCURSEL, 0, 0);
    if (sel != UI_LANG_ZH && sel != UI_LANG_EN) {
        return;
    }

    UiLanguage newLang = (UiLanguage)sel;
    if (newLang == g_uiLang) {
        return;
    }

    g_uiLang = newLang;
    ApplyLanguage();
}

static void GuiProgressCallback(const char* filePath, int percent, void* userData) {
    (void)userData;  // Unused parameter
    PostProgressUpdate(filePath, percent);
}

static void PostProgressUpdate(const char* filePath, int percent) {
    if (!g_hWnd) {
        return;
    }

    if (percent < 0) percent = 0;
    if (percent > 100) percent = 100;
    if (percent == g_lastProgressPosted) {
        return;
    }
    g_lastProgressPosted = percent;

    ProgressMessage* msg = (ProgressMessage*)malloc(sizeof(ProgressMessage));
    if (!msg) {
        return;
    }

    const char* filename = L("未知", "unknown");
    if (filePath) {
        filename = filePath;
        const char* p = strrchr(filePath, '\\');
        if (p) {
            filename = p + 1;
        }
    }

    msg->percent = percent;
    strcpy_s(msg->fileName, sizeof(msg->fileName), filename);

    if (!PostMessage(g_hWnd, WM_APP_PROGRESS, 0, (LPARAM)msg)) {
        free(msg);
    }
}

/* ============================================================================
 * GUI Public Functions
 * ============================================================================ */

void GUI_AddFile(const char* filePath) {
    if (!filePath || filePath[0] == '\0') return;
    if (IsDuplicateFile(filePath)) return;

    if (g_fileCount >= MAX_GUI_FILES) {
        SetStatus(L("文件数量达到上限(%d)，其余文件已忽略。",
                    "File count limit reached (%d). Remaining files were ignored."),
                  MAX_GUI_FILES);
        return;
    }

    strcpy_s(g_files[g_fileCount], MAX_PATH_LEN, filePath);
    SendMessageA(g_hListBox, LB_ADDSTRING, 0, (LPARAM)filePath);
    g_fileCount++;
}

void GUI_AddDirectory(const char* dirPath) {
    AddDirectoryRecursive(dirPath);
}

static bool IsDuplicateFile(const char* filePath) {
    for (int i = 0; i < g_fileCount; i++) {
        if (_stricmp(g_files[i], filePath) == 0) {
            return true;
        }
    }
    return false;
}

static void AddDirectoryRecursive(const char* dirPath) {
    if (!dirPath || dirPath[0] == '\0') return;

    char searchPath[MAX_PATH_LEN];
    if (sprintf_s(searchPath, sizeof(searchPath), "%s\\*", dirPath) < 0) {
        return;
    }

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(searchPath, &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (strcmp(findData.cFileName, ".") == 0 ||
            strcmp(findData.cFileName, "..") == 0) {
            continue;
        }

        char fullPath[MAX_PATH_LEN];
        if (sprintf_s(fullPath, sizeof(fullPath), "%s\\%s", dirPath, findData.cFileName) < 0) {
            continue;
        }

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            // Skip reparse points to avoid recursive loops on junction/symlink folders.
            if (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                continue;
            }
            AddDirectoryRecursive(fullPath);
        } else {
            GUI_AddFile(fullPath);
            if (g_fileCount >= MAX_GUI_FILES) {
                break;
            }
        }
    } while (FindNextFileA(hFind, &findData));

    FindClose(hFind);
}

static void OnDropFiles(HDROP hDrop) {
    if (g_bProcessing) {
        return;
    }

    int beforeCount = g_fileCount;
    UINT fileCount = DragQueryFileA(hDrop, 0xFFFFFFFF, NULL, 0);
    char path[MAX_PATH_LEN];

    for (UINT i = 0; i < fileCount; i++) {
        if (DragQueryFileA(hDrop, i, path, (UINT)sizeof(path)) == 0) {
            continue;
        }

        DWORD attr = GetFileAttributesA(path);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            continue;
        }

        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            GUI_AddDirectory(path);
        } else {
            GUI_AddFile(path);
        }

        if (g_fileCount >= MAX_GUI_FILES) {
            break;
        }
    }

    if (g_fileCount > beforeCount) {
        SetStatus(L("已添加 %d 个文件。", "Added %d file(s)."), g_fileCount - beforeCount);
    }
}

void GUI_RemoveSelected(void) {
    int selCount = (int)SendMessage(g_hListBox, LB_GETSELCOUNT, 0, 0);
    if (selCount <= 0) return;

    int* selections = (int*)malloc(selCount * sizeof(int));
    if (!selections) return;

    SendMessage(g_hListBox, LB_GETSELITEMS, selCount, (LPARAM)selections);

    // Remove from highest index to lowest
    for (int i = selCount - 1; i >= 0; i--) {
        int idx = selections[i];
        SendMessage(g_hListBox, LB_DELETESTRING, idx, 0);

        // Shift files array
        for (int j = idx; j < g_fileCount - 1; j++) {
            strcpy_s(g_files[j], MAX_PATH_LEN, g_files[j + 1]);
        }
        g_fileCount--;
    }

    free(selections);
}

void GUI_ClearFiles(void) {
    SendMessage(g_hListBox, LB_RESETCONTENT, 0, 0);
    g_fileCount = 0;
}

static bool ValidatePasswords(char* password, size_t size) {
    GetWindowTextA(g_hPassword, password, (int)size);

    if (strlen(password) == 0) {
        MessageBoxA(g_hWnd,
                    L("请输入密码。", "Please enter a password."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        return false;
    }

    if (strlen(password) < 4) {
        MessageBoxA(g_hWnd,
                    L("密码长度至少为4个字符。", "Password must be at least 4 characters."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        return false;
    }

    char confirm[256];
    GetWindowTextA(g_hConfirm, confirm, sizeof(confirm));

    if (strcmp(password, confirm) != 0) {
        MessageBoxA(g_hWnd,
                    L("两次输入的密码不一致。", "The two passwords do not match."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        return false;
    }

    return true;
}

static bool IsWeakPassword(const char* password) {
    if (!password) return true;

    size_t len = strlen(password);
    if (len < 8) return true;

    bool hasLower = false;
    bool hasUpper = false;
    bool hasDigit = false;
    bool hasSymbol = false;
    bool allSame = true;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)password[i];
        if (i > 0 && password[i] != password[0]) {
            allSame = false;
        }
        if (c >= 'a' && c <= 'z') hasLower = true;
        else if (c >= 'A' && c <= 'Z') hasUpper = true;
        else if (c >= '0' && c <= '9') hasDigit = true;
        else hasSymbol = true;
    }

    int groups = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
    if (allSame) return true;
    return groups < 2;
}

typedef struct {
    bool encrypt;
    char password[256];
    bool deleteOrig;
} ProcessParams;

void GUI_StartEncrypt(void) {
    if (g_bProcessing) return;
    if (g_fileCount == 0) {
        MessageBoxA(g_hWnd,
                    L("请添加要加密的文件。", "Please add files to encrypt."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        return;
    }

    char password[256];
    if (!ValidatePasswords(password, sizeof(password))) {
        return;
    }

    ProcessParams* params = (ProcessParams*)malloc(sizeof(ProcessParams));
    if (!params) return;

    params->encrypt = true;
    strcpy_s(params->password, sizeof(params->password), password);
    params->deleteOrig = (SendMessage(g_hDeleteOrig, BM_GETCHECK, 0, 0) == BST_CHECKED);

    if (IsWeakPassword(password)) {
        MessageBoxA(g_hWnd,
            L("当前密码强度较弱，存在被离线暴力破解风险。",
              "The password is weak and vulnerable to offline brute-force attacks."),
            L("安全提示", "Security Warning"),
            MB_OK | MB_ICONWARNING);
    }

    g_bProcessing = true;
    g_lastProgressPosted = -1;
    EnableControls(false);
    SetProgress(0);
    SetStatus("%s", L("正在开始加密...", "Starting encryption..."));

    DWORD threadId;
    HANDLE hThread = CreateThread(NULL, 0, ProcessThread, params, 0, &threadId);
    if (!hThread) {
        g_bProcessing = false;
        EnableControls(true);
        SetStatus("%s", L("线程启动失败", "Failed to start worker thread"));
        MessageBoxA(g_hWnd,
                    L("无法启动处理线程。", "Failed to start processing thread."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        SecureZeroMemory(params->password, sizeof(params->password));
        free(params);
        return;
    }
    CloseHandle(hThread);
}

void GUI_StartDecrypt(void) {
    if (g_bProcessing) return;
    if (g_fileCount == 0) {
        MessageBoxA(g_hWnd,
                    L("请添加要解密的文件。", "Please add files to decrypt."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        return;
    }

    char password[256];
    GetWindowTextA(g_hPassword, password, sizeof(password));

    if (strlen(password) == 0) {
        MessageBoxA(g_hWnd,
                    L("请输入密码。", "Please enter a password."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        return;
    }

    ProcessParams* params = (ProcessParams*)malloc(sizeof(ProcessParams));
    if (!params) return;

    params->encrypt = false;
    strcpy_s(params->password, sizeof(params->password), password);
    params->deleteOrig = (SendMessage(g_hDeleteOrig, BM_GETCHECK, 0, 0) == BST_CHECKED);

    if (IsWeakPassword(password)) {
        MessageBoxA(g_hWnd,
            L("当前密码强度较弱，存在被离线暴力破解风险。",
              "The password is weak and vulnerable to offline brute-force attacks."),
            L("安全提示", "Security Warning"),
            MB_OK | MB_ICONWARNING);
    }

    g_bProcessing = true;
    g_lastProgressPosted = -1;
    EnableControls(false);
    SetProgress(0);
    SetStatus("%s", L("正在开始解密...", "Starting decryption..."));

    DWORD threadId;
    HANDLE hThread = CreateThread(NULL, 0, ProcessThread, params, 0, &threadId);
    if (!hThread) {
        g_bProcessing = false;
        EnableControls(true);
        SetStatus("%s", L("线程启动失败", "Failed to start worker thread"));
        MessageBoxA(g_hWnd,
                    L("无法启动处理线程。", "Failed to start processing thread."),
                    L("错误", "Error"),
                    MB_OK | MB_ICONERROR);
        SecureZeroMemory(params->password, sizeof(params->password));
        free(params);
        return;
    }
    CloseHandle(hThread);
}

static DWORD WINAPI ProcessThread(LPVOID lpParam) {
    ProcessParams* params = (ProcessParams*)lpParam;

    FileProcessor_Config config = {0};
    strcpy_s(config.password, sizeof(config.password), params->password);
    config.deleteOriginal = params->deleteOrig;
    config.overwriteExisting = false;
    config.kdfIterations = DEFAULT_KDF_ITERATIONS;
    config.threads = 0;
    config.callback = GuiProgressCallback;
    config.userData = NULL;

    FileProcessor_Handle processor = FileProcessor_Init(&config);
    if (!processor) {
        g_failDetailCount = 1;
        g_failCodes[0] = ERR_CRYPTO_API;
        strcpy_s(g_failPaths[0], MAX_PATH_LEN, L("初始化失败", "Initialization failed"));
        PostMessage(g_hWnd, WM_APP_PROCESS_DONE, MAKEWPARAM(0, g_fileCount), 0);
        SecureZeroMemory(params->password, sizeof(params->password));
        free(params);
        return 1;
    }

    int successCount = 0;
    int failCount = 0;
    g_failDetailCount = 0;

    for (int i = 0; i < g_fileCount; i++) {
        ErrorCode result;
        if (params->encrypt) {
            result = FileProcessor_EncryptFile(processor, g_files[i], NULL);
        } else {
            result = FileProcessor_DecryptFile(processor, g_files[i], NULL);
        }

        if (result == ERR_SUCCESS) {
            successCount++;
        } else {
            failCount++;
            if (g_failDetailCount < 3) {
                g_failCodes[g_failDetailCount] = result;
                strcpy_s(g_failPaths[g_failDetailCount], MAX_PATH_LEN, g_files[i]);
                g_failDetailCount++;
            }
        }
    }

    FileProcessor_Cleanup(processor);
    SecureZeroMemory(params->password, sizeof(params->password));
    free(params);

    // Post completion message
    PostMessage(g_hWnd, WM_APP_PROCESS_DONE, MAKEWPARAM(successCount, failCount), 0);

    return 0;
}

void GUI_ShowError(const char* title, const char* message) {
    MessageBoxA(g_hWnd, message, title, MB_OK | MB_ICONERROR);
}

void GUI_ShowInfo(const char* title, const char* message) {
    MessageBoxA(g_hWnd, message, title, MB_OK | MB_ICONINFORMATION);
}

void GUI_UpdateProgress(const char* filePath, int percent) {
    PostProgressUpdate(filePath, percent);
}

/* ============================================================================
 * Event Handlers
 * ============================================================================ */

static void OnAddFiles(void) {
    OPENFILENAMEA ofn = {0};
    char files[4096] = {0};
    static const char filterZh[] = "所有文件\0*.*\0";
    static const char filterEn[] = "All Files\0*.*\0";

    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hWnd;
    ofn.lpstrFilter = (g_uiLang == UI_LANG_ZH) ? filterZh : filterEn;
    ofn.lpstrFile = files;
    ofn.nMaxFile = sizeof(files);
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST;

    if (GetOpenFileNameA(&ofn)) {
        // Check if multiple files selected
        char* p = files + strlen(files) + 1;
        if (*p == 0) {
            // Single file
            GUI_AddFile(files);
        } else {
            // Multiple files - files contains directory, p points to file names
            char path[MAX_PATH_LEN];
            while (*p) {
                sprintf_s(path, sizeof(path), "%s\\%s", files, p);
                GUI_AddFile(path);
                p += strlen(p) + 1;
            }
        }
    }
}

static void OnAddFolder(void) {
    BROWSEINFOA bi = {0};
    bi.hwndOwner = g_hWnd;
    bi.lpszTitle = L("选择文件夹", "Select Folder");
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    LPITEMIDLIST pidl = SHBrowseForFolderA(&bi);
    if (pidl) {
        char path[MAX_PATH_LEN];
        if (SHGetPathFromIDListA(pidl, path)) {
            GUI_AddDirectory(path);
        }
        CoTaskMemFree(pidl);
    }
}

static void OnRemove(void) {
    GUI_RemoveSelected();
}

static void OnClearAll(void) {
    GUI_ClearFiles();
}

static void OnEncrypt(void) {
    GUI_StartEncrypt();
}

static void OnDecrypt(void) {
    GUI_StartDecrypt();
}

/* ============================================================================
 * Window Procedure
 * ============================================================================ */

static LRESULT CALLBACK WindowProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
        case WM_CREATE:
            CreateControls(hWnd);
            ApplyLanguage();
            DragAcceptFiles(hWnd, TRUE);
            return 0;

        case WM_SIZE:
            LayoutControls(hWnd);
            return 0;

        case WM_GETMINMAXINFO:
            {
                MINMAXINFO* p = (MINMAXINFO*)lParam;
                if (p) {
                    p->ptMinTrackSize.x = WINDOW_MIN_WIDTH;
                    p->ptMinTrackSize.y = WINDOW_MIN_HEIGHT;
                }
            }
            return 0;

        case WM_ERASEBKGND:
            if (g_hBrushBg) {
                RECT rc;
                GetClientRect(hWnd, &rc);
                FillRect((HDC)wParam, &rc, g_hBrushBg);
                return 1;
            }
            break;

        case WM_CTLCOLORSTATIC:
            if (g_hBrushBg) {
                HDC hdc = (HDC)wParam;
                HWND hCtrl = (HWND)lParam;

                if (hCtrl == g_hStatus && g_hBrushStatus) {
                    SetBkMode(hdc, OPAQUE);
                    SetBkColor(hdc, RGB(233, 236, 239));
                    SetTextColor(hdc, RGB(33, 37, 41));
                    return (LRESULT)g_hBrushStatus;
                }

                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, RGB(33, 37, 41));
                return (LRESULT)g_hBrushBg;
            }
            break;

        case WM_COMMAND:
            if (LOWORD(wParam) == ID_LANG_COMBO && HIWORD(wParam) == CBN_SELCHANGE) {
                OnLanguageComboChanged();
                return 0;
            }
            switch (LOWORD(wParam)) {
                case ID_ADD_FILES:
                    OnAddFiles();
                    break;
                case ID_ADD_FOLDER:
                    OnAddFolder();
                    break;
                case ID_REMOVE:
                    OnRemove();
                    break;
                case ID_CLEAR_ALL:
                    OnClearAll();
                    break;
                case ID_ENCRYPT:
                    OnEncrypt();
                    break;
                case ID_DECRYPT:
                    OnDecrypt();
                    break;
            }
            return 0;

        case WM_APP_PROCESS_DONE:
            // Processing complete
            {
                g_bProcessing = false;
                g_lastProgressPosted = -1;
                EnableControls(true);

                int successCount = LOWORD(wParam);
                int failCount = HIWORD(wParam);

                SetProgress(100);

                char msg[256];
                if (failCount == 0) {
                    if (g_uiLang == UI_LANG_ZH) {
                        sprintf_s(msg, sizeof(msg),
                                  "操作成功完成。\n已处理 %d 个文件。",
                                  successCount);
                    } else {
                        sprintf_s(msg, sizeof(msg),
                                  "Operation completed successfully.\nProcessed %d file(s).",
                                  successCount);
                    }
                    GUI_ShowInfo(L("成功", "Success"), msg);
                } else {
                    char detailedMsg[2048];
                    if (g_uiLang == UI_LANG_ZH) {
                        sprintf_s(detailedMsg, sizeof(detailedMsg),
                            "操作完成，但有错误。\n成功 %d 个，失败 %d 个。",
                            successCount, failCount);
                    } else {
                        sprintf_s(detailedMsg, sizeof(detailedMsg),
                            "Operation completed with errors.\nSuccess %d, Failed %d.",
                            successCount, failCount);
                    }
                    for (int i = 0; i < g_failDetailCount; i++) {
                        const char* fileName = strrchr(g_failPaths[i], '\\');
                        fileName = fileName ? fileName + 1 : g_failPaths[i];

                        char line[384];
                        sprintf_s(line, sizeof(line),
                            "\n[%d] %s: %s",
                            i + 1, fileName, GetErrorString(g_failCodes[i]));
                        strcat_s(detailedMsg, sizeof(detailedMsg), line);
                    }
                    if (failCount > g_failDetailCount) {
                        strcat_s(detailedMsg, sizeof(detailedMsg),
                                 L("\n...更多失败项未显示", "\n...more failed items are not shown"));
                    }
                    GUI_ShowError(L("完成", "Done"), detailedMsg);
                }

                SetStatus("%s", L("就绪，可拖拽文件或文件夹到窗口",
                                  "Ready. Drag files or folders into the window"));
                GUI_ClearFiles();
            }
            return 0;

        case WM_APP_PROGRESS:
            {
                ProgressMessage* p = (ProgressMessage*)lParam;
                if (p) {
                    SetStatus(L("正在处理: %s (%d%%)", "Processing: %s (%d%%)"),
                              p->fileName,
                              p->percent);
                    SetProgress(p->percent);
                    free(p);
                }
            }
            return 0;

        case WM_DROPFILES:
            OnDropFiles((HDROP)wParam);
            DragFinish((HDROP)wParam);
            return 0;

        case WM_DESTROY:
            DragAcceptFiles(hWnd, FALSE);
            if (g_hFontUi) {
                DeleteObject(g_hFontUi);
                g_hFontUi = NULL;
            }
            if (g_hFontUiBold) {
                DeleteObject(g_hFontUiBold);
                g_hFontUiBold = NULL;
            }
            if (g_hBrushBg) {
                DeleteObject(g_hBrushBg);
                g_hBrushBg = NULL;
            }
            if (g_hBrushStatus) {
                DeleteObject(g_hBrushStatus);
                g_hBrushStatus = NULL;
            }
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcA(hWnd, uMsg, wParam, lParam);
}

/* ============================================================================
 * Control Creation
 * ============================================================================ */

static void CreateControls(HWND hWnd) {
    if (!g_hFontUi) {
        g_hFontUi = CreateUIFont(false, 10);
    }
    if (!g_hFontUiBold) {
        g_hFontUiBold = CreateUIFont(true, 10);
    }
    if (!g_hBrushBg) {
        g_hBrushBg = CreateSolidBrush(RGB(246, 248, 251));
    }
    if (!g_hBrushStatus) {
        g_hBrushStatus = CreateSolidBrush(RGB(233, 236, 239));
    }

    HFONT hFont = g_hFontUi ? g_hFontUi : (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HFONT hBoldFont = g_hFontUiBold ? g_hFontUiBold : hFont;
    int y = MARGIN;

    // Button row
    g_hAddFilesBtn = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | BS_FLAT,
        MARGIN, y, BUTTON_WIDTH, BUTTON_HEIGHT,
        hWnd, (HMENU)ID_ADD_FILES, g_hInstance, NULL);
    SendMessage(g_hAddFilesBtn, WM_SETFONT, (WPARAM)hFont, 0);

    g_hAddFolderBtn = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | BS_FLAT,
        MARGIN + BUTTON_WIDTH + 5, y, BUTTON_WIDTH, BUTTON_HEIGHT,
        hWnd, (HMENU)ID_ADD_FOLDER, g_hInstance, NULL);
    SendMessage(g_hAddFolderBtn, WM_SETFONT, (WPARAM)hFont, 0);

    g_hRemoveBtn = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | BS_FLAT,
        MARGIN + (BUTTON_WIDTH + 5) * 2, y, BUTTON_WIDTH, BUTTON_HEIGHT,
        hWnd, (HMENU)ID_REMOVE, g_hInstance, NULL);
    SendMessage(g_hRemoveBtn, WM_SETFONT, (WPARAM)hFont, 0);

    g_hClearBtn = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | BS_FLAT,
        MARGIN + (BUTTON_WIDTH + 5) * 3, y, BUTTON_WIDTH, BUTTON_HEIGHT,
        hWnd, (HMENU)ID_CLEAR_ALL, g_hInstance, NULL);
    SendMessage(g_hClearBtn, WM_SETFONT, (WPARAM)hFont, 0);

    g_hLangCombo = CreateWindowExA(0, "COMBOBOX", "",
        WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,
        MARGIN + (BUTTON_WIDTH + 5) * 4, y, 160, BUTTON_HEIGHT + 200,
        hWnd, (HMENU)ID_LANG_COMBO, g_hInstance, NULL);
    SendMessage(g_hLangCombo, WM_SETFONT, (WPARAM)hFont, 0);
    SendMessageA(g_hLangCombo, CB_ADDSTRING, 0, (LPARAM)"简体中文");
    SendMessageA(g_hLangCombo, CB_ADDSTRING, 0, (LPARAM)"English");
    SendMessageA(g_hLangCombo, CB_SETCURSEL, (WPARAM)g_uiLang, 0);

    y += BUTTON_HEIGHT + MARGIN;

    // File list
    g_hListBox = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", "",
        WS_VISIBLE | WS_CHILD | LBS_EXTENDEDSEL | LBS_NOINTEGRALHEIGHT |
        WS_VSCROLL | LBS_DISABLENOSCROLL,
        MARGIN, y, WINDOW_WIDTH - MARGIN * 2, LIST_HEIGHT,
        hWnd, (HMENU)ID_FILE_LIST, g_hInstance, NULL);
    SendMessage(g_hListBox, WM_SETFONT, (WPARAM)hFont, 0);

    y += LIST_HEIGHT + MARGIN;

    // Password label and edit
    g_hPasswordLabel = CreateWindowExA(0, "STATIC", "",
        WS_VISIBLE | WS_CHILD,
        MARGIN, y + 3, 80, EDIT_HEIGHT,
        hWnd, (HMENU)ID_LABEL_PASSWORD, g_hInstance, NULL);
    SendMessage(g_hPasswordLabel, WM_SETFONT, (WPARAM)hFont, 0);

    g_hPassword = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
        WS_VISIBLE | WS_CHILD | ES_PASSWORD | ES_AUTOHSCROLL,
        MARGIN + 85, y, 200, EDIT_HEIGHT,
        hWnd, (HMENU)ID_PASSWORD, g_hInstance, NULL);
    SendMessage(g_hPassword, WM_SETFONT, (WPARAM)hFont, 0);

    y += EDIT_HEIGHT + MARGIN / 2;

    // Confirm label and edit
    g_hConfirmLabel = CreateWindowExA(0, "STATIC", "",
        WS_VISIBLE | WS_CHILD,
        MARGIN, y + 3, 80, EDIT_HEIGHT,
        hWnd, (HMENU)ID_LABEL_CONFIRM, g_hInstance, NULL);
    SendMessage(g_hConfirmLabel, WM_SETFONT, (WPARAM)hFont, 0);

    g_hConfirm = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
        WS_VISIBLE | WS_CHILD | ES_PASSWORD | ES_AUTOHSCROLL,
        MARGIN + 85, y, 200, EDIT_HEIGHT,
        hWnd, (HMENU)ID_CONFIRM, g_hInstance, NULL);
    SendMessage(g_hConfirm, WM_SETFONT, (WPARAM)hFont, 0);

    // Delete original checkbox
    g_hDeleteOrig = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_AUTOCHECKBOX,
        300, y - 5, 280, EDIT_HEIGHT,
        hWnd, (HMENU)ID_DELETE_ORIG, g_hInstance, NULL);
    SendMessage(g_hDeleteOrig, WM_SETFONT, (WPARAM)hFont, 0);
    SendMessage(g_hDeleteOrig, BM_SETCHECK, BST_CHECKED, 0);

    y += EDIT_HEIGHT + MARGIN;

    // Progress bar
    INITCOMMONCONTROLSEX icc = {0};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    g_hProgress = CreateWindowExA(0, PROGRESS_CLASSA, "",
        WS_VISIBLE | WS_CHILD | PBS_SMOOTH,
        MARGIN, y, WINDOW_WIDTH - MARGIN * 2, PROGRESS_HEIGHT,
        hWnd, (HMENU)ID_PROGRESS, g_hInstance, NULL);

    y += PROGRESS_HEIGHT + MARGIN / 2;

    // Status text
    g_hStatus = CreateWindowExA(0, "STATIC", "",
        WS_VISIBLE | WS_CHILD | SS_SUNKEN,
        MARGIN, y, WINDOW_WIDTH - MARGIN * 2, EDIT_HEIGHT,
        hWnd, (HMENU)ID_STATUS, g_hInstance, NULL);
    SendMessage(g_hStatus, WM_SETFONT, (WPARAM)hFont, 0);

    y += EDIT_HEIGHT + MARGIN;

    // Encrypt/Decrypt buttons
    g_hEncryptBtn = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_DEFPUSHBUTTON,
        WINDOW_WIDTH / 2 - BUTTON_WIDTH - 10, y, BUTTON_WIDTH, BUTTON_HEIGHT + 5,
        hWnd, (HMENU)ID_ENCRYPT, g_hInstance, NULL);
    SendMessage(g_hEncryptBtn, WM_SETFONT, (WPARAM)hBoldFont, 0);

    g_hDecryptBtn = CreateWindowExA(0, "BUTTON", "",
        WS_VISIBLE | WS_CHILD | BS_DEFPUSHBUTTON,
        WINDOW_WIDTH / 2 + 10, y, BUTTON_WIDTH, BUTTON_HEIGHT + 5,
        hWnd, (HMENU)ID_DECRYPT, g_hInstance, NULL);
    SendMessage(g_hDecryptBtn, WM_SETFONT, (WPARAM)hBoldFont, 0);

    ApplyControlTheme();
    LayoutControls(hWnd);
}

/* ============================================================================
 * Main Entry Point for GUI
 * ============================================================================ */

int GUI_Run(HINSTANCE hInstance, int nCmdShow) {
    g_hInstance = hInstance;
    g_uiLang = DetectSystemLanguage();

    // Register window class
    WNDCLASSEXA wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIcon(NULL, IDI_SHIELD);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = "AES_Encryptor_Class";
    wc.hIconSm = LoadIcon(NULL, IDI_SHIELD);

    RegisterClassExA(&wc);

    // Create main window
    g_hWnd = CreateWindowExA(
        0,
        "AES_Encryptor_Class",
        L("AES-256 文件加密/解密工具", "AES-256 File Encryptor/Decryptor"),
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT,
        WINDOW_WIDTH, WINDOW_HEIGHT,
        NULL, NULL, hInstance, NULL
    );

    if (!g_hWnd) {
        return 1;
    }

    RECT rcWnd;
    GetWindowRect(g_hWnd, &rcWnd);
    int wndW = rcWnd.right - rcWnd.left;
    int wndH = rcWnd.bottom - rcWnd.top;
    int x = (GetSystemMetrics(SM_CXSCREEN) - wndW) / 2;
    int y = (GetSystemMetrics(SM_CYSCREEN) - wndH) / 2;
    SetWindowPos(g_hWnd, NULL, MAX(0, x), MAX(0, y), 0, 0, SWP_NOZORDER | SWP_NOSIZE);

    ShowWindow(g_hWnd, nCmdShow);
    UpdateWindow(g_hWnd);

    // Message loop
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
