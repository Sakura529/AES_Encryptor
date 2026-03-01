/**
 * @file main.c
 * @brief Program entry point for AES-256 encryption tool
 */

#include "gui.h"
#include "common.h"
#include <windows.h>

/**
 * @brief Main entry point
 */
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    // Suppress unused parameter warnings
    (void)hPrevInstance;
    (void)lpCmdLine;

    // Initialize COM for folder browser dialog
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    // Run the GUI application
    int result = GUI_Run(hInstance, nCmdShow);

    // Cleanup COM
    CoUninitialize();

    return result;
}
