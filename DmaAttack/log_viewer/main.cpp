/**
 * @file main.cpp
 * @brief Log Viewer - Decrypt and view encrypted log files
 */

#pragma execution_character_set("utf-8")

#include "FileEncryption.h"
#include <Windows.h>
#include <CommCtrl.h>
#include <commdlg.h>
#include <fstream>
#include <string>
#include <vector>

#pragma comment(lib, "comctl32.lib")

//-----------------------------------------------------------------------------
// Constants
//-----------------------------------------------------------------------------

#define IDC_BTN_SELECT   1001
#define IDC_EDIT_FILE    1002
#define IDC_EDIT_LOG     1003

static const wchar_t* APP_VERSION = L"1.0.0.0";
static const wchar_t* APP_TITLE = L"日志查看器 v1.0.0.0";
static const wchar_t* CLASS_NAME = L"LogViewerClass";

//-----------------------------------------------------------------------------
// Globals
//-----------------------------------------------------------------------------

static HWND g_hWnd = nullptr;
static HWND g_hBtnSelect = nullptr;
static HWND g_hEditFile = nullptr;
static HWND g_hEditLog = nullptr;
static HFONT g_hFont = nullptr;

//-----------------------------------------------------------------------------
// Functions
//-----------------------------------------------------------------------------

static std::wstring ReadLogFile(const wchar_t* encryptedPath) {
    // Get temp path
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    wcscat_s(tempPath, L"log_temp.txt");

    // Decrypt the file
    FileEncryption enc;
    if (!enc.DecryptFile(encryptedPath, tempPath)) {
        DeleteFileW(tempPath);
        return L"[-] 解密日志文件失败。请检查文件是否正确。\r\n";
    }

    // Read the decrypted file
    std::ifstream file(tempPath);
    if (!file.is_open()) {
        DeleteFileW(tempPath);
        return L"[-] 打开解密文件失败。\r\n";
    }

    std::string content((std::istreambuf_iterator<char>(file)),
                        std::istreambuf_iterator<char>());
    file.close();

    // Delete temp file
    DeleteFileW(tempPath);

    // Convert to wide string
    if (content.empty()) {
        return L"日志文件为空。\r\n";
    }

    int wlen = MultiByteToWideChar(CP_UTF8, 0, content.c_str(), -1, nullptr, 0);
    if (wlen <= 0) {
        return L"[-] 转换日志内容失败。\r\n";
    }

    std::wstring wContent(wlen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, content.c_str(), -1, &wContent[0], wlen);

    // Remove null terminator if present at end
    if (!wContent.empty() && wContent.back() == L'\0') {
        wContent.pop_back();
    }

    // Convert Unix line endings (\n) to Windows line endings (\r\n)
    std::wstring result;
    result.reserve(wContent.size() * 2);
    for (size_t i = 0; i < wContent.size(); i++) {
        if (wContent[i] == L'\n') {
            // Check if it's not already \r\n
            if (i == 0 || wContent[i - 1] != L'\r') {
                result += L'\r';
            }
        }
        result += wContent[i];
    }

    return result;
}

//-----------------------------------------------------------------------------
// Window Procedure
//-----------------------------------------------------------------------------

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        return 0;

    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_BTN_SELECT && HIWORD(wParam) == BN_CLICKED) {
            // Open file dialog
            OPENFILENAMEW ofn = {0};
            wchar_t szFile[MAX_PATH] = {0};

            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hWnd;
            ofn.lpstrFile = szFile;
            ofn.nMaxFile = MAX_PATH;
            ofn.lpstrFilter = L"日志文件 (*.log)\0*.log\0所有文件 (*.*)\0*.*\0";
            ofn.nFilterIndex = 1;
            ofn.lpstrTitle = L"选择日志文件";
            ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

            if (GetOpenFileNameW(&ofn)) {
                SetWindowTextW(g_hEditFile, szFile);

                // Read and decrypt log file
                std::wstring logContent = ReadLogFile(szFile);
                SetWindowTextW(g_hEditLog, logContent.c_str());
            }
        }
        return 0;

    case WM_SIZE: {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        int margin = 10;
        int btnH = 32;
        int editH = 24;
        int btnW = 100;

        // File selection row
        SetWindowPos(g_hEditFile, nullptr, margin, margin, w - margin*3 - btnW, editH, SWP_NOZORDER);
        SetWindowPos(g_hBtnSelect, nullptr, w - margin - btnW, margin, btnW, btnH, SWP_NOZORDER);

        // Log display area
        int logY = margin + editH + margin;
        SetWindowPos(g_hEditLog, nullptr, margin, logY,
                     w - margin*2, h - logY - margin, SWP_NOZORDER);
        return 0;
    }

    case WM_DESTROY:
        if (g_hFont) DeleteObject(g_hFont);
        PostQuitMessage(0);
        return 0;

    default:
        return DefWindowProc(hWnd, msg, wParam, lParam);
    }
}

//-----------------------------------------------------------------------------
// WinMain
//-----------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                    PWSTR pCmdLine, int nCmdShow) {

    // Init common controls
    INITCOMMONCONTROLSEX icex = { sizeof(icex), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icex);

    // Register window class
    WNDCLASSEX wc = {0};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = CLASS_NAME;
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wc.hIconSm = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassEx(&wc);

    // Create main window
    g_hWnd = CreateWindowEx(
        0, CLASS_NAME, APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 700, 600,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!g_hWnd) return 1;

    // Create font
    g_hFont = CreateFont(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    // Create file path edit box
    g_hEditFile = CreateWindowEx(
        WS_EX_CLIENTEDGE,
        L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_READONLY | ES_AUTOHSCROLL,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_EDIT_FILE, hInstance, nullptr
    );
    SendMessage(g_hEditFile, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create Select button
    g_hBtnSelect = CreateWindow(
        L"BUTTON", L"选择文件",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_BTN_SELECT, hInstance, nullptr
    );
    SendMessage(g_hBtnSelect, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create log display edit box
    g_hEditLog = CreateWindowEx(
        WS_EX_CLIENTEDGE,
        L"EDIT", L"请选择加密的日志文件以查看内容...\r\n",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_EDIT_LOG, hInstance, nullptr
    );
    SendMessage(g_hEditLog, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Show window
    ShowWindow(g_hWnd, nCmdShow);
    UpdateWindow(g_hWnd);

    // Trigger initial resize
    RECT rc;
    GetClientRect(g_hWnd, &rc);
    SendMessage(g_hWnd, WM_SIZE, 0, MAKELPARAM(rc.right, rc.bottom));

    // Message loop
    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
