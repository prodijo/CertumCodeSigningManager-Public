#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ws2tcpip.h>
#include <commdlg.h>
#include <commctrl.h>
#include <richedit.h>
#include <stdio.h>
#include <wchar.h>
#include <wctype.h>
#include <stdlib.h>
#include <string.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <strsafe.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <winscard.h>
#include <winver.h>

/* CNG provider name property; passed as a literal for SDK compatibility. */
#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>
#include "resource.h"

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Ncrypt.lib")
#pragma comment(lib, "Wintrust.lib")
#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "Uuid.lib")
#pragma comment(lib, "Winscard.lib")
#pragma comment(lib, "Version.lib")

#define ID_TOOL 101
#define ID_CERT 102
#define ID_TS 103
#define ID_LIST 104
#define ID_BROWSE 105
#define ID_ADD 106
#define ID_REMOVE 107
#define ID_CLEAR 108
#define ID_SIGN 109
#define ID_VERIFY 110
#define ID_STATUS 111
#define ID_DEFAULTS 112
#define ID_CERTCHECK 113
#define ID_ABOUT 40001
#define ID_RESULT_COPY 42001
#define ID_RESULT_LOG 42002
#define ID_RESULT_CLOSE 42003
#define ID_RESULT_EDIT 42004
#define ID_LOG_CHOOSE 40002
#define ID_LOG_OPEN 40003
#define ID_ADD_FOLDER 114
#define ID_CERT_SOURCE 115
#define ID_CERT_SOURCE_STATUS 117
#define TIMER_SIMPLYSIGN_STATUS 1
#define SIMPLYSIGN_STATUS_INTERVAL_MS 2000
#define ID_CERT_DETAILS 118
#define MAX_FILES 256
#define PATH_CAP 32768
#define LOG_MAX_BYTES (5ULL * 1024ULL * 1024ULL)
#define LOG_RETENTION_DAYS 90
#define LOG_ARCHIVE_MAX_BYTES (100ULL * 1024ULL * 1024ULL)
#define SIGNTOOL_TIMEOUT_MS (5UL * 60UL * 1000UL)
#define WM_APP_PROCESS_DONE (WM_APP + 41)
#define WM_APP_STATUS_TEXT (WM_APP + 42)
#define WM_APP_FILE_RESULT (WM_APP + 43)
#define WM_APP_SOURCE_CHECK_DONE (WM_APP + 44)
#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

static HINSTANCE g_hinst;
static HWND g_hwnd, g_tool, g_cert, g_ts, g_list, g_status, g_signStatus;
static HWND g_certSource, g_certSourceStatus, g_certSourceLabel;
static wchar_t g_certSourceDetails[8192] = L"Diagnostics have not been refreshed.";
static wchar_t g_files[MAX_FILES][PATH_CAP];
static int g_count;
static int g_fileResult[MAX_FILES]; /* 0=pending, 1=matching configured signer, 2=valid other signer, 3=valid identity unverified, -1=failed */
static const wchar_t* DEFAULT_TOOL_PATH = L"";
static const wchar_t* CERT_SHA1 = L"";
static const wchar_t* TS_URL = L"http://timestamp.digicert.com";
static const wchar_t* APP_VERSION = L"1.1.7";
/* Certificate-source preference selects the expected Windows certificate
   provider for pre-sign validation. SignTool uses the CSP/KSP bound to the
   SHA-1-selected certificate; this setting does not migrate or replace it.
   Keep the physical-card workflow covered by regression tests. */
static int g_certificateSource = 0; /* 0=Auto, 1=Physical Card, 2=SimplySign Cloud */
static int g_autoOperationSource = 0; /* Effective source for the current Auto Detect operation. */
static const wchar_t* SETTINGS_KEY = L"Software\\Certum\\CodeSigningManager";
static wchar_t g_lastFolder[PATH_CAP] = L"";
static wchar_t g_logFolder[PATH_CAP] = L"";
static BOOL g_manualToolPath = FALSE; /* FALSE = automatically select newest SDK SignTool. */

/* Large scratch buffers use static storage to avoid stack exhaustion.
   The batch operation runs on a worker thread; UI result presentation is posted
   back to the main window after processing completes. */
static wchar_t* g_resultText = NULL;
static HMODULE g_richEditModule = NULL;
static HANDLE g_processThread = NULL;
static volatile LONG g_processRunning = 0;
static BOOL g_processProducedResults = FALSE;
/* Set only while a SimplySign-backed signing batch is active. */
static volatile LONG g_cloudSigningActive = 0;
/* Expensive provider/private-key readiness checks run off the UI thread. */
static HANDLE g_sourceCheckThread = NULL;
static volatile LONG g_sourceCheckRunning = 0;
static volatile LONG g_cachedSigningSourceAvailable = 0;

/* Store only non-secret preferences. Never store a smart-card PIN or private key. */
static BOOL registry_read_string(HKEY key, const wchar_t* name, wchar_t* value, DWORD cch)
{
    if (!key || !name || !value || cch == 0 ||
        cch > MAXDWORD / sizeof(wchar_t))
        return FALSE;

    value[0] = L'\0';
    DWORD type = 0;
    DWORD bytes = cch * (DWORD)sizeof(wchar_t);
    LONG rc = RegQueryValueExW(key, name, NULL, &type, (BYTE*)value, &bytes);
    if (rc != ERROR_SUCCESS || type != REG_SZ ||
        bytes < sizeof(wchar_t) || bytes > cch * sizeof(wchar_t)) {
        value[0] = L'\0';
        return FALSE;
    }

    value[cch - 1] = L'\0';
    return TRUE;
}

static void registry_write_string(HKEY key, const wchar_t* name, const wchar_t* value)
{
    if (value)
        RegSetValueExW(key, name, 0, REG_SZ, (const BYTE*)value,
            (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)));
}

static BOOL registry_read_dword(HKEY key, const wchar_t* name, DWORD* value)
{
    DWORD type = 0, bytes = sizeof(*value);
    return RegQueryValueExW(key, name, NULL, &type, (BYTE*)value, &bytes) == ERROR_SUCCESS &&
        type == REG_DWORD && bytes == sizeof(*value);
}


static BOOL save_settings(void);
static BOOL text_contains_simplysign(const wchar_t* value);
static void status(const wchar_t* s);
static void update_configuration_status(void);
static void update_action_buttons(void);
static BOOL is_valid_http_url(const wchar_t* value);
static BOOL is_valid_sha1_thumbprint(const wchar_t* value);

static BOOL ensure_directory(const wchar_t* path)
{
    DWORD attrs = GetFileAttributesW(path);
    if (attrs != INVALID_FILE_ATTRIBUTES)
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (CreateDirectoryW(path, NULL)) return TRUE;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static BOOL get_default_log_folder(wchar_t* path, size_t cch)
{
    if (!path || cch == 0) return FALSE;
    path[0] = L'\0';
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA | CSIDL_FLAG_CREATE,
        NULL, SHGFP_TYPE_CURRENT, path))) return FALSE;

    size_t len = wcslen(path);
    if (len + 48 >= cch) return FALSE;
    if (len && path[len - 1] != L'\\') wcscat_s(path, cch, L"\\");
    wcscat_s(path, cch, L"CertumCodeSigningManager");
    if (!ensure_directory(path)) return FALSE;
    wcscat_s(path, cch, L"\\Logs");
    return ensure_directory(path);
}

static BOOL ensure_log_folder(void)
{
    if (!g_logFolder[0] &&
        !get_default_log_folder(g_logFolder, ARRAY_COUNT(g_logFolder)))
        return FALSE;
    return ensure_directory(g_logFolder);
}

static BOOL build_log_file_path(const wchar_t* name, wchar_t* path, size_t cch)
{
    if (!name || !path || cch == 0 || !ensure_log_folder()) return FALSE;
    return swprintf_s(path, cch, L"%ls\\%ls", g_logFolder, name) > 0;
}

static void open_log_folder(HWND owner)
{
    if (!ensure_log_folder()) {
        MessageBoxW(owner, L"The log folder could not be created or accessed.",
            L"Log folder", MB_OK | MB_ICONERROR);
        return;
    }
    HINSTANCE result = (HINSTANCE)ShellExecuteW(owner, L"open",
        g_logFolder, NULL, NULL, SW_SHOWNORMAL);
    if ((INT_PTR)result <= 32)
        MessageBoxW(owner, L"Windows could not open the log folder.",
            L"Log folder", MB_OK | MB_ICONWARNING);
}

static void choose_log_folder(HWND owner)
{
    if (!ensure_log_folder()) {
        MessageBoxW(owner, L"The current log folder is unavailable.",
            L"Log folder", MB_OK | MB_ICONWARNING);
        return;
    }

    BROWSEINFOW bi;
    ZeroMemory(&bi, sizeof(bi));
    bi.hwndOwner = owner;
    bi.lpszTitle = L"Select a folder for Certum log files";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;

    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;

    static wchar_t selected[PATH_CAP] = L"";
    BOOL ok = SHGetPathFromIDListW(pidl, selected);
    CoTaskMemFree(pidl);
    if (!ok || !selected[0]) return;

    if (!ensure_directory(selected)) {
        MessageBoxW(owner, L"The selected folder cannot be accessed.",
            L"Log folder", MB_OK | MB_ICONERROR);
        return;
    }

    wcscpy_s(g_logFolder, ARRAY_COUNT(g_logFolder), selected);
    if (!save_settings()) {
        MessageBoxW(owner,
            L"The log folder was changed for this session, but Windows could not save the setting. It may not be retained after restart.",
            L"Log folder setting warning", MB_OK | MB_ICONWARNING);
        return;
    }
    MessageBoxW(owner,
        L"The log folder has been changed and saved. New log entries will be saved there.",
        L"Log folder", MB_OK | MB_ICONINFORMATION);
}

/* The signed version resource must identify the original binary as SignTool.
   This prevents accepting an unrelated Microsoft-signed EXE merely renamed
   to signtool.exe. The resource is covered by the Authenticode signature. */
static BOOL has_signtool_original_filename(const wchar_t* path)
{
    DWORD ignored = 0;
    DWORD size = GetFileVersionInfoSizeW(path, &ignored);
    BYTE* versionData = NULL;
    VS_FIXEDFILEINFO* fixedInfo = NULL;
    UINT fixedInfoSize = 0;
    struct LANGANDCODEPAGE { WORD language; WORD codePage; };
    struct LANGANDCODEPAGE* translations = NULL;
    UINT translationBytes = 0;
    BOOL found = FALSE;

    if (!size) return FALSE;
    versionData = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
    if (!versionData) return FALSE;
    if (!GetFileVersionInfoW(path, 0, size, versionData)) goto cleanup;
    if (!VerQueryValueW(versionData, L"\\", (LPVOID*)&fixedInfo, &fixedInfoSize) ||
        !fixedInfo || fixedInfoSize < sizeof(VS_FIXEDFILEINFO) ||
        fixedInfo->dwSignature != 0xFEEF04BD) goto cleanup;
    if (!VerQueryValueW(versionData, L"\\VarFileInfo\\Translation",
        (LPVOID*)&translations, &translationBytes) ||
        !translations || translationBytes < sizeof(*translations)) goto cleanup;

    UINT count = translationBytes / sizeof(*translations);
    for (UINT i = 0; i < count; ++i) {
        wchar_t query[96];
        wchar_t* originalName = NULL;
        UINT chars = 0;
        if (FAILED(StringCchPrintfW(query, ARRAY_COUNT(query),
            L"\\StringFileInfo\\%04x%04x\\OriginalFilename",
            translations[i].language, translations[i].codePage))) continue;
        if (VerQueryValueW(versionData, query, (LPVOID*)&originalName, &chars) &&
            originalName && chars > 1 && _wcsicmp(originalName, L"signtool.exe") == 0) {
            found = TRUE;
            break;
        }
    }
cleanup:
    if (versionData) HeapFree(GetProcessHeap(), 0, versionData);
    return found;
}

/* Accept only a validly Authenticode-signed Microsoft SignTool binary. */
static BOOL signtool_has_microsoft_signature(const wchar_t* path)
{
    WINTRUST_FILE_INFO fileInfo;
    WINTRUST_DATA trustData;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG trustStatus;
    HCERTSTORE store = NULL;
    HCRYPTMSG message = NULL;
    DWORD encoding = 0, contentType = 0, formatType = 0;
    DWORD signerInfoSize = 0;
    PCMSG_SIGNER_INFO signerInfo = NULL;
    PCCERT_CONTEXT signerCert = NULL;
    BOOL trustedMicrosoftSigner = FALSE;
    wchar_t publisher[256];

    ZeroMemory(&fileInfo, sizeof(fileInfo));
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path;
    ZeroMemory(&trustData, sizeof(trustData));
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    trustStatus = WinVerifyTrust(NULL, &policy, &trustData);
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &policy, &trustData);
    if (trustStatus != ERROR_SUCCESS) return FALSE;

    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType,
        &formatType, &store, &message, NULL))
        goto cleanup;
    if (!message || !CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0,
        NULL, &signerInfoSize) || signerInfoSize == 0)
        goto cleanup;

    signerInfo = (PCMSG_SIGNER_INFO)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
        signerInfoSize);
    if (!signerInfo || !CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0,
        signerInfo, &signerInfoSize))
        goto cleanup;

    CERT_INFO certInfo;
    ZeroMemory(&certInfo, sizeof(certInfo));
    certInfo.Issuer = signerInfo->Issuer;
    certInfo.SerialNumber = signerInfo->SerialNumber;
    signerCert = CertFindCertificateInStore(store, encoding, 0,
        CERT_FIND_SUBJECT_CERT, &certInfo, NULL);
    if (!signerCert) goto cleanup;

    ZeroMemory(publisher, sizeof(publisher));
    if (CertGetNameStringW(signerCert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0, NULL, publisher, (DWORD)ARRAY_COUNT(publisher)) > 1 &&
        _wcsicmp(publisher, L"Microsoft Corporation") == 0)
        trustedMicrosoftSigner = TRUE;

cleanup:
    if (signerCert) CertFreeCertificateContext(signerCert);
    if (signerInfo) HeapFree(GetProcessHeap(), 0, signerInfo);
    if (message) CryptMsgClose(message);
    if (store) CertCloseStore(store, 0);
    return trustedMicrosoftSigner;
}

static BOOL path_is_signtool(const wchar_t* path)
{
    if (!path || !path[0]) return FALSE;
    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;
    DWORD attrs = GetFileAttributesW(path);
    if (_wcsicmp(base, L"signtool.exe") != 0 ||
        attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY))
        return FALSE;
    return signtool_has_microsoft_signature(path) &&
        has_signtool_original_filename(path);
}

static BOOL try_signtool_candidate(const wchar_t* path, wchar_t* result, size_t cch)
{
    if (!path_is_signtool(path) || !result || cch == 0) return FALSE;
    return SUCCEEDED(StringCchCopyW(result, cch, path));
}

static BOOL parse_sdk_version(const wchar_t* text, unsigned long parts[4])
{
    if (!text || !parts) return FALSE;
    unsigned long a = 0, b = 0, c = 0, d = 0;
    wchar_t tail = L'\0';
    if (swscanf_s(text, L"%lu.%lu.%lu.%lu%c", &a, &b, &c, &d, &tail, 1) != 4)
        return FALSE;
    parts[0] = a; parts[1] = b; parts[2] = c; parts[3] = d;
    return TRUE;
}

static BOOL sdk_version_is_newer(const wchar_t* candidate, const wchar_t* current)
{
    unsigned long a[4], b[4];
    if (!parse_sdk_version(candidate, a)) return FALSE;
    if (!parse_sdk_version(current, b)) return TRUE;
    for (int i = 0; i < 4; ++i) {
        if (a[i] != b[i]) return a[i] > b[i];
    }
    return FALSE;
}

static BOOL find_signtool_in_sdk_root_arch(const wchar_t* root, const wchar_t* arch,
    wchar_t* result, size_t cch)
{
    if (!root || !root[0] || !arch || !result || cch == 0) return FALSE;
    static wchar_t pattern[PATH_CAP], candidate[PATH_CAP];
    static wchar_t best[PATH_CAP], bestVersion[128];
    best[0] = L'\0';
    bestVersion[0] = L'\0';
    WIN32_FIND_DATAW data;
    HANDLE find;

    if (FAILED(StringCchPrintfW(pattern, ARRAY_COUNT(pattern), L"%ls\\bin\\*", root)))
        return FALSE;
    find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return FALSE;

    do {
        unsigned long versionParts[4];
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            data.cFileName[0] == L'.' || !parse_sdk_version(data.cFileName, versionParts))
            continue;
        if (FAILED(StringCchPrintfW(candidate, ARRAY_COUNT(candidate),
            L"%ls\\bin\\%ls\\%ls\\signtool.exe", root, data.cFileName, arch)) ||
            !path_is_signtool(candidate))
            continue;
        if (!bestVersion[0] || sdk_version_is_newer(data.cFileName, bestVersion)) {
            StringCchCopyW(best, ARRAY_COUNT(best), candidate);
            StringCchCopyW(bestVersion, ARRAY_COUNT(bestVersion), data.cFileName);
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);

    return best[0] && try_signtool_candidate(best, result, cch);
}

static BOOL find_signtool_in_sdk_root(const wchar_t* root, wchar_t* result, size_t cch)
{
    static wchar_t normalizedRoot[PATH_CAP];
    size_t rootLength;

    if (!root || !root[0] || !result || cch == 0)
        return FALSE;

    /* Remove trailing separators before appending SDK subdirectories.
       KitsRoot10 commonly already ends with a backslash. */
    if (FAILED(StringCchCopyW(normalizedRoot, ARRAY_COUNT(normalizedRoot), root)))
        return FALSE;

    rootLength = wcslen(normalizedRoot);
    while (rootLength > 0 &&
        (normalizedRoot[rootLength - 1] == L'\\' || normalizedRoot[rootLength - 1] == L'/'))
    {
        normalizedRoot[--rootLength] = L'\0';
    }

    if (rootLength == 0)
        return FALSE;

    /* Prefer x86 SignTool for this application's supported signing workflow.
       Fall back to x64 only when no valid x86 copy is installed. */
    if (find_signtool_in_sdk_root_arch(normalizedRoot, L"x86", result, cch)) return TRUE;
    if (find_signtool_in_sdk_root_arch(normalizedRoot, L"x64", result, cch)) return TRUE;

    static wchar_t candidate[PATH_CAP];
    if (SUCCEEDED(StringCchPrintfW(candidate, ARRAY_COUNT(candidate),
        L"%ls\\bin\\x86\\signtool.exe", normalizedRoot)) &&
        try_signtool_candidate(candidate, result, cch)) return TRUE;
    return FALSE;
}

static BOOL discover_signtool(wchar_t* result, size_t cch)
{
    if (!result || cch == 0) return FALSE;
    result[0] = L'\0';

    /* First use the Windows SDK installation root registered by the installer. */
    HKEY key = NULL;
    static wchar_t sdkRoot[PATH_CAP];
    sdkRoot[0] = L'\0';
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots", 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
        registry_read_string(key, L"KitsRoot10", sdkRoot, ARRAY_COUNT(sdkRoot));
        RegCloseKey(key);
        if (find_signtool_in_sdk_root(sdkRoot, result, cch)) return TRUE;
    }

    /* Check standard installation roots as a fallback. */
    static wchar_t base[PATH_CAP];
    DWORD n = GetEnvironmentVariableW(L"ProgramFiles(x86)", base, (DWORD)ARRAY_COUNT(base));
    if (n > 0 && n < ARRAY_COUNT(base)) {
        if (SUCCEEDED(StringCchCatW(base, ARRAY_COUNT(base), L"\\Windows Kits\\10")) &&
            find_signtool_in_sdk_root(base, result, cch)) return TRUE;
    }
    n = GetEnvironmentVariableW(L"ProgramFiles", base, (DWORD)ARRAY_COUNT(base));
    if (n > 0 && n < ARRAY_COUNT(base)) {
        static wchar_t sdkPath[PATH_CAP];
        if (SUCCEEDED(StringCchPrintfW(sdkPath, ARRAY_COUNT(sdkPath), L"%ls\\Windows Kits\\10", base)) &&
            find_signtool_in_sdk_root(sdkPath, result, cch)) return TRUE;
    }

    /* Finally allow a SignTool installation already exposed through PATH. */
    if (SearchPathW(NULL, L"signtool.exe", NULL, (DWORD)cch, result, NULL) > 0 &&
        path_is_signtool(result)) return TRUE;
    result[0] = L'\0';
    return FALSE;
}

static const wchar_t* certificate_sha1_setting_name(int source)
{
    if (source == 1) return L"CertificateSHA1_Physical";
    if (source == 2) return L"CertificateSHA1_SimplySign";
    return L"CertificateSHA1";
}

static BOOL read_certificate_sha1_for_source(HKEY key, int source,
    wchar_t* value, DWORD cch)
{
    /* Registry contents are untrusted input: validate before exposing them
       to the UI or any certificate-selection path. */
    if (registry_read_string(key, certificate_sha1_setting_name(source), value, cch) &&
        is_valid_sha1_thumbprint(value))
        return TRUE;

    value[0] = L'\0';
    /* Auto Detect retains the legacy shared setting, but it is validated too. */
    if (source == 0 && registry_read_string(key, L"CertificateSHA1", value, cch) &&
        is_valid_sha1_thumbprint(value))
        return TRUE;

    value[0] = L'\0';
    return FALSE;
}

static void load_certificate_sha1_for_source(int source)
{
    HKEY key = NULL;
    static wchar_t value[PATH_CAP];
    value[0] = L'\0';
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SETTINGS_KEY, 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
        read_certificate_sha1_for_source(key, source, value, ARRAY_COUNT(value));
        RegCloseKey(key);
    }
    SetWindowTextW(g_cert, value);
}

static void load_settings(void)
{
    HKEY key = NULL;
    LONG openResult = RegOpenKeyExW(HKEY_CURRENT_USER, SETTINGS_KEY, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
    static wchar_t value[PATH_CAP];
    if (openResult == ERROR_SUCCESS) {
        if (registry_read_string(key, L"SignToolPath", value, ARRAY_COUNT(value)) && path_is_signtool(value))
            SetWindowTextW(g_tool, value);
        if (registry_read_string(key, L"SignToolPathMode", value, ARRAY_COUNT(value)))
            g_manualToolPath = (_wcsicmp(value, L"Manual") == 0);
        if (registry_read_string(key, L"TimestampURL", value, ARRAY_COUNT(value))) {
            if (is_valid_http_url(value)) {
                SetWindowTextW(g_ts, value);
            }
            else {
                /* Replace invalid persisted data, not merely ignore it. */
                DWORD defaultBytes = (DWORD)((wcslen(TS_URL) + 1) * sizeof(wchar_t));
                RegSetValueExW(key, L"TimestampURL", 0, REG_SZ,
                    (const BYTE*)TS_URL, defaultBytes);
                SetWindowTextW(g_ts, TS_URL);
            }
        }
        else {
            SetWindowTextW(g_ts, TS_URL);
        }
        {
            DWORD source = 0;
            if (registry_read_dword(key, L"CertificateSource", &source) && source <= 2)
                g_certificateSource = (int)source;
            if (g_certSource) SendMessageW(g_certSource, CB_SETCURSEL, (WPARAM)g_certificateSource, 0);
            if (!read_certificate_sha1_for_source(key, g_certificateSource, value, ARRAY_COUNT(value))) {
                /* One-time migration: assign the legacy SHA-1 to the currently selected mode. */
                if (registry_read_string(key, L"CertificateSHA1", value, ARRAY_COUNT(value)) &&
                    is_valid_sha1_thumbprint(value)) {
                    const wchar_t* migratedName = certificate_sha1_setting_name(g_certificateSource);
                    RegSetValueExW(key, migratedName, 0, REG_SZ, (const BYTE*)value,
                        (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)));
                }
            }
            if (value[0]) SetWindowTextW(g_cert, value);
        }
        if (registry_read_string(key, L"LastFolder", g_lastFolder, ARRAY_COUNT(g_lastFolder))) {
            DWORD attrs = GetFileAttributesW(g_lastFolder);
            if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY))
                g_lastFolder[0] = L'\0';
        }
        registry_read_string(key, L"LogFolder", g_logFolder, ARRAY_COUNT(g_logFolder));
        RegCloseKey(key);
    }

    {
        static wchar_t savedTool[PATH_CAP];
        static wchar_t discovered[PATH_CAP];
        savedTool[0] = L'\0';
        discovered[0] = L'\0';
        BOOL settingsSaved;

        GetWindowTextW(g_tool, savedTool, (int)ARRAY_COUNT(savedTool));
        if (!g_manualToolPath || !path_is_signtool(savedTool)) {
            if (discover_signtool(discovered, ARRAY_COUNT(discovered))) {
                SetWindowTextW(g_tool, discovered);
                g_manualToolPath = FALSE;
            }
            else if (!path_is_signtool(savedTool)) {
                SetWindowTextW(g_tool, L"");
                g_manualToolPath = FALSE;
            }
        }

        /* Persist the selected automatic/manual path and mode in HKCU. */
        settingsSaved = save_settings();
        /* Report both SignTool and certificate configuration on first startup. */
        if (settingsSaved)
            update_configuration_status();
        else
            status(L"Warning: settings could not be saved. Check the SignTool and certificate SHA-1 fields.");
    }

    if (g_logFolder[0]) {
        DWORD attrs = GetFileAttributesW(g_logFolder);
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY))
            g_logFolder[0] = L'\0';
    }
    if (!g_logFolder[0])
        get_default_log_folder(g_logFolder, ARRAY_COUNT(g_logFolder));
}

static BOOL save_settings(void)
{
    HKEY key = NULL;
    DWORD disposition = 0;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, SETTINGS_KEY, 0, NULL, 0,
        KEY_SET_VALUE, NULL, &key, &disposition);
    if (rc != ERROR_SUCCESS) {
        if (g_status) status(L"Warning: application settings could not be saved to the Windows registry.");
        return FALSE;
    }

    BOOL ok = TRUE;
    static wchar_t value[PATH_CAP];

    GetWindowTextW(g_tool, value, (int)ARRAY_COUNT(value));
    if (RegSetValueExW(key, L"SignToolPath", 0, REG_SZ, (const BYTE*)value,
        (DWORD)((wcslen(value) + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) ok = FALSE;
    {
        const wchar_t* mode = g_manualToolPath ? L"Manual" : L"Auto";
        if (RegSetValueExW(key, L"SignToolPathMode", 0, REG_SZ, (const BYTE*)mode,
            (DWORD)((wcslen(mode) + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) ok = FALSE;
    }

    GetWindowTextW(g_cert, value, (int)ARRAY_COUNT(value));
    if (value[0] == L'\0' || is_valid_sha1_thumbprint(value)) {
        const wchar_t* activeName = certificate_sha1_setting_name(g_certificateSource);
        DWORD valueBytes = (DWORD)((wcslen(value) + 1) * sizeof(wchar_t));
        if (RegSetValueExW(key, activeName, 0, REG_SZ, (const BYTE*)value, valueBytes) != ERROR_SUCCESS)
            ok = FALSE;
        /* Keep the legacy value synchronized for backward compatibility. */
        if (RegSetValueExW(key, L"CertificateSHA1", 0, REG_SZ, (const BYTE*)value, valueBytes) != ERROR_SUCCESS)
            ok = FALSE;
    }
    else {
        /* Reject malformed UI input without treating the settings save as a registry failure.
           The previously persisted valid value is deliberately left unchanged. */
    }

    GetWindowTextW(g_ts, value, (int)ARRAY_COUNT(value));
    if (value[0] == L'\0' || !is_valid_http_url(value)) {
        /* Never preserve a rejected URL in HKCU. Restore the known-good default. */
        wcscpy_s(value, ARRAY_COUNT(value), TS_URL);
        SetWindowTextW(g_ts, TS_URL);
    }
    if (RegSetValueExW(key, L"TimestampURL", 0, REG_SZ, (const BYTE*)value,
        (DWORD)((wcslen(value) + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) ok = FALSE;

    {
        DWORD source = (DWORD)g_certificateSource;
        if (RegSetValueExW(key, L"CertificateSource", 0, REG_DWORD,
            (const BYTE*)&source, sizeof(source)) != ERROR_SUCCESS) ok = FALSE;
    }

    const wchar_t* names[] = { L"LastFolder", L"LogFolder" };
    const wchar_t* values[] = { g_lastFolder, g_logFolder };
    for (int i = 0; i < 2; ++i) {
        if (RegSetValueExW(key, names[i], 0, REG_SZ, (const BYTE*)values[i],
            (DWORD)((wcslen(values[i]) + 1) * sizeof(wchar_t))) != ERROR_SUCCESS)
            ok = FALSE;
    }

    WINDOWPLACEMENT placement = { sizeof(placement) };
    if (g_hwnd && GetWindowPlacement(g_hwnd, &placement)) {
        RECT r = placement.rcNormalPosition;
        DWORD x = (DWORD)r.left, y = (DWORD)r.top;
        DWORD width = (DWORD)(r.right - r.left), height = (DWORD)(r.bottom - r.top);
        if (RegSetValueExW(key, L"WindowX", 0, REG_DWORD, (const BYTE*)&x, sizeof(x)) != ERROR_SUCCESS) ok = FALSE;
        if (RegSetValueExW(key, L"WindowY", 0, REG_DWORD, (const BYTE*)&y, sizeof(y)) != ERROR_SUCCESS) ok = FALSE;
        if (RegSetValueExW(key, L"WindowWidth", 0, REG_DWORD, (const BYTE*)&width, sizeof(width)) != ERROR_SUCCESS) ok = FALSE;
        if (RegSetValueExW(key, L"WindowHeight", 0, REG_DWORD, (const BYTE*)&height, sizeof(height)) != ERROR_SUCCESS) ok = FALSE;
    }

    RegCloseKey(key);
    if (!ok && g_status)
        status(L"Warning: some application settings could not be saved to the Windows registry.");
    return ok;
}

static void restore_window_placement(HWND hwnd)
{
    HKEY key = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SETTINGS_KEY, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return;
    // Safe defaults prevent uninitialized values if registry reads fail.
    DWORD x = 0, y = 0, width = 1040, height = 700;
    BOOL valid = registry_read_dword(key, L"WindowX", &x) &&
        registry_read_dword(key, L"WindowY", &y) &&
        registry_read_dword(key, L"WindowWidth", &width) &&
        registry_read_dword(key, L"WindowHeight", &height);
    RegCloseKey(key);
    if (!valid || width < 796 || height < 579 || width > 10000 || height > 10000)
        return;

    RECT work = { 0 };
    POINT pt = { (LONG)x, (LONG)y };
    HMONITOR monitor = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi = { sizeof(mi) };
    if (GetMonitorInfoW(monitor, &mi))
    {
        work = mi.rcWork;
        if ((LONG)x > work.right - 100 || (LONG)x + (LONG)width < work.left + 100 ||
            (LONG)y > work.bottom - 50 || (LONG)y + (LONG)height < work.top + 50)
        {
            x = (DWORD)(work.left + 30);
            y = (DWORD)(work.top + 30);
        }
    }
    SetWindowPos(hwnd, NULL, (int)x, (int)y, (int)width, (int)height,
        SWP_NOZORDER | SWP_NOACTIVATE);
}

/* SetWindowTextW marshals WM_SETTEXT to the status control's owning UI thread. */
static void status(const wchar_t* s)
{
    if (!g_status || !s) return;
    /* Worker threads must never update a Win32 control directly. */
    if (GetCurrentThreadId() != GetWindowThreadProcessId(g_hwnd, NULL)) {
        size_t bytes = (wcslen(s) + 1) * sizeof(wchar_t);
        wchar_t* copy = (wchar_t*)HeapAlloc(GetProcessHeap(), 0, bytes);
        if (copy) {
            memcpy(copy, s, bytes);
            if (!PostMessageW(g_hwnd, WM_APP_STATUS_TEXT, 0, (LPARAM)copy))
                HeapFree(GetProcessHeap(), 0, copy);
        }
        return;
    }
    SetWindowTextW(g_status, s);
}

static void restore_default_settings(void)
{
    BOOL signtoolFound;
    g_manualToolPath = FALSE;
    g_certificateSource = 0;
    if (g_certSource) SendMessageW(g_certSource, CB_SETCURSEL, 0, 0);
    static wchar_t discoveredTool[PATH_CAP];
    discoveredTool[0] = L'\0';
    signtoolFound = discover_signtool(discoveredTool, ARRAY_COUNT(discoveredTool));
    if (signtoolFound)
        SetWindowTextW(g_tool, discoveredTool);
    else
        SetWindowTextW(g_tool, L"");
    SetWindowTextW(g_cert, CERT_SHA1);
    SetWindowTextW(g_ts, TS_URL);
    g_lastFolder[0] = L'\0';
    if (!get_default_log_folder(g_logFolder, ARRAY_COUNT(g_logFolder))) {
        status(signtoolFound
            ? L"Defaults restored, but the default log folder could not be created."
            : L"Defaults partly restored: SignTool.exe was not found and the default log folder could not be created.");
        save_settings();
        return;
    }
    if (!save_settings()) {
        status(L"Defaults restored for this session, but some settings could not be saved to the registry.");
        return;
    }
    update_configuration_status();
}

typedef struct FILE_ADD_COUNTS {
    UINT added;
    UINT duplicates;
    UINT invalid;
    UINT limit;
    UINT emptyFolders;
    UINT noSupportedFiles;
} FILE_ADD_COUNTS;

typedef enum FILE_SIGNATURE_STATE {
    FILE_SIG_UNSIGNED = 0,
    FILE_SIG_MATCHING_CERT,
    FILE_SIG_OTHER_CERT,
    FILE_SIG_INDETERMINATE
} FILE_SIGNATURE_STATE;

/* Shared extension filter for file picker, folder scan and Explorer drag/drop. */
static BOOL is_signable_file(const wchar_t* path);

static BOOL add_one_file(const wchar_t* path, FILE_ADD_COUNTS* counts)
{
    if (!path || !path[0]) { if (counts) ++counts->invalid; return FALSE; }
    /* Reject shortcuts and all unsupported extensions regardless of how the
       path entered the list. This is the final shared validation gate. */
    if (!is_signable_file(path)) { if (counts) ++counts->invalid; return FALSE; }
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        if (counts) ++counts->invalid;
        return FALSE;
    }
    for (int i = 0; i < g_count; ++i) {
        if (_wcsicmp(g_files[i], path) == 0) {
            if (counts) ++counts->duplicates;
            return FALSE;
        }
    }
    if (g_count >= MAX_FILES) {
        if (counts) ++counts->limit;
        return FALSE;
    }
    if (wcscpy_s(g_files[g_count], PATH_CAP, path) != 0) {
        if (counts) ++counts->invalid;
        return FALSE;
    }
    LRESULT added = SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)path);
    if (added == LB_ERR || added == LB_ERRSPACE) {
        g_files[g_count][0] = L'\0';
        if (counts) ++counts->invalid;
        return FALSE;
    }
    ++g_count;
    if (counts) ++counts->added;
    update_action_buttons();
    return TRUE;
}

static BOOL normalize_sha1(const wchar_t* input, wchar_t output[41])
{
    if (!input || !output) return FALSE;
    size_t n = 0;
    for (const wchar_t* p = input; *p; ++p) {
        if (*p == L' ' || *p == L':' || *p == L'-') continue;
        /* SHA-1 thumbprints must contain ASCII hexadecimal characters only. */
        if (!((*p >= L'0' && *p <= L'9') ||
            (*p >= L'a' && *p <= L'f') ||
            (*p >= L'A' && *p <= L'F')) || n >= 40)
            return FALSE;
        output[n++] = (*p >= L'a' && *p <= L'f') ?
            (wchar_t)(*p - (L'a' - L'A')) : *p;
    }
    if (n != 40) return FALSE;
    output[40] = L'\0';
    return TRUE;
}

static BOOL parse_sha1(const wchar_t* input, BYTE hash[20])
{
    wchar_t hex[41];
    if (!normalize_sha1(input, hex)) return FALSE;

    for (int i = 0; i < 20; ++i)
    {
        wchar_t pair[3] = { hex[i * 2], hex[i * 2 + 1], 0 };
        wchar_t* end = NULL;
        unsigned long value = wcstoul(pair, &end, 16);
        if (!end || *end != L'\0' || value > 255)
            return FALSE;
        hash[i] = (BYTE)value;
    }
    return TRUE;
}

/* Stop signing before invoking SignTool when the selected certificate is
   outside its validity period. Timestamping does not make an expired
   certificate eligible for a new signing operation. */
static BOOL validate_signing_certificate_time(const wchar_t* thumbprint)
{
    BYTE hash[20];
    if (!parse_sha1(thumbprint, hash)) {
        MessageBoxW(g_hwnd,
            L"The signing certificate SHA-1 thumbprint is invalid. No signing was started.",
            L"Certificate validity check", MB_OK | MB_ICONWARNING);
        return FALSE;
    }

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG |
        CERT_STORE_READONLY_FLAG, L"MY");
    if (!store) {
        MessageBoxW(g_hwnd,
            L"The current-user Personal certificate store could not be opened. Signing was stopped.",
            L"Certificate validity check", MB_OK | MB_ICONERROR);
        return FALSE;
    }

    CRYPT_HASH_BLOB blob;
    blob.cbData = sizeof(hash);
    blob.pbData = hash;
    PCCERT_CONTEXT cert = CertFindCertificateInStore(store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
        CERT_FIND_SHA1_HASH, &blob, NULL);
    CertCloseStore(store, 0);

    if (!cert) {
        MessageBoxW(g_hwnd,
            L"The configured signing certificate was not found in Current User\\Personal (MY).\r\n\r\n"
            L"Refresh the certificate status and check the SHA-1 thumbprint. No signing was started.",
            L"Certificate validity check", MB_OK | MB_ICONWARNING);
        return FALSE;
    }

    LONG timeState = CertVerifyTimeValidity(NULL, cert->pCertInfo);
    CertFreeCertificateContext(cert);

    if (timeState < 0) {
        MessageBoxW(g_hwnd,
            L"The selected signing certificate is not yet valid.\r\n\r\n"
            L"Signing was stopped. Check the certificate's Not Before date and the system clock.",
            L"Certificate not yet valid", MB_OK | MB_ICONWARNING);
        return FALSE;
    }
    if (timeState > 0) {
        MessageBoxW(g_hwnd,
            L"The selected signing certificate has expired.\r\n\r\n"
            L"Signing was stopped before SignTool was started. A timestamp does not allow an expired certificate to create a new signature.",
            L"Certificate expired", MB_OK | MB_ICONWARNING);
        return FALSE;
    }

    return TRUE;
}

static void check_certificate(void)
{
    wchar_t thumbprint[128];
    BYTE hash[20];
    GetWindowTextW(g_cert, thumbprint, (int)ARRAY_COUNT(thumbprint));

    if (!parse_sha1(thumbprint, hash))
    {
        MessageBoxW(g_hwnd,
            L"Enter a valid certificate SHA-1 thumbprint containing 40 hexadecimal digits. Spaces, colons and hyphens are allowed as separators.",
            L"Certificate check", MB_OK | MB_ICONWARNING);
        return;
    }

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG |
        CERT_STORE_READONLY_FLAG, L"MY");

    if (!store)
    {
        MessageBoxW(g_hwnd, L"Could not open the current-user certificate store.",
            L"Certificate check", MB_OK | MB_ICONERROR);
        return;
    }

    CRYPT_HASH_BLOB blob;
    blob.cbData = sizeof(hash);
    blob.pbData = hash;

    PCCERT_CONTEXT cert = CertFindCertificateInStore(store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
        CERT_FIND_SHA1_HASH, &blob, NULL);

    if (!cert)
    {
        CertCloseStore(store, 0);
        MessageBoxW(g_hwnd,
            L"No matching certificate was found in the current-user Personal store (MY).\r\n\r\n"
            L"Insert the Certum token and check that its certificate is visible in Windows.",
            L"Certificate check", MB_OK | MB_ICONWARNING);
        return;
    }

    wchar_t subject[512] = L"(unknown)";
    wchar_t issuer[512] = L"(unknown)";
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL,
        subject, (DWORD)ARRAY_COUNT(subject));
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_NAME_ISSUER_FLAG, NULL, issuer, (DWORD)ARRAY_COUNT(issuer));

    SYSTEMTIME notBefore = { 0 }, notAfter = { 0 };
    FileTimeToSystemTime(&cert->pCertInfo->NotBefore, &notBefore);
    FileTimeToSystemTime(&cert->pCertInfo->NotAfter, &notAfter);

    DWORD ekuSize = 0;
    BOOL hasCodeSigningEku = FALSE;
    if (CertGetEnhancedKeyUsage(cert, 0, NULL, &ekuSize))
    {
        PCERT_ENHKEY_USAGE eku = (PCERT_ENHKEY_USAGE)LocalAlloc(LPTR, ekuSize);
        if (eku && CertGetEnhancedKeyUsage(cert, 0, eku, &ekuSize))
        {
            for (DWORD i = 0; i < eku->cUsageIdentifier; ++i)
                if (strcmp(eku->rgpszUsageIdentifier[i], szOID_PKIX_KP_CODE_SIGNING) == 0)
                    hasCodeSigningEku = TRUE;
        }
        if (eku) LocalFree(eku);
    }

    LONG timeState = CertVerifyTimeValidity(NULL, cert->pCertInfo);
    BOOL currentlyValid = (timeState == 0);
    wchar_t report[2048];
    swprintf_s(report, ARRAY_COUNT(report),
        L"CERTIFICATE FOUND\r\nStore: Current User\\Personal (MY)\r\n\r\n"
        L"SUBJECT\r\n%ls\r\n\r\nISSUER\r\n%ls\r\n\r\n"
        L"VALIDITY PERIOD\r\nFrom: %04u-%02u-%02u\r\nUntil: %04u-%02u-%02u\r\n\r\n"
        L"STATUS: %ls\r\nCode Signing purpose (EKU): %ls\r\n\r\n"
        L"Note: this check does not perform a full trust-chain or revocation check, "
        L"and does not test access to the smart-card private key.",
        subject, issuer,
        notBefore.wYear, notBefore.wMonth, notBefore.wDay,
        notAfter.wYear, notAfter.wMonth, notAfter.wDay,
        currentlyValid ? L"Currently valid" : (timeState < 0 ? L"Not yet valid" : L"Expired"),
        hasCodeSigningEku ? L"Present" : L"Not confirmed");

    MessageBoxW(g_hwnd, report, L"Certificate details",
        currentlyValid && hasCodeSigningEku ? MB_OK | MB_ICONINFORMATION : MB_OK | MB_ICONWARNING);

    CertFreeCertificateContext(cert);
    CertCloseStore(store, 0);
}

#define ABOUT_CLASS L"CertumCSMAbout"

static HWND about_add_row(HWND parent, HINSTANCE instance,
    const wchar_t* text, int x, int y, int width, int height,
    DWORD style, BOOL bold)
{
    HWND row = CreateWindowExW(0, L"STATIC", text,
        WS_CHILD | WS_VISIBLE | style,
        x, y, width, height, parent, NULL, instance, NULL);
    if (row && bold)
    {
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        SendMessageW(row, WM_SETFONT, (WPARAM)font, TRUE);
    }
    return row;
}

static LRESULT CALLBACK about_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m)
    {
    case WM_CREATE:
    {
        HINSTANCE instance = (HINSTANCE)GetWindowLongPtrW(h, GWLP_HINSTANCE);
        HICON icon = (HICON)LoadImageW(instance, MAKEINTRESOURCEW(IDI_ICON1),
            IMAGE_ICON, 64, 64, LR_DEFAULTCOLOR | LR_SHARED);

        HWND iconControl = CreateWindowExW(0, L"STATIC", L"",
            WS_CHILD | WS_VISIBLE | SS_ICON,
            28, 24, 64, 64, h, NULL, instance, NULL);
        if (iconControl && icon)
            SendMessageW(iconControl, STM_SETICON, (WPARAM)icon, 0);

        about_add_row(h, instance, L"Certum Code Signing Manager",
            112, 26, 420, 32, SS_LEFT | SS_CENTERIMAGE, TRUE);
        wchar_t versionText[64];
        swprintf_s(versionText, ARRAY_COUNT(versionText), L"Version %ls", APP_VERSION);
        about_add_row(h, instance, versionText,
            112, 58, 420, 26, SS_LEFT | SS_CENTERIMAGE, TRUE);

        about_add_row(h, instance, L"ABOUT",
            28, 112, 520, 26, SS_LEFT | SS_CENTERIMAGE, TRUE);
        about_add_row(h, instance, L"Developed by Jorma Rodionoff",
            28, 150, 520, 26, SS_LEFT | SS_CENTERIMAGE, TRUE);
        about_add_row(h, instance,
            L"Copyright \u00A9 2026 Jorma Rodionoff. Licensed under the MIT License.",
            28, 182, 520, 26, SS_LEFT | SS_CENTERIMAGE, FALSE);

        about_add_row(h, instance,
            L"Developed using Microsoft Visual Studio and the C programming language.",
            28, 226, 520, 38, SS_LEFT, FALSE);
        about_add_row(h, instance,
            L"Built for Microsoft Windows using native Win32 APIs and Microsoft SignTool.",
            28, 270, 520, 38, SS_LEFT, FALSE);

        about_add_row(h, instance,
            L"Code signing and digital signature verification utility.",
            28, 326, 520, 26, SS_LEFT | SS_CENTERIMAGE, FALSE);
        about_add_row(h, instance,
            L"Open-source software: see the LICENSE file (MIT License).",
            28, 358, 520, 26, SS_LEFT | SS_CENTERIMAGE, FALSE);

        CreateWindowExW(0, L"BUTTON", L"OK",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            466, 414, 82, 30, h, (HMENU)(INT_PTR)IDOK, instance, NULL);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) { DestroyWindow(h); return 0; }
        break;
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void show_about(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = about_proc;
    wc.hInstance = g_hinst;
    wc.lpszClassName = ABOUT_CLASS;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    if (!GetClassInfoW(g_hinst, ABOUT_CLASS, &wc))
        RegisterClassW(&wc);

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
        ABOUT_CLASS, L"About Certum Code Signing Manager",
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 590, 500,
        g_hwnd, NULL, g_hinst, NULL);
    if (!dlg) return;
    HICON appIcon = (HICON)LoadImageW(g_hinst, MAKEINTRESOURCEW(IDI_ICON1),
        IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
    if (appIcon) {
        SendMessageW(dlg, WM_SETICON, ICON_BIG, (LPARAM)appIcon);
        SendMessageW(dlg, WM_SETICON, ICON_SMALL, (LPARAM)appIcon);
    }

    RECT owner, wr;
    GetWindowRect(g_hwnd, &owner);
    GetWindowRect(dlg, &wr);
    int x = owner.left + ((owner.right - owner.left) - (wr.right - wr.left)) / 2;
    int y = owner.top + ((owner.bottom - owner.top) - (wr.bottom - wr.top)) / 2;
    SetWindowPos(dlg, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    EnableWindow(g_hwnd, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);

    MSG msg;
    while (IsWindow(dlg) && GetMessageW(&msg, NULL, 0, 0) > 0)
    {
        if (!IsDialogMessageW(dlg, &msg))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(g_hwnd, TRUE);
    SetActiveWindow(g_hwnd);
}

static void csv_write_field(FILE* f, const wchar_t* value)
{
    fputwc(L'"', f);
    if (value)
    {
        for (const wchar_t* p = value; *p; ++p)
        {
            if (*p == L'"') fputwc(L'"', f);
            /* Keep every record on one physical CSV line. */
            if (*p == L'\r' || *p == L'\n' || *p == L'\t')
            {
                if (*p == L'\r' && p[1] == L'\n') ++p;
                fputws(L" | ", f);
            }
            else
                fputwc(*p, f);
        }
    }
    fputwc(L'"', f);
}

static const wchar_t* result_file_name(const wchar_t* path);


static BOOL archive_one_log(const wchar_t* fileName, const wchar_t* extension)
{
    static wchar_t source[PATH_CAP], archiveDir[PATH_CAP], destination[PATH_CAP];
    if (!build_log_file_path(fileName, source, ARRAY_COUNT(source))) return FALSE;

    DWORD attrs = GetFileAttributesW(source);
    if (attrs == INVALID_FILE_ATTRIBUTES)
        return GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return FALSE;

    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(source, GetFileExInfoStandard, &data)) return FALSE;
    ULARGE_INTEGER size;
    size.HighPart = data.nFileSizeHigh; size.LowPart = data.nFileSizeLow;

    SYSTEMTIME nowLocal, fileUtc, fileLocal;
    GetLocalTime(&nowLocal);
    if (!FileTimeToSystemTime(&data.ftLastWriteTime, &fileUtc) ||
        !SystemTimeToTzSpecificLocalTime(NULL, &fileUtc, &fileLocal)) return FALSE;

    BOOL monthChanged = fileLocal.wYear != nowLocal.wYear || fileLocal.wMonth != nowLocal.wMonth;
    if (!monthChanged && size.QuadPart < LOG_MAX_BYTES) return TRUE;

    if (swprintf_s(archiveDir, ARRAY_COUNT(archiveDir), L"%ls\\Archive", g_logFolder) < 0 ||
        !ensure_directory(archiveDir)) return FALSE;

    SYSTEMTIME stamp; GetLocalTime(&stamp);
    const wchar_t* base = wcsstr(fileName, L"Release") ? L"CertumReleaseLog" : L"CertumTechnicalLog";
    wchar_t baseName[180];
    swprintf_s(baseName, ARRAY_COUNT(baseName), L"%ls_%04u-%02u-%02u_%02u-%02u-%02u.%ls",
        base, stamp.wYear, stamp.wMonth, stamp.wDay, stamp.wHour, stamp.wMinute, stamp.wSecond, extension);
    if (swprintf_s(destination, ARRAY_COUNT(destination), L"%ls\\%ls", archiveDir, baseName) < 0)
        return FALSE;

    for (unsigned suffix = 1; GetFileAttributesW(destination) != INVALID_FILE_ATTRIBUTES; ++suffix) {
        if (suffix > 999) return FALSE;
        swprintf_s(baseName, ARRAY_COUNT(baseName),
            L"%ls_%04u-%02u-%02u_%02u-%02u-%02u_%u.%ls",
            base, stamp.wYear, stamp.wMonth, stamp.wDay, stamp.wHour, stamp.wMinute, stamp.wSecond,
            suffix, extension);
        if (swprintf_s(destination, ARRAY_COUNT(destination), L"%ls\\%ls", archiveDir, baseName) < 0)
            return FALSE;
    }
    return MoveFileExW(source, destination, MOVEFILE_WRITE_THROUGH);
}

static BOOL maintain_log_archive(void)
{
    static wchar_t archiveDir[PATH_CAP], pattern[PATH_CAP];
    if (!ensure_log_folder()) return FALSE;
    if (swprintf_s(archiveDir, ARRAY_COUNT(archiveDir), L"%ls\\Archive", g_logFolder) < 0 ||
        !ensure_directory(archiveDir)) return FALSE;

    if (!archive_one_log(L"CertumReleaseLog.csv", L"csv") ||
        !archive_one_log(L"CertumTechnicalLog.txt", L"txt")) return FALSE;

    if (swprintf_s(pattern, ARRAY_COUNT(pattern), L"%ls\\Certum*Log_*.*", archiveDir) < 0)
        return FALSE;
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND;

    FILETIME nowFt; GetSystemTimeAsFileTime(&nowFt);
    ULARGE_INTEGER now, modified;
    now.HighPart = nowFt.dwHighDateTime; now.LowPart = nowFt.dwLowDateTime;
    const ULONGLONG retention = (ULONGLONG)LOG_RETENTION_DAYS * 24ULL * 60ULL * 60ULL * 10000000ULL;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (_wcsnicmp(fd.cFileName, L"CertumReleaseLog_", 17) != 0 &&
            _wcsnicmp(fd.cFileName, L"CertumTechnicalLog_", 19) != 0) continue;
        modified.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        modified.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        if (now.QuadPart > modified.QuadPart && now.QuadPart - modified.QuadPart > retention) {
            static wchar_t oldPath[PATH_CAP];
            if (swprintf_s(oldPath, ARRAY_COUNT(oldPath), L"%ls\\%ls", archiveDir, fd.cFileName) >= 0)
                DeleteFileW(oldPath);
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);

    /* Enforce a total archive-size limit by deleting the oldest archives first. */
    for (;;) {
        ULONGLONG totalBytes = 0;
        FILETIME oldestTime = { MAXDWORD, MAXDWORD };
        wchar_t oldestName[MAX_PATH] = L"";
        find = FindFirstFileW(pattern, &fd);
        if (find == INVALID_HANDLE_VALUE)
            return GetLastError() == ERROR_FILE_NOT_FOUND;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (_wcsnicmp(fd.cFileName, L"CertumReleaseLog_", 17) != 0 &&
                _wcsnicmp(fd.cFileName, L"CertumTechnicalLog_", 19) != 0) continue;
            ULARGE_INTEGER fileSize;
            fileSize.HighPart = fd.nFileSizeHigh;
            fileSize.LowPart = fd.nFileSizeLow;
            if ((~(ULONGLONG)0) - totalBytes < fileSize.QuadPart)
                totalBytes = ~(ULONGLONG)0;
            else
                totalBytes += fileSize.QuadPart;
            if (CompareFileTime(&fd.ftLastWriteTime, &oldestTime) < 0) {
                oldestTime = fd.ftLastWriteTime;
                StringCchCopyW(oldestName, ARRAY_COUNT(oldestName), fd.cFileName);
            }
        } while (FindNextFileW(find, &fd));
        FindClose(find);
        if (totalBytes <= LOG_ARCHIVE_MAX_BYTES) break;
        if (!oldestName[0]) break;
        static wchar_t oldestPath[PATH_CAP];
        if (swprintf_s(oldestPath, ARRAY_COUNT(oldestPath), L"%ls\\%ls", archiveDir, oldestName) < 0 ||
            !DeleteFileW(oldestPath))
            return FALSE;
    }
    return TRUE;
}

static BOOL log_result(const wchar_t* action, const wchar_t* file,
    const wchar_t* signing, const wchar_t* verification,
    const wchar_t* category, const wchar_t* detail)
{
    if (!maintain_log_archive()) return FALSE;

    static wchar_t csvPath[PATH_CAP], techPath[PATH_CAP];
    if (!build_log_file_path(L"CertumReleaseLog.csv", csvPath, ARRAY_COUNT(csvPath)) ||
        !build_log_file_path(L"CertumTechnicalLog.txt", techPath, ARRAY_COUNT(techPath)))
        return FALSE;

    BOOL csvOK = FALSE, techOK = FALSE;
    FILE* f = NULL;
    if (_wfopen_s(&f, csvPath, L"a+, ccs=UTF-8") == 0 && f)
    {
        fseek(f, 0, SEEK_END);
        if (ftell(f) == 0)
            fputws(L"Date;Time;Operation;File;Signing;Verification;Error category;Error details\r\n", f);

        SYSTEMTIME t;
        GetLocalTime(&t);
        wchar_t date[32], time[32];
        swprintf_s(date, ARRAY_COUNT(date), L"%04u-%02u-%02u",
            t.wYear, t.wMonth, t.wDay);
        swprintf_s(time, ARRAY_COUNT(time), L"%02u:%02u:%02u",
            t.wHour, t.wMinute, t.wSecond);

        const wchar_t* fields[] = {
            date, time, action, result_file_name(file), signing, verification,
            category, (detail && detail[0]) ? detail : L""
        };
        for (int i = 0; i < (int)ARRAY_COUNT(fields); ++i)
        {
            if (i) fputwc(L';', f);
            csv_write_field(f, fields[i]);
        }
        fputws(L"\r\n", f);
        csvOK = (ferror(f) == 0);
        if (fclose(f) != 0) csvOK = FALSE;
    }

    /* Preserve full paths and raw SignTool output in a separate diagnostic log. */
    if (_wfopen_s(&f, techPath, L"a, ccs=UTF-8") == 0 && f)
    {
        SYSTEMTIME t;
        GetLocalTime(&t);
        fwprintf(f,
            L"[%04u-%02u-%02u %02u:%02u:%02u]\r\n"
            L"Operation: %ls\r\nFile: %ls\r\nSigning: %ls\r\n"
            L"Verification: %ls\r\nError category: %ls\r\n"
            L"Technical details:\r\n%ls\r\n"
            L"------------------------------------------------------------\r\n",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
            action ? action : L"", file ? file : L"",
            signing ? signing : L"", verification ? verification : L"",
            category ? category : L"", detail ? detail : L"");
        techOK = (ferror(f) == 0);
        if (fclose(f) != 0) techOK = FALSE;
    }
    return csvOK && techOK;
}

/* Process-name helper is defined below; declare it before worker use. */
static BOOL process_name_running(const wchar_t* exeName);
static BOOL get_certificate_provider_info(const wchar_t* thumbprint,
    wchar_t* providerName, size_t providerCch, BOOL* privateKeyAvailable,
    DWORD* privateKeyStatus, BOOL* isCng);

/* The SimplySign login dialog is owned by SimplySign Desktop and may close
   while the desktop process itself remains running. Detect that transition. */
typedef struct { BOOL found; } SIMPLYSIGN_DIALOG_SEARCH;
static BOOL CALLBACK find_simplysign_login_dialog(HWND window, LPARAM parameter)
{
    SIMPLYSIGN_DIALOG_SEARCH* search = (SIMPLYSIGN_DIALOG_SEARCH*)parameter;
    wchar_t title[128] = L"";
    wchar_t className[64] = L"";
    if (!search || search->found) return FALSE;
    GetWindowTextW(window, title, (int)ARRAY_COUNT(title));
    GetClassNameW(window, className, (int)ARRAY_COUNT(className));
    if (_wcsicmp(title, L"SimplySign Desktop") == 0 &&
        _wcsicmp(className, L"#32770") == 0 && IsWindowVisible(window)) {
        search->found = TRUE;
        return FALSE;
    }
    return TRUE;
}
static BOOL simplysign_login_dialog_visible(void)
{
    SIMPLYSIGN_DIALOG_SEARCH search = { FALSE };
    EnumWindows(find_simplysign_login_dialog, (LPARAM)&search);
    return search.found;
}
static BOOL simplysign_cloud_key_available(void)
{
    static wchar_t thumbprint[128];
    static wchar_t provider[256];
    BOOL keyAvailable = FALSE, isCng = FALSE;
    DWORD keyStatus = ERROR_SUCCESS;
    thumbprint[0] = L'\0';
    provider[0] = L'\0';
    if (!g_cert || !GetWindowTextW(g_cert, thumbprint, (int)ARRAY_COUNT(thumbprint)))
        return FALSE;
    return get_certificate_provider_info(thumbprint, provider, ARRAY_COUNT(provider),
        &keyAvailable, &keyStatus, &isCng) &&
        text_contains_simplysign(provider) && keyAvailable;
}

static BOOL run_signtool(const wchar_t* args, wchar_t* out, DWORD outcap, DWORD* code)
{
    static wchar_t tool[PATH_CAP] = L"", cmd[PATH_CAP * 2] = L"";
    DWORD used = 0;
    BOOL readError = FALSE, outputTruncated = FALSE, timedOut = FALSE;

    if (out && outcap) out[0] = L'\0';
    if (code) *code = 1;
    if (!args || !code || !out || outcap < 2) {
        if (out && outcap) wcscpy_s(out, outcap, L"Invalid SignTool process arguments.");
        return FALSE;
    }

    GetWindowTextW(g_tool, tool, (int)ARRAY_COUNT(tool));
    DWORD attrs = tool[0] ? GetFileAttributesW(tool) : INVALID_FILE_ATTRIBUTES;
    const wchar_t* toolName = wcsrchr(tool, L'\\');
    toolName = toolName ? toolName + 1 : tool;
    if (!tool[0] || _wcsicmp(toolName, L"signtool.exe") != 0) {
        wcscpy_s(out, outcap, L"Invalid SignTool path. Select the actual signtool.exe file.");
        return FALSE;
    }
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        wcscpy_s(out, outcap, L"SignTool.exe was not found. Check the configured path.");
        return FALSE;
    }

    int cmdLen = swprintf_s(cmd, ARRAY_COUNT(cmd), L"\"%ls\" %ls", tool, args);
    if (cmdLen < 0 || (size_t)cmdLen >= ARRAY_COUNT(cmd)) {
        wcscpy_s(out, outcap, L"SignTool command line is too long.");
        return FALSE;
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        DWORD err = GetLastError();
        swprintf_s(out, outcap, L"CreatePipe failed. Windows error: %lu", (unsigned long)err);
        return FALSE;
    }
    if (!SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0)) {
        DWORD err = GetLastError();
        CloseHandle(rd); CloseHandle(wr);
        swprintf_s(out, outcap, L"SetHandleInformation failed. Windows error: %lu", (unsigned long)err);
        return FALSE;
    }

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    BOOL created = CreateProcessW(tool, cmd, NULL, NULL, TRUE,
        CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    DWORD createError = created ? ERROR_SUCCESS : GetLastError();
    CloseHandle(wr);

    if (!created) {
        CloseHandle(rd);
        swprintf_s(out, outcap, L"CreateProcess failed. Windows error: %lu", (unsigned long)createError);
        return FALSE;
    }

    ULONGLONG startTick = GetTickCount64();
    ULONGLONG lastCloudCheckTick = 0;
    ULONGLONG lastCloudKeyCheckTick = 0;
    ULONGLONG loginDialogClosedTick = 0;
    BOOL loginDialogSeen = FALSE;
    BOOL processDone = FALSE;
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(rd, NULL, 0, NULL, &available, NULL)) {
            DWORD err = GetLastError();
            if (err != ERROR_BROKEN_PIPE) readError = TRUE;
            break;
        }

        if (available > 0) {
            char bytes[2048];
            DWORD toRead = available < sizeof(bytes) ? available : (DWORD)sizeof(bytes);
            DWORD got = 0;
            if (!ReadFile(rd, bytes, toRead, &got, NULL)) {
                DWORD err = GetLastError();
                if (err != ERROR_BROKEN_PIPE) readError = TRUE;
                break;
            }
            if (got && used < outcap - 1) {
                int room = (int)(outcap - used - 1);
                int converted = MultiByteToWideChar(CP_UTF8, 0, bytes, (int)got, out + used, room);
                if (!converted)
                    converted = MultiByteToWideChar(CP_ACP, 0, bytes, (int)got, out + used, room);
                if (converted > 0) {
                    used += (DWORD)converted;
                    out[used] = L'\0';
                }
                else outputTruncated = TRUE;
            }
            else if (got) outputTruncated = TRUE;
        }

        ULONGLONG nowTick = GetTickCount64();
        if (InterlockedCompareExchange(&g_cloudSigningActive, 0, 0) != 0) {
            BOOL loginDialogVisible = simplysign_login_dialog_visible();
            if (loginDialogVisible) {
                loginDialogSeen = TRUE;
                loginDialogClosedTick = 0;
            }
            else if (loginDialogSeen && loginDialogClosedTick == 0) {
                loginDialogClosedTick = nowTick;
            }
            /* After the login dialog closes, allow the provider a short time
               to publish the authenticated key. If it remains unavailable,
               treat this as Cancel/failed authentication and stop this child. */
            if (loginDialogSeen && loginDialogClosedTick != 0 &&
                nowTick - loginDialogClosedTick >= 1200 &&
                (lastCloudKeyCheckTick == 0 ||
                    nowTick - lastCloudKeyCheckTick >= 1000)) {
                lastCloudKeyCheckTick = nowTick;
                if (!simplysign_cloud_key_available()) {
                    TerminateProcess(pi.hProcess, ERROR_CANCELLED);
                    WaitForSingleObject(pi.hProcess, INFINITE);
                    *code = ERROR_CANCELLED;
                    if (wcslen(out) + 112 < outcap)
                        wcscat_s(out, outcap, L"\r\nSimplySign authentication was cancelled or failed. The signing batch was stopped.");
                    CloseHandle(rd);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return FALSE;
                }
            }
            if ((lastCloudCheckTick == 0 || nowTick - lastCloudCheckTick >= 1000)) {
                lastCloudCheckTick = nowTick;
                BOOL cloudStillRunning = process_name_running(L"SimplySign.exe") ||
                    process_name_running(L"SimplySignDesktop.exe") ||
                    process_name_running(L"SimplySign.Desktop.exe");
                if (!cloudStillRunning) {
                    /* Do not release the process handle while SignTool may still
                       be alive. Wait until the terminated child has exited so a
                       cancelled SimplySign prompt cannot leave orphaned work. */
                    TerminateProcess(pi.hProcess, ERROR_CANCELLED);
                    WaitForSingleObject(pi.hProcess, INFINITE);
                    *code = ERROR_CANCELLED;
                    if (wcslen(out) + 96 < outcap)
                        wcscat_s(out, outcap, L"\r\nSigning cancelled because SimplySign Desktop was closed or its session ended.");
                    CloseHandle(rd);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return FALSE;
                }
            }
        }

        DWORD wait = WaitForSingleObject(pi.hProcess, 50);
        if (wait == WAIT_OBJECT_0) {
            processDone = TRUE;
            if (available == 0) {
                DWORD finalAvailable = 0;
                if (!PeekNamedPipe(rd, NULL, 0, NULL, &finalAvailable, NULL) || finalAvailable == 0)
                    break;
            }
        }
        else if (wait == WAIT_FAILED) {
            readError = TRUE;
            break;
        }

        if (GetTickCount64() - startTick >= (ULONGLONG)SIGNTOOL_TIMEOUT_MS) {
            timedOut = TRUE;
            TerminateProcess(pi.hProcess, ERROR_TIMEOUT);
            WaitForSingleObject(pi.hProcess, INFINITE);
            break;
        }
    }

    CloseHandle(rd);
    if (timedOut) {
        *code = ERROR_TIMEOUT;
        if (wcslen(out) + 48 < outcap)
            wcscat_s(out, outcap, L"\r\nSignTool timed out after 5 minutes.");
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return FALSE;
    }

    if (!processDone)
        processDone = (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0);
    if (!processDone && readError) {
        TerminateProcess(pi.hProcess, ERROR_READ_FAULT);
        WaitForSingleObject(pi.hProcess, INFINITE);
        processDone = (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0);
    }
    if (!processDone || !GetExitCodeProcess(pi.hProcess, code)) {
        DWORD err = processDone ? GetLastError() : ERROR_PROCESS_ABORTED;
        if (!processDone) *code = ERROR_READ_FAULT;
        if (wcslen(out) + 80 < outcap) {
            wchar_t extra[112];
            swprintf_s(extra, ARRAY_COUNT(extra),
                L"\r\nUnable to obtain SignTool process exit status. Windows error: %lu",
                (unsigned long)err);
            wcscat_s(out, outcap, extra);
        }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return FALSE;
    }

    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    if (readError || outputTruncated) {
        const wchar_t* note = readError ?
            L"\r\nWarning: SignTool output capture was incomplete." :
            L"\r\nNote: SignTool output was truncated in the display buffer.";
        if (wcslen(out) + wcslen(note) < outcap) wcscat_s(out, outcap, note);
    }
    return TRUE;
}

static BOOL is_powershell_script(const wchar_t* path)
{
    const wchar_t* dot = path ? wcsrchr(path, L'.') : NULL;
    return dot && _wcsicmp(dot, L".ps1") == 0;
}

static BOOL ps_quote(const wchar_t* input, wchar_t* output, size_t cch)
{
    size_t used = 0;
    if (!input || !output || cch < 3) return FALSE;
    output[used++] = L'\'';
    for (const wchar_t* pch = input; *pch; ++pch) {
        if (*pch == L'\'') {
            if (used + 2 >= cch) return FALSE;
            output[used++] = L'\'';
            output[used++] = L'\'';
        }
        else {
            if (used + 1 >= cch) return FALSE;
            output[used++] = *pch;
        }
    }
    if (used + 2 > cch) return FALSE;
    output[used++] = L'\'';
    output[used] = L'\0';
    return TRUE;
}

/* PowerShell's Authenticode cmdlets handle .ps1 files; SignTool is for PE/CAB/MSI formats. */
static BOOL run_powershell_authenticode(const wchar_t* filePath,
    const wchar_t* thumbprint, const wchar_t* timestampUrl, BOOL sign,
    wchar_t* output, DWORD outputCap, DWORD* exitCode)
{
    static wchar_t tempPath[MAX_PATH], scriptPath[MAX_PATH], command[PATH_CAP * 2];
    static wchar_t quotedFile[PATH_CAP * 2], quotedThumb[128], quotedTimestamp[1024];
    static wchar_t script[PATH_CAP * 4];
    if (!filePath || !output || outputCap < 2 || !exitCode) return FALSE;
    output[0] = L'\0';
    *exitCode = ERROR_INVALID_PARAMETER;
    if (!ps_quote(filePath, quotedFile, ARRAY_COUNT(quotedFile)) ||
        !ps_quote(thumbprint ? thumbprint : L"", quotedThumb, ARRAY_COUNT(quotedThumb)) ||
        !ps_quote(timestampUrl ? timestampUrl : L"", quotedTimestamp, ARRAY_COUNT(quotedTimestamp))) {
        wcscpy_s(output, outputCap, L"PowerShell argument is too long.");
        return FALSE;
    }
    if (!GetTempPathW(ARRAY_COUNT(tempPath), tempPath) ||
        !GetTempFileNameW(tempPath, L"csm", 0, scriptPath)) {
        wcscpy_s(output, outputCap, L"Could not create a temporary PowerShell script.");
        return FALSE;
    }
    /* Replace the temporary .tmp placeholder with a .ps1 script path. */
    DeleteFileW(scriptPath);
    wchar_t* ext = wcsrchr(scriptPath, L'.');
    if (!ext) { DeleteFileW(scriptPath); wcscpy_s(output, outputCap, L"Invalid temporary file name."); return FALSE; }
    wcscpy_s(ext, ARRAY_COUNT(scriptPath) - (size_t)(ext - scriptPath), L".ps1");

    const wchar_t* prefix =
        L"$ErrorActionPreference='Stop'\r\n"
        L"$p=";
    const wchar_t* common =
        L"\r\n$thumb=";
    const wchar_t* verifyTail =
        L"\r\n$fp=[System.Management.Automation.WildcardPattern]::Escape($p)\r\n"
        L"$s=Get-AuthenticodeSignature -FilePath $fp\r\n"
        L"if ($s.Status -ne 'Valid' -or -not $s.SignerCertificate) { exit 31 }\r\n"
        L"if ($thumb -and $s.SignerCertificate -and $s.SignerCertificate.Thumbprint -ne $thumb) { exit 32 }\r\n"
        L"exit 0\r\n";
    const wchar_t* signTail =
        L"\r\n$cert=Get-Item -LiteralPath ('Cert:\\CurrentUser\\My\\'+$thumb) -ErrorAction Stop\r\n"
        L"if (-not $cert.HasPrivateKey) { exit 33 }\r\n"
        L"$fp=[System.Management.Automation.WildcardPattern]::Escape($p)\r\n"
        L"$before=Get-AuthenticodeSignature -FilePath $fp\r\n"
        L"if ($before.Status -eq 'Valid' -and $before.SignerCertificate.Thumbprint -ne $thumb) { exit 34 }\r\n"
        L"if ($before.Status -ne 'NotSigned' -and $before.Status -ne 'Valid') { exit 35 }\r\n"
        L"$signed=Set-AuthenticodeSignature -FilePath $fp -Certificate $cert -TimestampServer ";
    int n = swprintf_s(script, ARRAY_COUNT(script), L"%ls%ls%ls%ls%ls%ls%ls%ls",
        prefix, quotedFile, common, quotedThumb,
        sign ? signTail : verifyTail,
        sign ? quotedTimestamp : L"", sign ? L" -HashAlgorithm SHA256\r\n" : L"", sign ?
        L"if ($signed.Status -ne 'Valid') { exit 36 }\r\n$check=Get-AuthenticodeSignature -FilePath $fp\r\nif ($check.Status -ne 'Valid' -or $check.SignerCertificate.Thumbprint -ne $thumb) { exit 37 }\r\nexit 0\r\n" : L"");
    if (n < 0 || (size_t)n >= ARRAY_COUNT(script)) {
        DeleteFileW(scriptPath); wcscpy_s(output, outputCap, L"PowerShell script exceeded the supported size."); return FALSE;
    }
    HANDLE file = CreateFileW(scriptPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        DeleteFileW(scriptPath); wcscpy_s(output, outputCap, L"Could not write the temporary PowerShell script."); return FALSE;
    }
    /* Write UTF-16LE with BOM so Windows PowerShell 5.1 reads Unicode paths correctly. */
    WORD bom = 0xFEFF;
    DWORD written = 0;
    BOOL writeOk = WriteFile(file, &bom, sizeof(bom), &written, NULL) && written == sizeof(bom);
    DWORD bytes = (DWORD)(n * sizeof(wchar_t));
    if (writeOk) writeOk = WriteFile(file, script, bytes, &written, NULL) && written == bytes;
    CloseHandle(file);
    if (!writeOk) { DeleteFileW(scriptPath); wcscpy_s(output, outputCap, L"Could not write the temporary PowerShell script completely."); return FALSE; }

    wchar_t systemDirectory[MAX_PATH];
    wchar_t powershellPath[MAX_PATH];
    UINT systemLength = GetSystemDirectoryW(systemDirectory, ARRAY_COUNT(systemDirectory));
    if (!systemLength || systemLength >= ARRAY_COUNT(systemDirectory) ||
        swprintf_s(powershellPath, ARRAY_COUNT(powershellPath),
            L"%ls\\WindowsPowerShell\\v1.0\\powershell.exe", systemDirectory) < 0 ||
        GetFileAttributesW(powershellPath) == INVALID_FILE_ATTRIBUTES) {
        DeleteFileW(scriptPath);
        wcscpy_s(output, outputCap, L"Windows PowerShell could not be located in the system directory.");
        return FALSE;
    }
    if (swprintf_s(command, ARRAY_COUNT(command), L"\"%ls\" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%ls\"", powershellPath, scriptPath) < 0) {
        DeleteFileW(scriptPath); wcscpy_s(output, outputCap, L"PowerShell command line is too long."); return FALSE;
    }
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si)); ZeroMemory(&pi, sizeof(pi)); si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    BOOL created = CreateProcessW(powershellPath, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (!created) {
        DWORD err = GetLastError(); DeleteFileW(scriptPath);
        swprintf_s(output, outputCap, L"Could not start Windows PowerShell. Windows error: %lu", (unsigned long)err);
        return FALSE;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, SIGNTOOL_TIMEOUT_MS);
    BOOL ok = FALSE;
    if (wait == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, exitCode)) {
        ok = (*exitCode == 0);
        if (ok) wcscpy_s(output, outputCap, sign ? L"PowerShell Authenticode signing completed and the signature was verified." : L"PowerShell Authenticode signature is valid.");
        else {
            const wchar_t* reason = L"PowerShell Authenticode operation failed.";
            switch (*exitCode) {
            case 31: reason = L"The PowerShell script does not have a valid Authenticode signature."; break;
            case 32: reason = L"The script is signed by a different certificate."; break;
            case 33: reason = L"The selected certificate does not expose an accessible private key."; break;
            case 34: reason = L"The script is already signed by a different certificate; it was not modified."; break;
            case 35: reason = L"The existing script signature is invalid or indeterminate; the file was not modified."; break;
            case 36: reason = L"Set-AuthenticodeSignature did not return a valid signature."; break;
            case 37: reason = L"Post-sign verification failed or the signer thumbprint did not match."; break;
            }
            wcscpy_s(output, outputCap, reason);
        }
    }
    else if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, ERROR_TIMEOUT); *exitCode = ERROR_TIMEOUT;
        wcscpy_s(output, outputCap, L"PowerShell Authenticode operation timed out after five minutes.");
    }
    else {
        *exitCode = GetLastError();
        wcscpy_s(output, outputCap, L"Could not obtain the PowerShell process result.");
    }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); DeleteFileW(scriptPath);
    return wait == WAIT_OBJECT_0 && ok;
}

static BOOL process_name_running(const wchar_t* exeName)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return FALSE;
    PROCESSENTRY32W entry; ZeroMemory(&entry, sizeof(entry)); entry.dwSize = sizeof(entry);
    BOOL found = FALSE;
    if (Process32FirstW(snapshot, &entry)) do {
        if (_wcsicmp(entry.szExeFile, exeName) == 0) { found = TRUE; break; }
    } while (Process32NextW(snapshot, &entry));
    CloseHandle(snapshot);
    return found;
}

/* Retrieve the certificate and inspect its private-key provider without prompting for a PIN.
   A silent check does not prove that the smart-card PIN or SimplySign session
   will be available when signing takes place. */
static BOOL get_certificate_provider_info(const wchar_t* thumbprint,
    wchar_t* providerName, size_t providerCch, BOOL* privateKeyAvailable,
    DWORD* privateKeyStatus, BOOL* isCng)
{
    BYTE hash[20];
    HCERTSTORE store = NULL;
    PCCERT_CONTEXT cert = NULL;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE keyHandle = 0;
    NCRYPT_PROV_HANDLE providerHandle = 0;
    DWORD keySpec = 0;
    BOOL callerFree = FALSE;
    BOOL acquired = FALSE;
    BOOL result = FALSE;

    if (!providerName || providerCch == 0 || !privateKeyAvailable ||
        !privateKeyStatus || !isCng)
        return FALSE;
    providerName[0] = L'\0';
    *privateKeyAvailable = FALSE;
    *privateKeyStatus = ERROR_SUCCESS;
    *isCng = FALSE;
    if (!parse_sha1(thumbprint, hash)) return FALSE;

    store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG |
        CERT_STORE_READONLY_FLAG, L"MY");
    if (!store) return FALSE;

    CRYPT_HASH_BLOB blob;
    blob.cbData = sizeof(hash);
    blob.pbData = hash;
    cert = CertFindCertificateInStore(store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
        CERT_FIND_SHA1_HASH, &blob, NULL);
    if (!cert) goto cleanup;

    result = TRUE;

    /* Read the provider association from certificate metadata first. This is
       available even when a silent private-key open is blocked by a PIN/login
       prompt, and lets Cloud selection reject a physical-card certificate. */
    {
        DWORD cbInfo = 0;
        if (CertGetCertificateContextProperty(cert,
            CERT_KEY_PROV_INFO_PROP_ID, NULL, &cbInfo) && cbInfo > 0) {
            PCRYPT_KEY_PROV_INFO keyInfo =
                (PCRYPT_KEY_PROV_INFO)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cbInfo);
            if (keyInfo) {
                DWORD cbInfoRead = cbInfo;
                if (CertGetCertificateContextProperty(cert,
                    CERT_KEY_PROV_INFO_PROP_ID, keyInfo, &cbInfoRead) &&
                    keyInfo->pwszProvName && keyInfo->pwszProvName[0]) {
                    StringCchCopyW(providerName, providerCch, keyInfo->pwszProvName);
                    *isCng = (keyInfo->dwProvType == 0);
                }
                HeapFree(GetProcessHeap(), 0, keyInfo);
            }
        }
    }

    if (!CryptAcquireCertificatePrivateKey(cert,
        CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_COMPARE_KEY_FLAG,
        NULL, &keyHandle, &keySpec, &callerFree)) {
        /* Preserve the Windows status for diagnostics. A failed silent open
           is not proof that interactive signing will also fail. */
        *privateKeyStatus = GetLastError();
        if (!providerName[0])
            StringCchCopyW(providerName, providerCch,
                L"Provider metadata unavailable; private key needs user interaction");
        goto cleanup;
    }

    *privateKeyAvailable = TRUE;
    acquired = TRUE;
    if (keySpec == CERT_NCRYPT_KEY_SPEC) {
        DWORD cbProvider = 0;
        DWORD cbName = 0;
        SECURITY_STATUS nst;
        *isCng = TRUE;
        /* Retrieve the key's KSP handle first, then retrieve the KSP name.
           The provider name is not the key's "Provider Name" property. */
        nst = NCryptGetProperty((NCRYPT_HANDLE)keyHandle,
            L"Provider Handle", (PBYTE)&providerHandle,
            sizeof(providerHandle), &cbProvider, 0);
        if (nst == ERROR_SUCCESS && providerHandle) {
            nst = NCryptGetProperty(providerHandle, L"Name", NULL, 0,
                &cbName, 0);
            if (nst == ERROR_SUCCESS && cbName >= sizeof(wchar_t) &&
                cbName <= providerCch * sizeof(wchar_t)) {
                nst = NCryptGetProperty(providerHandle, L"Name",
                    (PBYTE)providerName, (DWORD)(providerCch * sizeof(wchar_t)),
                    &cbName, 0);
            }
        }
        if (nst != ERROR_SUCCESS || !providerName[0]) {
            StringCchCopyW(providerName, providerCch,
                L"CNG provider (name unavailable)");
        }
        if (providerHandle) {
            NCryptFreeObject(providerHandle);
            providerHandle = 0;
        }
    }
    else {
        /* CryptGetProvParam(PP_NAME) returns an ANSI string (CHAR), not
           UTF-16. Writing those bytes directly into a wchar_t buffer corrupts
           the provider name and prevents SimplySign CSP detection. Read the
           ANSI value into a byte buffer, then convert it to UTF-16. */
        DWORD cbAnsi = 0;
        if (CryptGetProvParam((HCRYPTPROV)keyHandle, PP_NAME,
            NULL, &cbAnsi, 0) && cbAnsi > 0 && cbAnsi <= 4096) {
            char* ansiProviderName = (char*)HeapAlloc(
                GetProcessHeap(), HEAP_ZERO_MEMORY, cbAnsi + 1);
            if (ansiProviderName) {
                DWORD cbRead = cbAnsi;
                if (CryptGetProvParam((HCRYPTPROV)keyHandle, PP_NAME,
                    (BYTE*)ansiProviderName, &cbRead, 0)) {
                    ansiProviderName[cbAnsi] = '\0';
                    if (!MultiByteToWideChar(CP_ACP, 0,
                        ansiProviderName, -1, providerName,
                        (int)providerCch)) {
                        providerName[0] = L'\0';
                    }
                }
                HeapFree(GetProcessHeap(), 0, ansiProviderName);
            }
        }
        if (!providerName[0]) {
            StringCchCopyW(providerName, providerCch,
                L"CryptoAPI provider (name unavailable)");
        }
    }

cleanup:
    if (acquired && callerFree) {
        if (keySpec == CERT_NCRYPT_KEY_SPEC)
            NCryptFreeObject((NCRYPT_HANDLE)keyHandle);
        else
            CryptReleaseContext((HCRYPTPROV)keyHandle, 0);
    }
    if (cert) CertFreeCertificateContext(cert);
    if (store) CertCloseStore(store, 0);
    return result;
}

/* Forward declaration: Auto Detect uses the smart-card status helper below. */
static void get_smartcard_reader_status(wchar_t* readerStatus, size_t readerStatusCch,
    wchar_t* cardStatus, size_t cardStatusCch);

/* In Auto Detect, ask only when both separately configured certificates are
   present and their Windows provider metadata identifies distinct sources.
   The choice is operation-local: it does not change the saved Auto setting. */
#define CERT_CHOICE_CLASS L"CertumCSMCertificateChoice"
#define CERT_CHOICE_CLOUD 1001
#define CERT_CHOICE_PHYSICAL 1002
#define CERT_CHOICE_CANCEL 1003
static int g_certificateChoiceResult = 0;

/* Native Win32 dialog: avoids TaskDialogIndirect and its Comctl32 v6
   activation-context/ordinal dependency on target machines. */
static LRESULT CALLBACK certificate_choice_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: {
        HINSTANCE instance = (HINSTANCE)GetWindowLongPtrW(h, GWLP_HINSTANCE);
        CreateWindowExW(0, L"STATIC",
            L"Auto Detect found two configured signing certificates.\r\n\r\nChoose the certificate for this signing operation:",
            WS_CHILD | WS_VISIBLE, 22, 20, 430, 58, h, NULL, instance, NULL);
        CreateWindowExW(0, L"BUTTON", L"SimplySign (Cloud)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            22, 94, 205, 38, h, (HMENU)(INT_PTR)CERT_CHOICE_CLOUD, instance, NULL);
        CreateWindowExW(0, L"BUTTON", L"Physical Card",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            240, 94, 205, 38, h, (HMENU)(INT_PTR)CERT_CHOICE_PHYSICAL, instance, NULL);
        CreateWindowExW(0, L"BUTTON", L"Cancel",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            365, 150, 80, 28, h, (HMENU)(INT_PTR)CERT_CHOICE_CANCEL, instance, NULL);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == CERT_CHOICE_CLOUD || LOWORD(wp) == CERT_CHOICE_PHYSICAL) {
            g_certificateChoiceResult = LOWORD(wp);
            DestroyWindow(h);
            return 0;
        }
        if (LOWORD(wp) == CERT_CHOICE_CANCEL) {
            g_certificateChoiceResult = CERT_CHOICE_CANCEL;
            DestroyWindow(h);
            return 0;
        }
        break;
    case WM_CLOSE:
        g_certificateChoiceResult = CERT_CHOICE_CANCEL;
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int show_certificate_choice_dialog(void)
{
    WNDCLASSW wc = { 0 };
    HWND dlg;
    MSG msg;
    RECT owner, wr;
    wc.lpfnWndProc = certificate_choice_proc;
    wc.hInstance = g_hinst;
    wc.lpszClassName = CERT_CHOICE_CLASS;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hIcon = LoadIconW(NULL, IDI_QUESTION);
    if (!GetClassInfoW(g_hinst, CERT_CHOICE_CLASS, &wc) &&
        !RegisterClassW(&wc)) return CERT_CHOICE_CANCEL;
    g_certificateChoiceResult = 0;
    dlg = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
        CERT_CHOICE_CLASS, L"Select certificate source",
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 480, 235, g_hwnd, NULL, g_hinst, NULL);
    if (!dlg) return CERT_CHOICE_CANCEL;
    SendMessageW(dlg, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    GetWindowRect(g_hwnd, &owner);
    GetWindowRect(dlg, &wr);
    SetWindowPos(dlg, NULL,
        owner.left + ((owner.right - owner.left) - (wr.right - wr.left)) / 2,
        owner.top + ((owner.bottom - owner.top) - (wr.bottom - wr.top)) / 2,
        0, 0, SWP_NOSIZE | SWP_NOZORDER);
    EnableWindow(g_hwnd, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);
    while (IsWindow(dlg) && GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(g_hwnd, TRUE);
    SetActiveWindow(g_hwnd);
    return g_certificateChoiceResult;
}

static BOOL select_auto_operation_certificate(wchar_t* thumbprint, size_t thumbCch)
{
    HKEY key = NULL;
    wchar_t physical[128] = L"";
    wchar_t cloud[128] = L"";
    wchar_t physicalProvider[256] = L"";
    wchar_t cloudProvider[256] = L"";
    BOOL privateKey = FALSE, isCng = FALSE;
    BOOL cloudPrivateKeyAvailable = FALSE;
    DWORD keyStatus = ERROR_SUCCESS;
    BOOL physicalOk = FALSE, cloudOk = FALSE;
    BOOL simplySignRunning;
    wchar_t readerStatus[128] = L"Not checked";
    wchar_t cardStatus[128] = L"Not checked";
    int clicked = 0;

    g_autoOperationSource = 0;
    if (g_certificateSource != 0) return TRUE;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SETTINGS_KEY, 0,
        KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return TRUE;

    if (!registry_read_string(key, L"CertificateSHA1_Physical", physical,
        ARRAY_COUNT(physical)) || !is_valid_sha1_thumbprint(physical))
        physical[0] = L'\0';
    if (!registry_read_string(key, L"CertificateSHA1_SimplySign", cloud,
        ARRAY_COUNT(cloud)) || !is_valid_sha1_thumbprint(cloud))
        cloud[0] = L'\0';
    RegCloseKey(key);

    if (physical[0] && get_certificate_provider_info(physical, physicalProvider,
        ARRAY_COUNT(physicalProvider), &privateKey, &keyStatus, &isCng) &&
        !text_contains_simplysign(physicalProvider))
        physicalOk = TRUE;

    privateKey = FALSE; isCng = FALSE; keyStatus = ERROR_SUCCESS;
    if (cloud[0] && get_certificate_provider_info(cloud, cloudProvider,
        ARRAY_COUNT(cloudProvider), &privateKey, &keyStatus, &isCng) &&
        text_contains_simplysign(cloudProvider)) {
        cloudPrivateKeyAvailable = privateKey;
        cloudOk = TRUE;
    }

    if (!physicalOk || !cloudOk || _wcsicmp(physical, cloud) == 0)
        return TRUE;

    simplySignRunning = process_name_running(L"SimplySign.exe") ||
        process_name_running(L"SimplySignDesktop.exe") ||
        process_name_running(L"SimplySign.Desktop.exe");
    get_smartcard_reader_status(readerStatus, ARRAY_COUNT(readerStatus),
        cardStatus, ARRAY_COUNT(cardStatus));

    /* A configured SimplySign certificate is not evidence that the cloud
       session is available. If SimplySign is down while a physical card is
       present, use the physical certificate without prompting. */
    if (!simplySignRunning && wcscmp(cardStatus, L"Card detected") == 0) {
        StringCchCopyW(thumbprint, thumbCch, physical);
        g_autoOperationSource = 1;
        return TRUE;
    }
    /* If only the SimplySign session is available, select it directly. */
    if (simplySignRunning && cloudPrivateKeyAvailable && wcscmp(cardStatus, L"Card detected") != 0) {
        StringCchCopyW(thumbprint, thumbCch, cloud);
        g_autoOperationSource = 2;
        return TRUE;
    }

    clicked = show_certificate_choice_dialog();
    if (clicked == CERT_CHOICE_CANCEL || clicked == 0)
        return FALSE;

    if (clicked == CERT_CHOICE_CLOUD) {
        StringCchCopyW(thumbprint, thumbCch, cloud);
        g_autoOperationSource = 2;
    }
    else if (clicked == CERT_CHOICE_PHYSICAL) {
        StringCchCopyW(thumbprint, thumbCch, physical);
        g_autoOperationSource = 1;
    }
    else return FALSE;
    return TRUE;
}

/* Check the registration and files of SimplySign's Windows components.
   Detection alone does not prove that the user session or cloud connection is working. */
static BOOL registry_string_value_exists(HKEY root, const wchar_t* subKey,
    const wchar_t* valueName, wchar_t* value, size_t valueCch)
{
    DWORD type = 0;
    DWORD bytes;
    LONG rc;
    if (!value || valueCch == 0 || valueCch > MAXDWORD / sizeof(wchar_t))
        return FALSE;
    value[0] = L'\0';
    bytes = (DWORD)(valueCch * sizeof(wchar_t));
    rc = RegGetValueW(root, subKey, valueName,
        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &type, value, &bytes);
    if (rc != ERROR_SUCCESS) {
        value[0] = L'\0';
        return FALSE;
    }
    value[valueCch - 1] = L'\0';
    return value[0] != L'\0';
}

static BOOL file_exists_w(const wchar_t* path)
{
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

/* Resolve a module next to a registered SimplySign provider DLL. Registry
   Image values are authoritative installation hints; expand environment
   variables and accept quoted paths before checking the sibling module. */
static BOOL find_sibling_module(const wchar_t* imageValue, const wchar_t* dllName,
    wchar_t* fullPath, size_t pathCch)
{
    wchar_t expanded[1024];
    wchar_t* slash;
    DWORD n;
    if (!imageValue || !imageValue[0] || !dllName || !fullPath || pathCch == 0)
        return FALSE;
    fullPath[0] = L'\0';
    StringCchCopyW(expanded, ARRAY_COUNT(expanded), imageValue);
    if (expanded[0] == L'"') {
        size_t len = wcslen(expanded);
        if (len > 1 && expanded[len - 1] == L'"') {
            expanded[len - 1] = L'\0';
            memmove(expanded, expanded + 1, (len - 1) * sizeof(wchar_t));
        }
    }
    n = ExpandEnvironmentStringsW(expanded, fullPath, (DWORD)pathCch);
    if (n == 0 || n > pathCch) {
        fullPath[0] = L'\0';
        return FALSE;
    }
    slash = wcsrchr(fullPath, L'\\');
    if (!slash) {
        fullPath[0] = L'\0';
        return FALSE;
    }
    slash[1] = L'\0';
    if (FAILED(StringCchCatW(fullPath, pathCch, dllName))) {
        fullPath[0] = L'\0';
        return FALSE;
    }
    return file_exists_w(fullPath);
}

/* Search the OS system directory first, then the directories reported by
   the registered SimplySign KSP/CSP providers. This is diagnostic only: it
   does not load a provider or change the SignTool signing path. */
static BOOL system_dll_exists(const wchar_t* dllName, wchar_t* fullPath, size_t pathCch)
{
    UINT n;
    wchar_t image[1024];
    if (!fullPath || pathCch == 0) return FALSE;
    fullPath[0] = L'\0';

    n = GetSystemDirectoryW(fullPath, (UINT)pathCch);
    if (n > 0 && n < pathCch &&
        SUCCEEDED(StringCchCatW(fullPath, pathCch, L"\\")) &&
        SUCCEEDED(StringCchCatW(fullPath, pathCch, dllName)) &&
        file_exists_w(fullPath))
        return TRUE;

    if (registry_string_value_exists(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Providers\\SimplySign KSP\\UM",
        L"Image", image, ARRAY_COUNT(image)) &&
        find_sibling_module(image, dllName, fullPath, pathCch))
        return TRUE;
    if (registry_string_value_exists(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\SimplySign CSP",
        L"Image Path", image, ARRAY_COUNT(image)) &&
        find_sibling_module(image, dllName, fullPath, pathCch))
        return TRUE;

    fullPath[0] = L'\0';
    return FALSE;
}

/* Match the SimplySign provider token without depending on letter case.
   Token boundaries avoid accepting unrelated names such as
   "NotSimplySignCompatible". Known CSP/KSP names and a standalone
   SimplySign provider name are all accepted. */
static BOOL text_contains_simplysign(const wchar_t* value)
{
    static const wchar_t token[] = L"SimplySign";
    const size_t tokenLen = ARRAY_COUNT(token) - 1;
    const wchar_t* p;

    if (!value || !value[0])
        return FALSE;

    for (p = value; *p; ++p) {
        if (_wcsnicmp(p, token, tokenLen) == 0) {
            BOOL leftBoundary = (p == value) || !iswalnum(p[-1]);
            wchar_t after = p[tokenLen];
            BOOL rightBoundary = (after == L'\0') || !iswalnum(after);
            if (leftBoundary && rightBoundary)
                return TRUE;
        }
    }
    return FALSE;
}

/* Check reader availability and card presence through the Windows smart-card service.
   This does not read a PIN or attempt to use the card's private key. */
static void get_smartcard_reader_status(wchar_t* readerStatus, size_t readerStatusCch,
    wchar_t* cardStatus, size_t cardStatusCch)
{
    SCARDCONTEXT context = 0;
    LONG rc;
    DWORD chars = 0;
    wchar_t readers[4096];
    BOOL readerFound = FALSE;
    BOOL cardFound = FALSE;
    BOOL cardStateUnknown = FALSE;

    if (!readerStatus || readerStatusCch == 0 || !cardStatus || cardStatusCch == 0)
        return;
    StringCchCopyW(readerStatus, readerStatusCch, L"Not checked");
    StringCchCopyW(cardStatus, cardStatusCch, L"Not checked");

    rc = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &context);
    if (rc != SCARD_S_SUCCESS) {
        StringCchCopyW(readerStatus, readerStatusCch,
            rc == SCARD_E_NO_SERVICE ? L"Smart Card service not running" : L"Status unavailable");
        StringCchCopyW(cardStatus, cardStatusCch, L"Unknown");
        return;
    }

    rc = SCardListReadersW(context, NULL, NULL, &chars);
    if (rc == SCARD_E_NO_READERS_AVAILABLE || chars <= 1) {
        StringCchCopyW(readerStatus, readerStatusCch, L"No reader detected");
        StringCchCopyW(cardStatus, cardStatusCch, L"Not available (no reader)");
        SCardReleaseContext(context);
        return;
    }
    if (rc != SCARD_S_SUCCESS || chars > ARRAY_COUNT(readers)) {
        StringCchCopyW(readerStatus, readerStatusCch, L"Reader enumeration failed");
        StringCchCopyW(cardStatus, cardStatusCch, L"Unknown");
        SCardReleaseContext(context);
        return;
    }

    ZeroMemory(readers, sizeof(readers));
    rc = SCardListReadersW(context, NULL, readers, &chars);
    if (rc != SCARD_S_SUCCESS) {
        StringCchCopyW(readerStatus, readerStatusCch, L"Reader enumeration failed");
        StringCchCopyW(cardStatus, cardStatusCch, L"Unknown");
        SCardReleaseContext(context);
        return;
    }

    for (wchar_t* reader = readers; *reader; reader += wcslen(reader) + 1) {
        SCARDHANDLE card = 0;
        DWORD protocol = 0;
        LONG connectRc;
        readerFound = TRUE;
        connectRc = SCardConnectW(context, reader, SCARD_SHARE_SHARED,
            SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &card, &protocol);
        if (connectRc == SCARD_S_SUCCESS) {
            cardFound = TRUE;
            SCardDisconnect(card, SCARD_LEAVE_CARD);
            break;
        }
        if (connectRc == SCARD_E_NO_SMARTCARD) {
            /* A reader is present, but no card is inserted in this reader. */
        }
        else {
            /* For example, the reader may be in use by another process, or the card state may be unknown. */
            cardStateUnknown = TRUE;
        }
    }

    StringCchCopyW(readerStatus, readerStatusCch,
        readerFound ? L"Detected" : L"No reader detected");
    if (cardFound)
        StringCchCopyW(cardStatus, cardStatusCch, L"Card detected");
    else if (readerFound && !cardStateUnknown)
        StringCchCopyW(cardStatus, cardStatusCch, L"No card inserted");
    else
        StringCchCopyW(cardStatus, cardStatusCch, L"Could not determine");

    SCardReleaseContext(context);
}

/* Detect proCertum CardManager from Windows uninstall registration.
   This is an installation check only; it does not prove that the card middleware
   is running or that the card certificate/private key is usable. */
static BOOL is_procertum_cardmanager_name(const wchar_t* name)
{
    return name && name[0] &&
        (wcsstr(name, L"proCertum CardManager") != NULL ||
            wcsstr(name, L"ProCertum Card Manager") != NULL ||
            wcsstr(name, L"proCertum Card Manager") != NULL);
}

static BOOL find_procertum_cardmanager_installation(void)
{
    static const wchar_t* uninstallPath =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    const REGSAM views[] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    for (int v = 0; v < (int)ARRAY_COUNT(views); ++v) {
        HKEY root = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, uninstallPath, 0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | views[v], &root) != ERROR_SUCCESS)
            continue;
        for (DWORD i = 0; ; ++i) {
            wchar_t subkey[256];
            DWORD cch = ARRAY_COUNT(subkey);
            FILETIME ft;
            LONG er = RegEnumKeyExW(root, i, subkey, &cch, NULL, NULL, NULL, &ft);
            if (er == ERROR_NO_MORE_ITEMS) break;
            if (er != ERROR_SUCCESS) continue;
            HKEY item = NULL;
            if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &item) == ERROR_SUCCESS) {
                wchar_t displayName[512] = L"";
                DWORD type = 0, cb = sizeof(displayName);
                if (RegQueryValueExW(item, L"DisplayName", NULL, &type,
                    (BYTE*)displayName, &cb) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ) &&
                    is_procertum_cardmanager_name(displayName)) {
                    RegCloseKey(item);
                    RegCloseKey(root);
                    return TRUE;
                }
                RegCloseKey(item);
            }
        }
        RegCloseKey(root);
    }
    return FALSE;
}

static void refresh_certificate_source_status(void)
{
    static wchar_t thumb[128];
    wchar_t provider[256] = L"Not checked";
    wchar_t readerStatus[128] = L"Not checked";
    wchar_t cardStatus[128] = L"Not checked";
    wchar_t report[2048];
    wchar_t kspImage[512] = L"";
    wchar_t cspImage[512] = L"";
    wchar_t pkcsPath[512] = L"";
    wchar_t kspPath[512] = L"";
    wchar_t cspPath[512] = L"";
    BOOL privateKeyAvailable = FALSE;
    DWORD privateKeyStatus = ERROR_SUCCESS;
    BOOL isCng = FALSE;
    BOOL kspRegistered, cspRegistered;
    BOOL pkcsFound, kspDllFound, cspDllFound;
    BOOL simplySignProcess;
    BOOL certPresent;
    BOOL possibleSimplySignVirtualCard;
    BOOL cardManagerInstalled;
    BOOL signtoolAvailable = FALSE;
    wchar_t* configuredSignTool = NULL;
    wchar_t keyState[192];
    const wchar_t* preference;

    GetWindowTextW(g_cert, thumb, (int)ARRAY_COUNT(thumb));
    cardManagerInstalled = find_procertum_cardmanager_installation();

    /* PATH_CAP is intentionally large for long Windows paths. Keep this
       64-KiB temporary buffer off the UI thread's stack. */
    configuredSignTool = (wchar_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
        (SIZE_T)PATH_CAP * sizeof(wchar_t));
    if (configuredSignTool) {
        if (g_tool)
            GetWindowTextW(g_tool, configuredSignTool, PATH_CAP);
        signtoolAvailable = path_is_signtool(configuredSignTool);
        HeapFree(GetProcessHeap(), 0, configuredSignTool);
        configuredSignTool = NULL;
    }
    certPresent = get_certificate_provider_info(thumb, provider,
        ARRAY_COUNT(provider), &privateKeyAvailable, &privateKeyStatus, &isCng);
    get_smartcard_reader_status(readerStatus, ARRAY_COUNT(readerStatus),
        cardStatus, ARRAY_COUNT(cardStatus));

    simplySignProcess = process_name_running(L"SimplySign.exe") ||
        process_name_running(L"SimplySignDesktop.exe") ||
        process_name_running(L"SimplySign.Desktop.exe");

    kspRegistered = registry_string_value_exists(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Providers\\SimplySign KSP\\UM",
        L"Image", kspImage, ARRAY_COUNT(kspImage));
    cspRegistered = registry_string_value_exists(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\SimplySign CSP",
        L"Image Path", cspImage, ARRAY_COUNT(cspImage));

    pkcsFound = system_dll_exists(L"SimplySignPKCS.dll", pkcsPath, ARRAY_COUNT(pkcsPath));
    kspDllFound = system_dll_exists(L"SimplySignKSP.dll", kspPath, ARRAY_COUNT(kspPath));
    cspDllFound = system_dll_exists(L"SimplySignCSP.dll", cspPath, ARRAY_COUNT(cspPath));

    /* A certificate associated with Microsoft's generic smart-card KSP may
       be backed by a physical card OR by a virtual smart card exposed by
       SimplySign. The running SimplySign process and installed providers are
       supporting evidence only; they must never override the certificate's
       own provider association. Report this as a possible virtual-card case. */
    possibleSimplySignVirtualCard = certPresent &&
        _wcsicmp(provider, L"Microsoft Smart Card Key Storage Provider") == 0 &&
        simplySignProcess && kspRegistered && kspDllFound &&
        _wcsicmp(readerStatus, L"No reader detected") == 0;

    preference = g_certificateSource == 1 ? L"Physical Card" :
        (g_certificateSource == 2 ? L"SimplySign (Cloud)" : L"Auto Detect");
    if (!certPresent) {
        StringCchCopyW(keyState, ARRAY_COUNT(keyState),
            L"Not checked (certificate missing)");
    }
    else if (privateKeyAvailable) {
        StringCchCopyW(keyState, ARRAY_COUNT(keyState),
            L"Opened silently (no PIN prompt)");
    }
    else {
        swprintf_s(keyState, ARRAY_COUNT(keyState),
            L"PIN required during signing (silent access unavailable, status 0x%08lX); enter the smart-card PIN if prompted",
            privateKeyStatus);
    }

    /* Keep the main window concise. Full provider/module data is available on demand. */
    swprintf_s(g_certSourceDetails, ARRAY_COUNT(g_certSourceDetails),
        L"Expected provider: %ls\r\n"
        L"Certificate: %ls\r\n"
        L"Smart card reader: %ls\r\n"
        L"Smart card: %ls\r\n"
        L"Private key: %ls\r\n"
        L"Key provider: %ls\r\n"
        L"SimplySign Desktop: %ls\r\n"
        L"SimplySign KSP registration: %ls\r\n"
        L"SimplySign CSP registration: %ls\r\n"
        L"SimplySign DLLs - PKCS: %ls | KSP: %ls | CSP: %ls\r\n"
        L"Microsoft SignTool: %ls\r\n"
        L"proCertum CardManager: %ls (installation registration)\r\n\r\n"
        L"Signing requirements\r\n"
        L"Physical card: Microsoft SignTool + proCertum CardManager + card reader, inserted card and usable certificate.\r\n"
        L"SimplySign Cloud: Microsoft SignTool + SimplySign Desktop, signed-in session and available cloud certificate.\r\n\r\n"
        L"Current configuration summary\r\n"
        L"%ls\r\n\r\n"
        L"Provider diagnostics are indicative only. Installed components do not prove that a user is signed in, that a key is reachable, or that signing will succeed.",
        preference, certPresent ? L"Found" : L"Not found",
        readerStatus, cardStatus, keyState,
        certPresent ? provider : L"Unknown",
        simplySignProcess ? L"Detected" : L"Not detected",
        kspRegistered ? L"Registered" : L"Not registered",
        cspRegistered ? L"Registered" : L"Not registered",
        pkcsFound ? L"Found" : L"Not found",
        kspDllFound ? L"Found" : L"Not found",
        cspDllFound ? L"Found" : L"Not found",
        signtoolAvailable ? L"Found and Microsoft-signed" : L"Missing or invalid path/signature",
        cardManagerInstalled ? L"Detected" : L"Not detected",
        g_certificateSource == 1
        ? (cardManagerInstalled ? L"Physical-card middleware detected. Verify SignTool, reader, card and certificate before signing."
            : L"MISSING: proCertum CardManager. Install it for physical-card signing; Microsoft SignTool is also required.")
        : (g_certificateSource == 2
            ? (!simplySignProcess
                ? L"MISSING/RUNNING: SimplySign Desktop is not detected. Start it and sign in; Microsoft SignTool is also required."
                : L"SimplySign Desktop process detected. Confirm sign-in and cloud-key availability; Microsoft SignTool is also required.")
            : L"Auto Detect is selected. Requirements depend on the certificate source chosen for the signing operation."));

    if (g_certificateSource == 1) {
        if (!cardManagerInstalled) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"proCertum CardManager was not detected. It is required for physical-card signing. Install/start CardManager, then refresh Technical details. Microsoft SignTool is also required.");
        }
        else if (!certPresent) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"Physical Card is selected, but the configured certificate was not found. Check the certificate SHA-1 and Windows certificate store.");
        }
        else if (_wcsicmp(readerStatus, L"No reader detected") == 0) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"Physical Card is selected, but no smart-card reader is detected. Connect the reader before signing.");
        }
        else if (_wcsicmp(cardStatus, L"No card inserted") == 0) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"Physical Card is selected. A reader is detected, but no smart card is inserted.");
        }
        else if (_wcsicmp(cardStatus, L"Card detected") == 0) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"Physical Card is selected and a smart card is detected. A PIN or card confirmation may be required when signing.");
        }
        else {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"Physical Card is selected. The reader is detected, but card availability could not be determined. Check the card before signing.");
        }
    }
    else if (g_certificateSource == 2) {
        if (!certPresent) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"SimplySign (Cloud) is selected, but the configured certificate was not found. Sign in to SimplySign and check the Windows certificate store.");
        }
        else if (!simplySignProcess) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"SimplySign (Cloud) is selected, but SimplySign Desktop is not detected. Start SimplySign and sign in before signing.");
        }
        else if (text_contains_simplysign(provider)) {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"SimplySign (Cloud) is selected. SimplySign Desktop is detected; sign-in and cloud-key access will be checked when signing starts.");
        }
        else {
            StringCchCopyW(report, ARRAY_COUNT(report),
                L"SimplySign (Cloud) is selected, but the certificate provider is not identified as SimplySign. Check the configured certificate SHA-1.");
        }
    }
    else {
        /* Auto Detect is a signing-time decision. Do not show device/provider
           predictions in the main window: they can become stale as readers
           are connected or SimplySign starts/stops. Live diagnostics remain
           available in the Technical details window. */
        StringCchCopyW(report, ARRAY_COUNT(report),
            L"Automatic certificate selection is enabled. The certificate source will be determined when signing starts.");
    }
    if (g_certSourceStatus) SetWindowTextW(g_certSourceStatus, report);

    if (!certPresent)
        status(L"Certificate not found. Check the configured SHA-1 thumbprint and selected provider.");
    else if (!privateKeyAvailable)
        status(L"Certificate found. Private-key access may require a PIN or provider sign-in during signing.");
    else
        status(L"Certificate found. Continue with signing to verify that the private key is accessible.");
}

/* SimplySign can log out or exit without generating WM_DEVICECHANGE.
   Poll only its process presence for the concise main-window hint. Do not
   run full certificate/private-key diagnostics on every timer tick. */
static void refresh_simplysign_main_status(void)
{
    wchar_t report[512];
    wchar_t thumb[128] = L"";
    BOOL simplySignProcess;

    if (!g_certSourceStatus || g_certificateSource != 2)
        return;

    GetWindowTextW(g_cert, thumb, (int)ARRAY_COUNT(thumb));
    simplySignProcess = process_name_running(L"SimplySign.exe") ||
        process_name_running(L"SimplySignDesktop.exe") ||
        process_name_running(L"SimplySign.Desktop.exe");

    if (!thumb[0]) {
        StringCchCopyW(report, ARRAY_COUNT(report),
            L"SimplySign (Cloud) is selected, but no certificate SHA-1 is configured.");
    }
    else if (!simplySignProcess) {
        StringCchCopyW(report, ARRAY_COUNT(report),
            L"SimplySign (Cloud) is selected, but SimplySign Desktop is not detected. Start the application and sign in before signing.");
    }
    else {
        StringCchCopyW(report, ARRAY_COUNT(report),
            L"SimplySign (Cloud) is selected. SimplySign Desktop is detected; sign-in and cloud-key access will be checked when signing starts.");
    }
    SetWindowTextW(g_certSourceStatus, report);
}

/* Write non-secret preflight diagnostics. Never log OTPs, PINs, private keys,
   or authentication tokens. Provider name is diagnostic only; it is not used
   to broaden the SimplySign acceptance rule. */
static void log_signing_preflight(const wchar_t* thumbprint,
    const wchar_t* toolPath, const wchar_t* timestampUrl)
{
    static wchar_t provider[256];
    static wchar_t path[PATH_CAP];
    BOOL keyAvailable = FALSE, isCng = FALSE;
    DWORD keyStatus = ERROR_SUCCESS;
    BOOL certFound = get_certificate_provider_info(thumbprint, provider,
        ARRAY_COUNT(provider), &keyAvailable, &keyStatus, &isCng);
    const wchar_t* source = g_certificateSource == 2 ? L"SimplySign Cloud" :
        (g_certificateSource == 1 ? L"Physical Card" : L"Auto Detect");
    if (!maintain_log_archive()) return;
    if (!build_log_file_path(L"CertumTechnicalLog.txt", path, ARRAY_COUNT(path)))
        return;
    FILE* f = NULL;
    if (_wfopen_s(&f, path, L"a, ccs=UTF-8") != 0 || !f) return;
    SYSTEMTIME t; GetLocalTime(&t);
    fwprintf(f,
        L"[PRE-SIGN DIAGNOSTICS %04u-%02u-%02u %02u:%02u:%02u]\r\n"
        L"Certificate source: %ls\r\nCertificate SHA-1: %ls\r\n"
        L"Certificate found in Current User\\Personal: %ls\r\n"
        L"Windows key provider: %ls\r\nKey type: %ls\r\n"
        L"Silent private-key access: %ls\r\nPrivate-key status: 0x%08lX\r\n"
        L"SignTool path: %ls\r\nSignTool path validation: %ls\r\n"
        L"Timestamp URL: %ls\r\n"
        L"Note: silent key access is diagnostic only; it does not prove interactive signing will fail.\r\n"
        L"------------------------------------------------------------\r\n",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
        source, thumbprint ? thumbprint : L"", certFound ? L"Yes" : L"No",
        provider[0] ? provider : L"Unavailable",
        isCng ? L"CNG/KSP" : L"CryptoAPI/CSP",
        keyAvailable ? L"Available without interaction" : L"Not available silently",
        keyStatus, toolPath ? toolPath : L"", path_is_signtool(toolPath) ? L"Valid" : L"Invalid",
        timestampUrl ? timestampUrl : L"");
    fclose(f);
}

/* Verify the selected certificate's provider before signing.
   Windows uses the CSP/KSP associated with the certificate; this selection does not
   change the private-key provider. */
static BOOL confirm_expected_certificate_provider(const wchar_t* thumbprint)
{
    wchar_t provider[256] = L"";
    BOOL privateKeyAvailable = FALSE;
    BOOL isCng = FALSE;
    BOOL certFound;
    BOOL isSimplySign;
    DWORD privateKeyStatus = ERROR_SUCCESS;
    const wchar_t* expected;
    wchar_t message[1024];

    certFound = get_certificate_provider_info(thumbprint, provider,
        ARRAY_COUNT(provider), &privateKeyAvailable, &privateKeyStatus, &isCng);
    if (!certFound) {
        MessageBoxW(g_hwnd,
            L"The configured certificate was not found in Current User\\Personal (MY).\r\n\r\n"
            L"Refresh the certificate status and check the SHA-1 thumbprint before signing.",
            L"Certificate provider check", MB_OK | MB_ICONWARNING);
        return FALSE;
    }

    isSimplySign = text_contains_simplysign(provider);
    if (g_certificateSource == 0 && g_autoOperationSource == 0) {
        /* Auto Detect identifies SimplySign from the certificate's actual
           Windows provider. It does not infer a physical card merely because
           SimplySign was not found; the certificate's CSP/KSP remains authoritative. */
        if (isSimplySign && !privateKeyAvailable) {
            swprintf_s(message, ARRAY_COUNT(message),
                L"Auto Detect identified a SimplySign Cloud certificate, but Windows cannot currently open its private key (status 0x%08lX).\r\n\r\n"
                L"Sign in to SimplySign Desktop and wait until the cloud key is available. The signing operation was not started, so no repeated login prompt will be triggered.",
                privateKeyStatus);
            MessageBoxW(g_hwnd, message, L"SimplySign is not authenticated",
                MB_OK | MB_ICONWARNING);
            return FALSE;
        }
        return TRUE;
    }

    expected = (g_certificateSource == 2 || g_autoOperationSource == 2) ?
        L"SimplySign (Cloud)" : L"Physical Card";

    /* Cloud mode must never silently fall through to a certificate whose
       associated provider is not SimplySign. The provider preference does not
       change the CSP/KSP attached to a certificate. */
    if ((g_certificateSource == 2 || g_autoOperationSource == 2) && !isSimplySign) {
        swprintf_s(message, ARRAY_COUNT(message),
            L"Cloud signing was stopped because the selected certificate is not identified as a SimplySign certificate.\r\n\r\n"
            L"Windows provider: %ls\r\n\r\n"
            L"The certificate is selected by its SHA-1 thumbprint. The source selector does not convert a physical-card certificate into a cloud certificate.\r\n\r\n"
            L"Sign in to SimplySign Desktop, confirm that the SimplySign certificate is present in Windows Current User\\Personal, and enter that certificate's SHA-1 thumbprint.\r\n\r\n"
            L"No signing was started.",
            provider[0] ? provider : L"Provider metadata unavailable");
        MessageBoxW(g_hwnd, message, L"SimplySign certificate required",
            MB_OK | MB_ICONWARNING);
        return FALSE;
    }

    if (privateKeyAvailable && (g_certificateSource == 2 || g_autoOperationSource == 2) && isSimplySign)
        return TRUE;
    if (privateKeyAvailable && g_certificateSource == 1 && !isSimplySign &&
        provider[0] && !wcsstr(provider, L"unavailable") &&
        !wcsstr(provider, L"Unknown"))
        return TRUE;

    if (!privateKeyAvailable) {
        if ((g_certificateSource == 2 || g_autoOperationSource == 2) && isSimplySign) {
            swprintf_s(message, ARRAY_COUNT(message),
                L"Expected provider: %ls\r\n"
                L"Windows provider: %ls\r\n\r\n"
                L"The selected certificate is associated with SimplySign, but Windows could not open its private key silently (status 0x%08lX). This does not by itself prove that interactive access will fail. Sign in to SimplySign Desktop and complete any required user verification.\r\n\r\n"
                L"Continue and let SignTool test access to the cloud private key?",
                expected, provider, privateKeyStatus);
        }
        else {
            /* Physical-card providers commonly require an interactive PIN.
               A failed silent open is diagnostic only; let SignTool request
               the PIN and report any real key-access failure during signing. */
            status(L"Physical-card private key requires interactive access. Continue with signing; Windows may request the card PIN.");
            return TRUE;
        }
    }
    else {
        swprintf_s(message, ARRAY_COUNT(message),
            L"Expected provider: %ls\r\n"
            L"Windows provider: %ls\r\n\r\n"
            L"The provider name does not confirm the selected source. The certificate is still selected by its SHA-1 thumbprint, and Windows uses the provider associated with that certificate.\r\n\r\n"
            L"Continue anyway?",
            expected, provider[0] ? provider : (isCng ? L"Unknown CNG provider" : L"Unknown CryptoAPI provider"));
    }

    return MessageBoxW(g_hwnd, message, L"Certificate provider confirmation",
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

static BOOL is_signable_file(const wchar_t* path)
{
    if (!path || !path[0]) return FALSE;

    /* Find the file name first so dots in directory names are ignored. */
    const wchar_t* fileName = path;
    const wchar_t* backslash = wcsrchr(path, L'\\');
    const wchar_t* slash = wcsrchr(path, L'/');
    if (backslash && (!slash || backslash > slash)) fileName = backslash + 1;
    else if (slash) fileName = slash + 1;

    if (!fileName[0]) return FALSE;

    const wchar_t* dot = wcsrchr(fileName, L'.');
    if (!dot || dot == fileName) return FALSE;

    return _wcsicmp(dot, L".exe") == 0 || _wcsicmp(dot, L".dll") == 0 ||
        _wcsicmp(dot, L".msi") == 0 || _wcsicmp(dot, L".sys") == 0 ||
        _wcsicmp(dot, L".ocx") == 0 || _wcsicmp(dot, L".cab") == 0 ||
        _wcsicmp(dot, L".ps1") == 0;
}

/* Add supported files from one folder level only; subfolders are not traversed. */
static void add_folder_files(const wchar_t* folder, FILE_ADD_COUNTS* counts)
{
    if (!folder || !folder[0]) { if (counts) ++counts->invalid; return; }

    DWORD attrs = GetFileAttributesW(folder);
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        if (counts) ++counts->invalid;
        return;
    }

    static wchar_t pattern[PATH_CAP];
    if (swprintf_s(pattern, ARRAY_COUNT(pattern), L"%ls\\*", folder) < 0) {
        if (counts) ++counts->invalid;
        return;
    }

    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) {
        if (counts) ++counts->invalid;
        return;
    }

    UINT entryCount = 0;
    UINT supportedCandidates = 0;

    do {
        /* Ignore the standard current-directory and parent-directory entries. */
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0)
            continue;

        ++entryCount;

        /* Folder scanning is intentionally limited to the selected folder level. */
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;

        if (!is_signable_file(data.cFileName))
            continue;

        ++supportedCandidates;
        static wchar_t full[PATH_CAP];
        if (swprintf_s(full, ARRAY_COUNT(full), L"%ls\\%ls", folder, data.cFileName) < 0) {
            if (counts) ++counts->invalid;
            continue;
        }
        add_one_file(full, counts);
    } while (FindNextFileW(find, &data));

    DWORD findError = GetLastError();
    FindClose(find);

    if (findError != ERROR_NO_MORE_FILES) {
        if (counts) ++counts->invalid;
        return;
    }

    /* Report truly empty folders separately from folders containing unsupported files. */
    if (counts && entryCount == 0) {
        ++counts->emptyFolders;
    }
    else if (counts && supportedCandidates == 0) {
        ++counts->noSupportedFiles;
    }
}

static void show_add_counts(const wchar_t* operation, const FILE_ADD_COUNTS* counts)
{
    wchar_t message[448];
    if (counts->emptyFolders == 1 && counts->added == 0 &&
        counts->duplicates == 0 && counts->noSupportedFiles == 0 &&
        counts->invalid == 0 && counts->limit == 0) {
        swprintf_s(message, ARRAY_COUNT(message),
            L"No files were added.\r\nThe selected folder is empty.\r\n\r\nTotal: %d/%d",
            g_count, MAX_FILES);
        status(L"No files added: the selected folder is empty.");
        MessageBoxW(g_hwnd, message, L"Empty folder", MB_OK | MB_ICONINFORMATION);
        return;
    }

    swprintf_s(message, ARRAY_COUNT(message),
        L"%ls\r\nAdded: %u | Duplicates: %u | Empty folders: %u | No supported files: %u | Invalid/unavailable: %u | Limit: %u | Total: %d/%d",
        operation, counts->added, counts->duplicates, counts->emptyFolders,
        counts->noSupportedFiles, counts->invalid, counts->limit, g_count, MAX_FILES);
    status(message);
    if (counts->invalid || counts->limit || counts->emptyFolders || counts->noSupportedFiles)
        MessageBoxW(g_hwnd, message, L"File selection results", MB_OK | MB_ICONWARNING);
}

static void add_folder(void)
{
    BROWSEINFOW bi;
    ZeroMemory(&bi, sizeof(bi));
    bi.hwndOwner = g_hwnd;
    bi.lpszTitle = L"Select a folder containing files to sign or verify";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;

    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;

    static wchar_t folder[PATH_CAP] = L"";
    BOOL gotPath = SHGetPathFromIDListW(pidl, folder);
    CoTaskMemFree(pidl);
    if (!gotPath || !folder[0]) return;

    FILE_ADD_COUNTS counts = { 0 };
    add_folder_files(folder, &counts);
    wcscpy_s(g_lastFolder, ARRAY_COUNT(g_lastFolder), folder);
    save_settings();
    show_add_counts(L"Folder scan complete (subfolders were not scanned).", &counts);
}

/* Use the classic common dialog. Supply the complete current file path in
   lpstrFile and leave lpstrInitialDir NULL. Windows otherwise may prefer the
   common-dialog MRU folder over lpstrInitialDir, which caused Browse to reopen
   the directory used by an earlier test. */
static BOOL browse_for_signtool(HWND owner, const wchar_t* currentPath,
    wchar_t* selectedPath, size_t selectedCch, DWORD* dialogError)
{
    OPENFILENAMEW ofn;
    wchar_t* fileBuffer = NULL;
    wchar_t* initialDir = NULL;
    BOOL result = FALSE;

    if (dialogError) *dialogError = 0;
    if (!selectedPath || selectedCch == 0) return FALSE;
    selectedPath[0] = L'\0';

    /* Keep large path buffers off the stack. */
    fileBuffer = (wchar_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
        (size_t)PATH_CAP * sizeof(wchar_t));
    initialDir = (wchar_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
        (size_t)PATH_CAP * sizeof(wchar_t));
    if (!fileBuffer || !initialDir) {
        if (dialogError) *dialogError = ERROR_NOT_ENOUGH_MEMORY;
        goto cleanup;
    }

    /* Never pass a stale or invalid SignTool path to the common dialog.
       A valid current path is used only to choose its containing folder. */
    if (currentPath && currentPath[0] && path_is_signtool(currentPath)) {
        if (SUCCEEDED(StringCchCopyW(initialDir, PATH_CAP, currentPath))) {
            wchar_t* slash = wcsrchr(initialDir, L'\\');
            if (slash) {
                if (slash == initialDir + 2 && initialDir[1] == L':')
                    slash[1] = L'\0';
                else
                    *slash = L'\0';
            }
            else {
                initialDir[0] = L'\0';
            }
        }
    }

    /* When the saved path is missing or invalid, start in the SDK's usual
       installation area instead of letting the dialog reuse a broken path. */
    if (!initialDir[0]) {
        DWORD n = GetEnvironmentVariableW(L"ProgramFiles(x86)", initialDir,
            (DWORD)PATH_CAP);
        if (n > 0 && n < PATH_CAP) {
            if (FAILED(StringCchCatW(initialDir, PATH_CAP, L"\\Windows Kits\\10\\bin")))
                initialDir[0] = L'\0';
        }
    }
    if (!initialDir[0])
        StringCchCopyW(initialDir, PATH_CAP, L"C:\\");

    StringCchCopyW(fileBuffer, PATH_CAP, L"signtool.exe");
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"SignTool executable (signtool.exe)\0signtool.exe\0Executable files (*.exe)\0*.exe\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuffer;
    ofn.nMaxFile = PATH_CAP;
    ofn.lpstrInitialDir = initialDir;
    ofn.lpstrTitle = L"Select Windows SDK SignTool";
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST |
        OFN_HIDEREADONLY | OFN_NOCHANGEDIR;

    if (!GetOpenFileNameW(&ofn)) {
        if (dialogError) *dialogError = CommDlgExtendedError();
        goto cleanup;
    }

    if (FAILED(StringCchCopyW(selectedPath, selectedCch, fileBuffer))) {
        if (dialogError) *dialogError = ERROR_INSUFFICIENT_BUFFER;
        goto cleanup;
    }
    result = TRUE;

cleanup:
    if (initialDir) HeapFree(GetProcessHeap(), 0, initialDir);
    if (fileBuffer) HeapFree(GetProcessHeap(), 0, fileBuffer);
    return result;
}

static void add_files(void)
{
    /* The common dialog may return one path or a double-NUL multi-string. */
    static wchar_t buf[PATH_CAP * 8];
    ZeroMemory(buf, sizeof(buf));
    OPENFILENAMEW o = { 0 };
    o.lStructSize = sizeof(o); o.hwndOwner = g_hwnd;
    o.lpstrFilter = L"Supported files (*.exe;*.dll;*.msi;*.sys;*.ocx;*.cab;*.ps1)\0*.exe;*.dll;*.msi;*.sys;*.ocx;*.cab;*.ps1\0";
    o.nFilterIndex = 1;
    o.lpstrFile = buf; o.nMaxFile = (DWORD)ARRAY_COUNT(buf);
    o.lpstrInitialDir = g_lastFolder[0] ? g_lastFolder : NULL;
    o.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_HIDEREADONLY | OFN_NOCHANGEDIR;
    o.lpstrTitle = L"Select files to sign or verify";
    if (!GetOpenFileNameW(&o)) return;

    FILE_ADD_COUNTS counts = { 0 };
    const size_t capacity = ARRAY_COUNT(buf);
    size_t firstLen = 0;
    while (firstLen < capacity && buf[firstLen] != L'\0')
        ++firstLen;
    if (firstLen == 0 || firstLen >= capacity) {
        ++counts.invalid;
        show_add_counts(L"File selection could not be parsed.", &counts);
        return;
    }

    /* The bounded scan above found the terminator; make it explicit for analysis. */
    buf[firstLen] = L'\0';

    size_t offset = firstLen + 1;
    if (offset >= capacity || buf[offset] == L'\0') {
        static wchar_t folder[PATH_CAP];
        if (firstLen >= ARRAY_COUNT(folder) ||
            wcscpy_s(folder, ARRAY_COUNT(folder), buf) != 0) {
            ++counts.invalid;
        }
        else {
            wchar_t* slash = wcsrchr(folder, L'\\');
            if (slash) *slash = L'\0';
            add_one_file(buf, &counts);
            if (folder[0]) wcscpy_s(g_lastFolder, ARRAY_COUNT(g_lastFolder), folder);
        }
    }
    else {
        static wchar_t folder[PATH_CAP];
        if (firstLen >= ARRAY_COUNT(folder) ||
            wcscpy_s(folder, ARRAY_COUNT(folder), buf) != 0) {
            ++counts.invalid;
        }
        else {
            wcscpy_s(g_lastFolder, ARRAY_COUNT(g_lastFolder), folder);
            size_t pos = offset;
            BOOL terminated = FALSE;
            while (pos < capacity) {
                size_t remaining = capacity - pos;
                size_t nameLen = 0;
                while (nameLen < remaining && buf[pos + nameLen] != L'\0')
                    ++nameLen;
                if (nameLen == 0) {
                    terminated = TRUE;
                    break;
                }
                if (nameLen >= remaining) {
                    ++counts.invalid;
                    break;
                }

                static wchar_t full[PATH_CAP];
                int written = swprintf_s(full, ARRAY_COUNT(full),
                    L"%ls\\%ls", folder, buf + pos);
                if (written < 0) ++counts.invalid;
                else add_one_file(full, &counts);
                pos += nameLen + 1;
            }
            if (!terminated) ++counts.invalid;
        }
    }

    save_settings();
    wchar_t message[320];
    swprintf_s(message, ARRAY_COUNT(message),
        L"Added: %u | Duplicates skipped: %u | Invalid/unavailable: %u | Limit reached: %u | Total: %d/%d",
        counts.added, counts.duplicates, counts.invalid, counts.limit, g_count, MAX_FILES);
    status(message);
    if (counts.invalid || counts.limit)
        MessageBoxW(g_hwnd, message, L"File selection results", MB_OK | MB_ICONWARNING);
}

static void get_log_path(wchar_t* path, size_t cch)
{
    if (!build_log_file_path(L"CertumReleaseLog.csv", path, cch) && path && cch)
        path[0] = L'\0';
}

static void apply_token_color(HWND edit, const wchar_t* token, COLORREF color)
{
    FINDTEXTEXW findText;
    LONG searchFrom = 0;

    if (!edit || !token) return;

    for (;;)
    {
        ZeroMemory(&findText, sizeof(findText));
        findText.chrg.cpMin = searchFrom;
        findText.chrg.cpMax = -1;
        findText.lpstrText = (wchar_t*)token;

        LONG found = (LONG)SendMessageW(edit, EM_FINDTEXTEXW,
            (WPARAM)FR_DOWN, (LPARAM)&findText);
        if (found < 0) break;

        CHARRANGE range = findText.chrgText;
        SendMessageW(edit, EM_EXSETSEL, 0, (LPARAM)&range);

        CHARFORMAT2W format;
        ZeroMemory(&format, sizeof(format));
        format.cbSize = sizeof(format);
        format.dwMask = CFM_COLOR | CFM_BOLD;
        format.crTextColor = color;
        format.dwEffects = CFE_BOLD;
        SendMessageW(edit, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&format);

        searchFrom = range.cpMax;
        if (searchFrom <= found) break;
    }
}

static void apply_result_colors(HWND edit)
{
    if (!edit) return;

    /*
       Search the actual Rich Edit control text. Rich Edit normalizes CRLF
       line endings, so offsets calculated from the original source string
       can drift and color only part of a status token.
    */
    apply_token_color(edit, L"[SUCCESS]", RGB(0, 128, 0));
    apply_token_color(edit, L"[VALID - OTHER SIGNER]", RGB(0, 128, 0));
    apply_token_color(edit, L"[VALID - IDENTITY UNVERIFIED]", RGB(192, 96, 0));
    apply_token_color(edit, L"[FAILED]", RGB(190, 0, 0));

    CHARRANGE caret = { 0, 0 };
    SendMessageW(edit, EM_EXSETSEL, 0, (LPARAM)&caret);
}

static LRESULT CALLBACK result_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m)
    {
    case WM_CREATE:
    {
        HINSTANCE hi = (HINSTANCE)GetWindowLongPtrW(h, GWLP_HINSTANCE);
        CreateWindowExW(0, L"STATIC", L"Operation results",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            18, 14, 720, 24, h, NULL, hi, NULL);

        HWND edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"RICHEDIT50W",
            g_resultText ? g_resultText : L"No result details.",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_LEFT | ES_MULTILINE |
            ES_AUTOVSCROLL | ES_READONLY,
            18, 44, 744, 390, h, (HMENU)(INT_PTR)ID_RESULT_EDIT, hi, NULL);
        apply_result_colors(edit);

        CreateWindowExW(0, L"BUTTON", L"Copy details",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            18, 446, 112, 30, h, (HMENU)(INT_PTR)ID_RESULT_COPY, hi, NULL);
        CreateWindowExW(0, L"BUTTON", L"Open log folder",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            140, 446, 126, 30, h, (HMENU)(INT_PTR)ID_RESULT_LOG, hi, NULL);
        CreateWindowExW(0, L"BUTTON", L"Close",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            680, 446, 82, 30, h, (HMENU)(INT_PTR)ID_RESULT_CLOSE, hi, NULL);
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp))
        {
        case ID_RESULT_COPY:
        {
            HWND edit = GetDlgItem(h, ID_RESULT_EDIT);
            int len = GetWindowTextLengthW(edit);
            HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, ((SIZE_T)len + 1) * sizeof(wchar_t));
            if (mem)
            {
                wchar_t* dst = (wchar_t*)GlobalLock(mem);
                if (dst)
                {
                    GetWindowTextW(edit, dst, len + 1);
                    GlobalUnlock(mem);
                    if (OpenClipboard(h))
                    {
                        EmptyClipboard();
                        SetClipboardData(CF_UNICODETEXT, mem);
                        CloseClipboard();
                    }
                    else GlobalFree(mem);
                }
                else GlobalFree(mem);
            }
            return 0;
        }
        case ID_RESULT_LOG:
            open_log_folder(h);
            return 0;
        case ID_RESULT_CLOSE:
            DestroyWindow(h);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void show_results(void)
{
    if (!g_richEditModule)
        g_richEditModule = LoadLibraryW(L"Msftedit.dll");
    static const wchar_t cls[] = L"CertumCSMResults";
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = result_proc;
    wc.hInstance = g_hinst;
    wc.lpszClassName = cls;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    if (!GetClassInfoW(g_hinst, cls, &wc)) RegisterClassW(&wc);

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME,
        cls, L"Signing and verification results",
        WS_CAPTION | WS_SYSMENU | WS_POPUP,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 530,
        g_hwnd, NULL, g_hinst, NULL);
    if (!dlg) return;

    RECT owner, wr;
    GetWindowRect(g_hwnd, &owner);
    GetWindowRect(dlg, &wr);
    SetWindowPos(dlg, NULL,
        owner.left + ((owner.right - owner.left) - (wr.right - wr.left)) / 2,
        owner.top + ((owner.bottom - owner.top) - (wr.bottom - wr.top)) / 2,
        0, 0, SWP_NOSIZE | SWP_NOZORDER);

    EnableWindow(g_hwnd, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);
    MSG msg;
    while (IsWindow(dlg) && GetMessageW(&msg, NULL, 0, 0) > 0)
    {
        if (!IsDialogMessageW(dlg, &msg))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(g_hwnd, TRUE);
    SetActiveWindow(g_hwnd);
}

static void append_result(wchar_t* buffer, size_t capacity, size_t* used,
    const wchar_t* text)
{
    if (*used >= capacity - 1) return;
    int n = _snwprintf_s(buffer + *used, capacity - *used, _TRUNCATE, L"%ls", text);
    if (n > 0) *used += (size_t)n;
}

static BOOL contains_text_ci(const wchar_t* text, const wchar_t* token)
{
    if (!text || !token || !token[0]) return FALSE;
    const size_t tokenLen = wcslen(token);
    for (const wchar_t* p = text; *p; ++p)
        if (_wcsnicmp(p, token, tokenLen) == 0) return TRUE;
    return FALSE;
}

static BOOL is_file_in_use_error(const wchar_t* output)
{
    if (!output || !output[0]) return FALSE;

    /* Prefer stable HRESULT identifiers; also recognize common English
       SignTool/Windows text. SignTool output may be localized, so this is a
       best-effort classification rather than a definitive lock detector. */
    if (contains_text_ci(output, L"0x80070020") ||
        contains_text_ci(output, L"0x80070021") ||
        contains_text_ci(output, L"32 (0x20)") ||
        contains_text_ci(output, L"33 (0x21)"))
        return TRUE;

    static const wchar_t* const phrases[] = {
        L"being used by another process",
        L"used by another process",
        L"sharing violation",
        L"lock violation",
        L"file is locked",
        L"file is in use",
        L"cannot access the file because it is being used",
        L"cannot access the file because another process"
    };
    for (size_t i = 0; i < ARRAY_COUNT(phrases); ++i)
        if (contains_text_ci(output, phrases[i])) return TRUE;
    return FALSE;
}

static BOOL is_service_timeout_error(const wchar_t* output)
{
    if (!output || !output[0]) return FALSE;

    /* WinINet/WinHTTP timeout HRESULT plus common provider/network wording.
       Keep this separate from timestamp errors, which are classified first. */
    if (contains_text_ci(output, L"0x80072EE2") ||
        contains_text_ci(output, L"ERROR_WINHTTP_TIMEOUT") ||
        contains_text_ci(output, L"ERROR_INTERNET_TIMEOUT"))
        return TRUE;

    static const wchar_t* const phrases[] = {
        L"connection timed out", L"connection timeout",
        L"service timed out", L"service timeout",
        L"request timed out", L"request timeout",
        L"operation timed out", L"operation timeout",
        L"server timed out", L"server did not respond",
        L"timed out waiting for", L"timeout while connecting",
        L"timeout while communicating",
        L"the wait operation timed out",
        L"the semaphore timeout period has expired"
    };
    for (size_t i = 0; i < ARRAY_COUNT(phrases); ++i)
        if (contains_text_ci(output, phrases[i])) return TRUE;
    return FALSE;
}

static const wchar_t* classify_signtool_error(const wchar_t* output, DWORD exitCode,
    BOOL launched)
{
    if (exitCode == ERROR_SHARING_VIOLATION || exitCode == ERROR_LOCK_VIOLATION ||
        is_file_in_use_error(output))
        return L"File is in use or locked by another process";
    if (output && wcsstr(output, L"Signing skipped: the file already has a signature from a different certificate"))
        return L"Existing signature belongs to another certificate - skipped safely";
    if (output && wcsstr(output, L"Signing skipped: the existing signature state could not be determined safely"))
        return L"Existing signature could not be identified - skipped safely";
    if (output && wcsstr(output, L"Signing skipped: the file changed during pre-sign inspection"))
        return L"File changed during inspection - skipped safely";
    if (output && wcsstr(output, L"Signing skipped: the file is unavailable"))
        return L"File unavailable - skipped";
    if (output && wcsstr(output, L"Post-sign check failed"))
        return L"Post-sign certificate identity check failed";
    if (output && wcsstr(output, L"script is already signed by a different certificate"))
        return L"Existing script signature belongs to another certificate - skipped safely";
    if (output && wcsstr(output, L"existing script signature is invalid or indeterminate"))
        return L"Existing script signature is invalid or indeterminate - skipped safely";
    if (output && wcsstr(output, L"SimplySign mode does not use PowerShell Authenticode"))
        return L"PowerShell (.ps1) signing is not supported in SimplySign mode";
    if (output && wcsstr(output, L"PowerShell"))
        return L"PowerShell Authenticode error";
    if (output && (wcsstr(output, L"SignTool.exe was not found") ||
        wcsstr(output, L"Invalid SignTool path"))) return L"SignTool.exe not found";
    if (output && wcsstr(output, L"Windows error: 5")) return L"Access denied - cannot start SignTool";
    if (output && wcsstr(output, L"CreateProcess failed")) return L"Unable to start SignTool";
    if (output && wcsstr(output, L"not a valid Win32 application")) return L"Invalid SignTool executable";
    if (!launched && exitCode == ERROR_TIMEOUT) return L"SignTool timed out";
    if (!launched && exitCode == ERROR_READ_FAULT) return L"SignTool output capture error";
    if (!launched) return L"Process launch error";
    if (exitCode == 0) return L"";
    if (output && (wcsstr(output, L"No signature found") ||
        wcsstr(output, L"No signature") ||
        wcsstr(output, L"no signature")))
        return L"No digital signature";
    if (output && (contains_text_ci(output, L"timestamp") ||
        contains_text_ci(output, L"time-stamp")))
        return L"Timestamp error";
    if ((g_certificateSource == 2 || g_autoOperationSource == 2) &&
        is_service_timeout_error(output))
        return L"SimplySign cloud service timeout - check the network connection and SimplySign service availability";
    if (output && (wcsstr(output, L"private key") ||
        wcsstr(output, L"smart card") ||
        wcsstr(output, L"Smart card") ||
        wcsstr(output, L"PIN")))
        return L"Smart-card / private-key error";
    if (output && (wcsstr(output, L"certificate") ||
        wcsstr(output, L"Certificate") ||
        wcsstr(output, L"cert")))
        return L"Certificate error";
    if (output && (wcsstr(output, L"SignTool Error") ||
        wcsstr(output, L"Error")))
        return L"SignTool error";
    return L"Unknown verification/signing error";
}

static void append_report_block(wchar_t* report, size_t capacity,
    size_t* used, const wchar_t* heading, const wchar_t* value)
{
    /* Append directly to avoid a large temporary stack buffer. */
    append_result(report, capacity, used, heading ? heading : L"");
    append_result(report, capacity, used, L"\r\n");
    append_result(report, capacity, used,
        (value && value[0]) ? value : L"(No additional diagnostic text.)");
    append_result(report, capacity, used, L"\r\n\r\n");
}

static const wchar_t* result_file_name(const wchar_t* path)
{
    const wchar_t* slash = path ? wcsrchr(path, L'\\') : NULL;
    const wchar_t* backslash = path ? wcsrchr(path, L'/') : NULL;
    const wchar_t* last = slash;
    if (backslash && (!last || backslash > last)) last = backslash;
    return last ? last + 1 : (path ? path : L"");
}

static BOOL is_valid_sha1_thumbprint(const wchar_t* value)
{
    wchar_t normalized[41];
    return normalize_sha1(value, normalized);
}

/* A signing source must be present before the Sign action is enabled.
   This is a readiness check only: it never opens a private key or prompts
   for a PIN/SimplySign confirmation. */
static BOOL signing_source_available_for_thumbprint(const wchar_t* thumbprint,
    BOOL physicalCardAvailable, BOOL simplySignAvailable)
{
    wchar_t provider[256] = L"";
    BOOL privateKeyAvailable = FALSE;
    BOOL isCng = FALSE;
    DWORD keyStatus = ERROR_SUCCESS;

    if (!thumbprint || !thumbprint[0] ||
        !get_certificate_provider_info(thumbprint, provider,
            ARRAY_COUNT(provider), &privateKeyAvailable, &keyStatus, &isCng))
        return FALSE;

    if (text_contains_simplysign(provider))
        /* SimplySign uses its own Desktop session and cloud key. CardManager
           is deliberately NOT a requirement for this provider. */
        return simplySignAvailable && privateKeyAvailable;

    /* A physical Certum card requires the card middleware as well as an
       inserted card. A visible certificate/reader alone is insufficient. */
    return physicalCardAvailable && find_procertum_cardmanager_installation();
}

static BOOL is_signing_source_available(void)
{
    wchar_t thumbprint[128] = L"";
    wchar_t physicalThumbprint[128] = L"";
    wchar_t cloudThumbprint[128] = L"";
    wchar_t readerStatus[128] = L"";
    wchar_t cardStatus[128] = L"";
    HKEY key = NULL;
    BOOL physicalCardAvailable;
    BOOL simplySignAvailable;
    BOOL physicalAvailable = FALSE;
    BOOL cloudAvailable = FALSE;

    get_smartcard_reader_status(readerStatus, ARRAY_COUNT(readerStatus),
        cardStatus, ARRAY_COUNT(cardStatus));
    physicalCardAvailable = (wcscmp(cardStatus, L"Card detected") == 0);
    simplySignAvailable = process_name_running(L"SimplySign.exe") ||
        process_name_running(L"SimplySignDesktop.exe") ||
        process_name_running(L"SimplySign.Desktop.exe");

    if (g_certificateSource == 1 || g_certificateSource == 2) {
        GetWindowTextW(g_cert, thumbprint, (int)ARRAY_COUNT(thumbprint));
        return signing_source_available_for_thumbprint(thumbprint,
            g_certificateSource == 1 && physicalCardAvailable,
            g_certificateSource == 2 && simplySignAvailable);
    }

    /* Auto Detect must first evaluate the certificate currently displayed in
       the SHA-1 field. Older configurations and a clean registry may contain
       only the legacy CertificateSHA1 value; requiring the two newer
       provider-specific values here would leave Sign disabled even when the
       displayed physical-card certificate, card and CardManager are ready. */
    GetWindowTextW(g_cert, thumbprint, (int)ARRAY_COUNT(thumbprint));
    if (is_valid_sha1_thumbprint(thumbprint) &&
        signing_source_available_for_thumbprint(thumbprint,
            physicalCardAvailable, simplySignAvailable))
        return TRUE;

    /* Also retain support for separately configured provider certificates.
       A configured certificate alone is not evidence that its device or
       cloud session is currently available. */
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SETTINGS_KEY, 0,
        KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
        if (!registry_read_string(key, L"CertificateSHA1_Physical",
            physicalThumbprint, ARRAY_COUNT(physicalThumbprint)) ||
            !is_valid_sha1_thumbprint(physicalThumbprint))
            physicalThumbprint[0] = L'\0';
        if (!registry_read_string(key, L"CertificateSHA1_SimplySign",
            cloudThumbprint, ARRAY_COUNT(cloudThumbprint)) ||
            !is_valid_sha1_thumbprint(cloudThumbprint))
            cloudThumbprint[0] = L'\0';
        RegCloseKey(key);
    }

    if (physicalCardAvailable)
        physicalAvailable = signing_source_available_for_thumbprint(
            physicalThumbprint, TRUE, FALSE);
    if (simplySignAvailable)
        cloudAvailable = signing_source_available_for_thumbprint(
            cloudThumbprint, FALSE, TRUE);

    return physicalAvailable || cloudAvailable;
}

static DWORD WINAPI signing_source_check_worker(LPVOID unused)
{
    BOOL available = is_signing_source_available();
    InterlockedExchange(&g_cachedSigningSourceAvailable, available ? 1 : 0);
    if (!PostMessageW(g_hwnd, WM_APP_SOURCE_CHECK_DONE, 0, 0))
        InterlockedExchange(&g_sourceCheckRunning, 0);
    (void)unused;
    return 0;
}
static void request_signing_source_check(void)
{
    if (InterlockedCompareExchange(&g_sourceCheckRunning, 1, 0) != 0)
        return;
    g_sourceCheckThread = CreateThread(NULL, 0, signing_source_check_worker,
        NULL, 0, NULL);
    if (!g_sourceCheckThread)
        InterlockedExchange(&g_sourceCheckRunning, 0);
}

/* Return one concise, actionable reason without opening a provider key on the UI thread. */
static void update_signing_readiness_text(void)
{
    BOOL simplyRunning = process_name_running(L"SimplySign.exe") ||
        process_name_running(L"SimplySignDesktop.exe") ||
        process_name_running(L"SimplySign.Desktop.exe");
    wchar_t reader[128] = L"", card[128] = L"";
    if (!g_signStatus) return;
    if (g_count <= 0) {
        SetWindowTextW(g_signStatus, L"Add at least one file to enable signing and verification.");
        return;
    }
    if (InterlockedCompareExchange(&g_cachedSigningSourceAvailable, 0, 0) != 0) {
        SetWindowTextW(g_signStatus, L"A signing source is authenticated and available. Ready to sign.");
        return;
    }
    if (g_certificateSource == 2 || (g_certificateSource == 0 && simplyRunning)) {
        SetWindowTextW(g_signStatus, L"SimplySign is running but not authenticated or the cloud key is unavailable. Complete sign-in.");
        return;
    }
    get_smartcard_reader_status(reader, ARRAY_COUNT(reader), card, ARRAY_COUNT(card));
    if (g_certificateSource == 1 && wcscmp(card, L"Card detected") != 0)
        SetWindowTextW(g_signStatus, L"No physical signing card is detected. Insert the Certum card.");
    else
        SetWindowTextW(g_signStatus, L"No signing source is currently available. Sign in to SimplySign or insert the physical card.");
}

/* Enable actions only when their required configuration and source are available. */
static void update_action_buttons(void)
{
    static wchar_t toolPath[PATH_CAP];
    toolPath[0] = L'\0';
    wchar_t thumbprint[128] = L"";
    wchar_t timestampUrl[512] = L"";
    BOOL toolReady;
    BOOL shaValid;
    BOOL timestampValid;
    BOOL needsSignTool = FALSE;

    if (!g_tool || !g_cert || !g_ts || !g_hwnd)
        return;

    GetWindowTextW(g_tool, toolPath, (int)ARRAY_COUNT(toolPath));
    GetWindowTextW(g_cert, thumbprint, (int)ARRAY_COUNT(thumbprint));
    GetWindowTextW(g_ts, timestampUrl, (int)ARRAY_COUNT(timestampUrl));
    toolReady = path_is_signtool(toolPath);
    shaValid = is_valid_sha1_thumbprint(thumbprint);
    timestampValid = is_valid_http_url(timestampUrl);
    for (int i = 0; i < g_count; ++i)
        if (!is_powershell_script(g_files[i])) { needsSignTool = TRUE; break; }

    /* Sign requires a queued file, a configured certificate, valid timestamp
       settings, SignTool when needed, and an available selected signing source.
       Verify does not require a signing certificate or signing source. */
    EnableWindow(GetDlgItem(g_hwnd, ID_SIGN),
        g_count > 0 && InterlockedCompareExchange(&g_cachedSigningSourceAvailable, 0, 0) != 0 &&
        (!needsSignTool || toolReady) && shaValid && timestampValid);
    EnableWindow(GetDlgItem(g_hwnd, ID_VERIFY),
        g_count > 0 && (!needsSignTool || toolReady));
    update_signing_readiness_text();
}

/* Keep the main status line synchronized with the configuration fields.
   A syntactically valid SHA-1 is not proof that the certificate is installed;
   the Check button performs that separate certificate-store lookup. */
static void update_configuration_status(void)
{
    static wchar_t toolPath[PATH_CAP];
    toolPath[0] = L'\0';
    wchar_t thumbprint[128] = L"";
    wchar_t timestampUrl[512] = L"";
    BOOL toolReady;
    BOOL shaPresent;
    BOOL shaValid;
    BOOL timestampValid;
    BOOL needsSignTool = FALSE;

    if (!g_signStatus || !g_tool || !g_cert || !g_ts)
        return;

    GetWindowTextW(g_tool, toolPath, (int)ARRAY_COUNT(toolPath));
    GetWindowTextW(g_cert, thumbprint, (int)ARRAY_COUNT(thumbprint));
    GetWindowTextW(g_ts, timestampUrl, (int)ARRAY_COUNT(timestampUrl));
    toolReady = path_is_signtool(toolPath);
    shaPresent = (thumbprint[0] != L'\0');
    shaValid = shaPresent && is_valid_sha1_thumbprint(thumbprint);
    timestampValid = is_valid_http_url(timestampUrl);
    for (int i = 0; i < g_count; ++i)
        if (!is_powershell_script(g_files[i])) { needsSignTool = TRUE; break; }

    update_action_buttons();

    if (!shaPresent && (!toolReady || needsSignTool))
        SetWindowTextW(g_signStatus, L"Configuration incomplete: certificate SHA-1 is missing; SignTool may also be required for binary files.");
    else if (needsSignTool && !toolReady)
        SetWindowTextW(g_signStatus, L"SignTool not found. PowerShell-only batches can still use Windows Authenticode; select SignTool for binary files.");
    else if (!shaPresent)
        SetWindowTextW(g_signStatus, L"Certificate SHA-1 is missing. Enter the 40-character thumbprint before signing.");
    else if (!shaValid)
        SetWindowTextW(g_signStatus, L"Certificate SHA-1 is invalid. Enter 40 hexadecimal characters.");
    else if (!timestampValid)
        SetWindowTextW(g_signStatus, L"Timestamp URL is missing or invalid. Enter a valid http:// timestamp service URL.");
    else
        SetWindowTextW(g_signStatus, L"Configuration format is valid.");
    update_action_buttons();
}

static BOOL is_valid_dns_or_ipv4_host(const wchar_t* host, size_t length)
{
    if (!host || length == 0 || length > 253) return FALSE;

    /* A dotted-decimal host must be a valid IPv4 address, not a DNS name
       that merely consists of digits and dots. */
    BOOL onlyDigitsAndDots = TRUE;
    for (size_t i = 0; i < length; ++i) {
        if (!((host[i] >= L'0' && host[i] <= L'9') || host[i] == L'.')) {
            onlyDigitsAndDots = FALSE;
            break;
        }
    }
    if (onlyDigitsAndDots) {
        unsigned int parts = 0;
        size_t i = 0;
        while (i < length) {
            unsigned int octet = 0;
            size_t digits = 0;
            while (i < length && host[i] >= L'0' && host[i] <= L'9') {
                if (++digits > 3) return FALSE;
                octet = octet * 10 + (unsigned int)(host[i] - L'0');
                if (octet > 255) return FALSE;
                ++i;
            }
            if (digits == 0 || (digits > 1 && host[i - digits] == L'0')) return FALSE;
            ++parts;
            if (i == length) break;
            if (host[i++] != L'.') return FALSE;
            if (i == length) return FALSE;
        }
        return parts == 4;
    }

    /* DNS hostname: labels are 1..63 characters, contain only ASCII
       letters/digits/hyphens, and cannot begin or end with a hyphen. */
    size_t labelStart = 0;
    for (size_t i = 0; i <= length; ++i) {
        if (i == length || host[i] == L'.') {
            size_t labelLength = i - labelStart;
            if (labelLength == 0 || labelLength > 63) return FALSE;
            if (host[labelStart] == L'-' || host[i - 1] == L'-') return FALSE;
            for (size_t j = labelStart; j < i; ++j) {
                wchar_t c = host[j];
                if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                    (c >= L'0' && c <= L'9') || c == L'-')) return FALSE;
            }
            labelStart = i + 1;
        }
    }
    return TRUE;
}

static BOOL is_valid_http_url(const wchar_t* value)
{
    if (!value || !value[0]) return FALSE;

    /* SignTool's configured DigiCert RFC 3161 endpoint has been verified
       with HTTP in this application. HTTPS is deliberately rejected because
       the current SignTool/provider combination returns an invalid timestamp
       URL error for the HTTPS endpoint. */
    const wchar_t* authority = NULL;
    if (_wcsnicmp(value, L"http://", 7) == 0) authority = value + 7;
    else return FALSE;

    /* Reject controls, whitespace, non-ASCII and command-line metacharacters. */
    for (const wchar_t* p = value; *p; ++p) {
        if (*p <= 0x20 || *p > 0x7e || *p == L'"' || *p == L'<' ||
            *p == L'>' || *p == L'\\' || *p == L'|' || *p == L'^' ||
            *p == L'`' || *p == L'{' || *p == L'}') return FALSE;
    }

    if (!authority[0] || authority[0] == L'/' || authority[0] == L'?' ||
        authority[0] == L'#' || authority[0] == L'@') return FALSE;

    const wchar_t* authorityEnd = authority;
    while (*authorityEnd && *authorityEnd != L'/' && *authorityEnd != L'?' &&
        *authorityEnd != L'#') ++authorityEnd;
    if (authorityEnd == authority) return FALSE;

    /* User-info is deliberately unsupported for timestamp service URLs. */
    for (const wchar_t* p = authority; p < authorityEnd; ++p)
        if (*p == L'@') return FALSE;

    const wchar_t* hostStart = authority;
    const wchar_t* hostEnd = authorityEnd;
    const wchar_t* portStart = NULL;

    if (*authority == L'[') {
        const wchar_t* close = NULL;
        for (const wchar_t* p = authority + 1; p < authorityEnd; ++p) {
            if (*p == L']') { close = p; break; }
        }
        if (!close || close == authority + 1) return FALSE;

        /* Validate the literal as a real IPv6 address, not just a string
           containing hexadecimal characters and colons. */
        wchar_t address[INET6_ADDRSTRLEN + 1];
        size_t addressLength = (size_t)(close - (authority + 1));
        if (addressLength >= ARRAY_COUNT(address)) return FALSE;
        memcpy(address, authority + 1, addressLength * sizeof(wchar_t));
        address[addressLength] = L'\0';
        IN6_ADDR parsedAddress;
        if (InetPtonW(AF_INET6, address, &parsedAddress) != 1) return FALSE;

        hostEnd = close + 1;
        if (hostEnd < authorityEnd) {
            if (*hostEnd != L':') return FALSE;
            portStart = hostEnd + 1;
        }
    }
    else {
        const wchar_t* colon = NULL;
        for (const wchar_t* p = authority; p < authorityEnd; ++p) {
            if (*p == L':') {
                if (colon) return FALSE; /* IPv6 literals must use brackets. */
                colon = p;
            }
        }
        hostEnd = colon ? colon : authorityEnd;
        if (colon) portStart = colon + 1;
        if (!is_valid_dns_or_ipv4_host(hostStart, (size_t)(hostEnd - hostStart)))
            return FALSE;

        /* RFC 6761 special-use names are reserved for documentation/testing,
           not real public timestamp services. Do not persist these placeholders. */
        {
            size_t hostLength = (size_t)(hostEnd - hostStart);
            static const wchar_t* reservedSuffixes[] = {
                L".example", L".invalid", L".test", L".localhost"
            };
            for (size_t i = 0; i < ARRAY_COUNT(reservedSuffixes); ++i) {
                size_t suffixLength = wcslen(reservedSuffixes[i]);
                /* Compare exactly the suffix length: hostEnd points to the
                   port separator or URL path, so a normal _wcsicmp would also
                   compare the trailing ":port" or "/path" and miss the match. */
                if (hostLength >= suffixLength &&
                    _wcsnicmp(hostEnd - suffixLength, reservedSuffixes[i],
                        suffixLength) == 0)
                    return FALSE;
            }
            if (_wcsicmp(hostStart, L"localhost") == 0)
                return FALSE;
        }
    }

    if (portStart) {
        unsigned long port = 0;
        if (portStart >= authorityEnd) return FALSE;
        for (const wchar_t* p = portStart; p < authorityEnd; ++p) {
            if (*p < L'0' || *p > L'9') return FALSE;
            port = port * 10 + (unsigned long)(*p - L'0');
            if (port > 65535) return FALSE;
        }
        if (port == 0) return FALSE;
    }

    /* Validate path/query/fragment and percent escapes. */
    for (const wchar_t* p = authorityEnd; *p; ++p) {
        if (*p == L'%') {
            if (!p[1] || !p[2] || !iswxdigit(p[1]) || !iswxdigit(p[2])) return FALSE;
            p += 2;
            continue;
        }
        if (!((*p >= L'0' && *p <= L'9') || (*p >= L'a' && *p <= L'z') ||
            (*p >= L'A' && *p <= L'Z') || wcschr(L"-._~:/?#[]@!$&'()*+,;=", *p))) return FALSE;
    }
    return TRUE;
}

/*
 * Inspect the embedded Authenticode PKCS#7 signature without relying on
 * localized SignTool output. Ambiguous/corrupt signatures are never treated
 * as unsigned: the caller must skip them rather than overwrite them.
 */
static FILE_SIGNATURE_STATE inspect_file_signature(const wchar_t* path,
    const wchar_t* expectedSha1)
{
    HCERTSTORE store = NULL;
    HCRYPTMSG message = NULL;
    DWORD encoding = 0, contentType = 0, formatType = 0;
    FILE_SIGNATURE_STATE state = FILE_SIG_INDETERMINATE;
    BYTE expected[20];
    if (!path || !parse_sha1(expectedSha1, expected))
        return FILE_SIG_INDETERMINATE;

    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType,
        &formatType, &store, &message, NULL)) {
        /* CryptQueryObject alone cannot safely distinguish every malformed
           signature from an unsigned file. Ask the Authenticode trust provider;
           only its explicit no-signature result is treated as unsigned. */
        WINTRUST_FILE_INFO fileInfo;
        WINTRUST_DATA trustData;
        ZeroMemory(&fileInfo, sizeof(fileInfo));
        ZeroMemory(&trustData, sizeof(trustData));
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = path;
        trustData.cbStruct = sizeof(trustData);
        trustData.dwUIChoice = WTD_UI_NONE;
        trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
        trustData.dwUnionChoice = WTD_CHOICE_FILE;
        trustData.pFile = &fileInfo;
        trustData.dwStateAction = WTD_STATEACTION_VERIFY;
        /* The action identifier is a GUID initializer, not an addressable
           expression. Keep a local GUID object for the WinVerifyTrust calls. */
        GUID trustAction = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG trustStatus = WinVerifyTrust(NULL, &trustAction, &trustData);
        trustData.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(NULL, &trustAction, &trustData);
        if (trustStatus == TRUST_E_NOSIGNATURE)
            return FILE_SIG_UNSIGNED;
        return FILE_SIG_INDETERMINATE;
    }

    DWORD signerCount = 0, cb = sizeof(signerCount);
    if (!CryptMsgGetParam(message, CMSG_SIGNER_COUNT_PARAM, 0,
        &signerCount, &cb) || signerCount == 0) goto cleanup;

    state = FILE_SIG_MATCHING_CERT;
    for (DWORD i = 0; i < signerCount; ++i) {
        DWORD cbInfo = 0;
        /* A NULL-buffer size query normally succeeds and returns the
           required byte count. Accept ERROR_MORE_DATA as well for providers
           that report the required size that way. */
        BOOL sizeQueryOk = CryptMsgGetParam(message,
            CMSG_SIGNER_INFO_PARAM, i, NULL, &cbInfo);
        DWORD sizeQueryError = sizeQueryOk ? ERROR_SUCCESS : GetLastError();
        if ((!sizeQueryOk && sizeQueryError != ERROR_MORE_DATA) || cbInfo == 0) {
            state = FILE_SIG_INDETERMINATE; goto cleanup;
        }
        PCMSG_SIGNER_INFO info = (PCMSG_SIGNER_INFO)HeapAlloc(GetProcessHeap(), 0, cbInfo);
        if (!info) { state = FILE_SIG_INDETERMINATE; goto cleanup; }
        if (!CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, i, info, &cbInfo)) {
            HeapFree(GetProcessHeap(), 0, info);
            state = FILE_SIG_INDETERMINATE; goto cleanup;
        }
        CERT_INFO findInfo;
        ZeroMemory(&findInfo, sizeof(findInfo));
        findInfo.Issuer = info->Issuer;
        findInfo.SerialNumber = info->SerialNumber;
        PCCERT_CONTEXT cert = CertFindCertificateInStore(store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
            CERT_FIND_SUBJECT_CERT, &findInfo, NULL);
        HeapFree(GetProcessHeap(), 0, info);
        if (!cert) { state = FILE_SIG_INDETERMINATE; goto cleanup; }

        BYTE actual[20]; DWORD actualSize = sizeof(actual);
        BOOL gotHash = CertGetCertificateContextProperty(cert,
            CERT_SHA1_HASH_PROP_ID, actual, &actualSize);
        CertFreeCertificateContext(cert);
        if (!gotHash || actualSize != sizeof(actual)) {
            state = FILE_SIG_INDETERMINATE; goto cleanup;
        }
        if (memcmp(actual, expected, sizeof(expected)) != 0) {
            state = FILE_SIG_OTHER_CERT; goto cleanup;
        }
    }

cleanup:
    if (message) CryptMsgClose(message);
    if (store) CertCloseStore(store, 0);
    return state;
}


/* Extract the embedded Authenticode signer identity for the result report. */
static BOOL get_signer_details(const wchar_t* path,
    wchar_t* subject, size_t subjectCch,
    wchar_t* issuer, size_t issuerCch,
    wchar_t* thumbprint, size_t thumbprintCch)
{
    HCERTSTORE store = NULL;
    HCRYPTMSG message = NULL;
    DWORD encoding = 0, contentType = 0, formatType = 0;
    BOOL ok = FALSE;

    if (!path || !subject || !issuer || !thumbprint ||
        subjectCch == 0 || issuerCch == 0 || thumbprintCch < 41)
        return FALSE;

    subject[0] = issuer[0] = thumbprint[0] = L'\0';

    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType,
        &formatType, &store, &message, NULL))
        goto cleanup;

    DWORD signerCount = 0, cb = sizeof(signerCount);
    if (!CryptMsgGetParam(message, CMSG_SIGNER_COUNT_PARAM, 0,
        &signerCount, &cb) || signerCount == 0)
        goto cleanup;

    DWORD cbInfo = 0;
    BOOL sizeOk = CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM,
        0, NULL, &cbInfo);
    if ((!sizeOk && GetLastError() != ERROR_MORE_DATA) || cbInfo == 0)
        goto cleanup;

    PCMSG_SIGNER_INFO info = (PCMSG_SIGNER_INFO)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, cbInfo);
    if (!info) goto cleanup;

    if (!CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, info, &cbInfo)) {
        HeapFree(GetProcessHeap(), 0, info);
        goto cleanup;
    }

    CERT_INFO findInfo;
    ZeroMemory(&findInfo, sizeof(findInfo));
    findInfo.Issuer = info->Issuer;
    findInfo.SerialNumber = info->SerialNumber;
    PCCERT_CONTEXT cert = CertFindCertificateInStore(store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
        CERT_FIND_SUBJECT_CERT, &findInfo, NULL);
    HeapFree(GetProcessHeap(), 0, info);
    if (!cert) goto cleanup;

    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL,
        subject, (DWORD)subjectCch);
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_NAME_ISSUER_FLAG, NULL, issuer, (DWORD)issuerCch);

    BYTE hash[20];
    DWORD hashSize = sizeof(hash);
    if (CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID,
        hash, &hashSize) && hashSize == sizeof(hash)) {
        static const wchar_t hex[] = L"0123456789ABCDEF";
        for (DWORD i = 0; i < hashSize; ++i) {
            thumbprint[i * 2] = hex[hash[i] >> 4];
            thumbprint[i * 2 + 1] = hex[hash[i] & 0x0F];
        }
        thumbprint[40] = L'\0';
        ok = TRUE;
    }
    CertFreeCertificateContext(cert);

cleanup:
    if (message) CryptMsgClose(message);
    if (store) CertCloseStore(store, 0);
    return ok;
}

static BOOL file_snapshot(const wchar_t* path, ULONGLONG* size, FILETIME* writeTime)
{
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data) ||
        (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return FALSE;
    *size = ((ULONGLONG)data.nFileSizeHigh << 32) | data.nFileSizeLow;
    *writeTime = data.ftLastWriteTime;
    return TRUE;
}

static void process(BOOL verify_only)
{
    static wchar_t toolPath[PATH_CAP];
    toolPath[0] = L'\0';
    GetWindowTextW(g_tool, toolPath, (int)ARRAY_COUNT(toolPath));
    if (!g_count)
    {
        MessageBoxW(g_hwnd, L"Add at least one file first.",
            L"Certum Code Signing Manager", MB_ICONINFORMATION);
        return;
    }

    BOOL needsSignTool = FALSE;
    for (int i = 0; i < g_count; ++i)
        if (!is_powershell_script(g_files[i])) { needsSignTool = TRUE; break; }
    if (needsSignTool && !path_is_signtool(toolPath)) {
        MessageBoxW(g_hwnd,
            L"The selected list contains files that require Microsoft SignTool. Select a valid signtool.exe using Browse.",
            L"SignTool unavailable", MB_OK | MB_ICONWARNING);
        SetFocus(g_tool);
        update_configuration_status();
        return;
    }

    wchar_t cert[256], ts[512];
    GetWindowTextW(g_cert, cert, ARRAY_COUNT(cert));
    GetWindowTextW(g_ts, ts, ARRAY_COUNT(ts));
    if (!verify_only && !select_auto_operation_certificate(cert, ARRAY_COUNT(cert))) {
        status(L"Signing cancelled: select a certificate source to continue.");
        return;
    }

    /* Final provider-specific gate immediately before signing preflight.
       This is intentionally evaluated in the worker, not trusted from the
       cached button state. SimplySign must never be blocked by CardManager. */
    if (!verify_only &&
        (g_certificateSource == 1 ||
            (g_certificateSource == 0 && g_autoOperationSource == 1))) {
        wchar_t readerStatus[128] = L"";
        wchar_t cardStatus[128] = L"";
        BOOL cardManagerInstalled = find_procertum_cardmanager_installation();
        get_smartcard_reader_status(readerStatus, ARRAY_COUNT(readerStatus),
            cardStatus, ARRAY_COUNT(cardStatus));
        if (!cardManagerInstalled || wcscmp(cardStatus, L"Card detected") != 0) {
            MessageBoxW(g_hwnd,
                !cardManagerInstalled ?
                L"Physical-card signing cannot start because proCertum CardManager was not detected. Install CardManager, then refresh Technical details and retry. SimplySign Cloud does not require CardManager." :
                L"Physical-card signing cannot start because no inserted smart card was detected. Insert the Certum card and retry. SimplySign Cloud does not require CardManager.",
                L"Physical card is not ready", MB_OK | MB_ICONWARNING);
            status(L"Signing stopped before SignTool was started: physical-card requirements are not met.");
            return;
        }
    }

    if (is_valid_sha1_thumbprint(cert)) {
        wchar_t normalized[41];
        if (normalize_sha1(cert, normalized)) wcscpy_s(cert, ARRAY_COUNT(cert), normalized);
    }
    else if (verify_only) cert[0] = L'\0';

    if (!verify_only && (g_certificateSource == 2 || g_autoOperationSource == 2)) {
        wchar_t cloudProvider[256] = L"";
        BOOL cloudKeyAvailable = FALSE, cloudIsCng = FALSE;
        DWORD cloudKeyStatus = ERROR_SUCCESS;
        BOOL cloudRunning = process_name_running(L"SimplySign.exe") ||
            process_name_running(L"SimplySignDesktop.exe") ||
            process_name_running(L"SimplySign.Desktop.exe");
        if (!cloudRunning || !get_certificate_provider_info(cert, cloudProvider,
            ARRAY_COUNT(cloudProvider), &cloudKeyAvailable, &cloudKeyStatus, &cloudIsCng) ||
            !text_contains_simplysign(cloudProvider) || !cloudKeyAvailable) {
            status(!cloudRunning ?
                L"Signing stopped: SimplySign Desktop is not running. Start it and complete sign-in before retrying." :
                L"Signing stopped: SimplySign is running, but the cloud private key is not available. Complete sign-in and retry. No SignTool login prompt was started.");
            return;
        }
    }

    if (!verify_only && !is_valid_sha1_thumbprint(cert)) {
        MessageBoxW(g_hwnd, L"Enter a valid certificate SHA-1 thumbprint (40 hexadecimal characters).",
            L"Invalid certificate identifier", MB_OK | MB_ICONWARNING);
        SetFocus(g_cert);
        return;
    }
    if (!verify_only && !is_valid_http_url(ts)) {
        MessageBoxW(g_hwnd, L"Enter a valid timestamp URL beginning with http:// or https://.",
            L"Invalid timestamp URL", MB_OK | MB_ICONWARNING);
        SetFocus(g_ts);
        return;
    }
    if (!verify_only && !validate_signing_certificate_time(cert)) {
        status(L"Signing stopped: the selected certificate is outside its validity period or unavailable.");
        return;
    }
    if (!verify_only && !confirm_expected_certificate_provider(cert)) {
        status(L"Signing cancelled: the selected certificate provider was not confirmed.");
        return;
    }
    if (!verify_only)
        log_signing_preflight(cert, toolPath, ts);

    const size_t reportCap = 1024 * 1024;
    wchar_t* report = (wchar_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
        reportCap * sizeof(wchar_t));
    if (!report)
    {
        MessageBoxW(g_hwnd, L"Not enough memory to prepare the results report.",
            L"Certum Code Signing Manager", MB_ICONERROR);
        return;
    }

    InterlockedExchange(&g_cloudSigningActive,
        (!verify_only && (g_certificateSource == 2 || g_autoOperationSource == 2)) ? 1 : 0);

    size_t used = 0;
    int successCount = 0, failedCount = 0, logFailedCount = 0;
    int signSuccess = 0, signFailed = 0, verifySuccess = 0, verifyFailed = 0;
    int fileInUseCount = 0;
    static wchar_t firstFileInUse[PATH_CAP];
    firstFileInUse[0] = L'\0';
    static wchar_t line[PATH_CAP + 256];
    /* Large SignTool output buffers are static to avoid excessive stack usage. */
    static wchar_t signOutput[8192];
    static wchar_t verifyOutput[8192];

    append_result(report, reportCap, &used,
        verify_only ? L"VERIFICATION RESULTS\r\n\r\n" : L"SIGNING AND VERIFICATION RESULTS\r\n\r\n");

    BOOL cloudBatchStopped = FALSE;
    for (int i = 0; i < g_count; ++i)
    {
        if (InterlockedCompareExchange(&g_cloudSigningActive, 0, 0) != 0 &&
            !process_name_running(L"SimplySign.exe") &&
            !process_name_running(L"SimplySignDesktop.exe") &&
            !process_name_running(L"SimplySign.Desktop.exe")) {
            for (int remaining = i; remaining < g_count; ++remaining) {
                g_fileResult[remaining] = -1;
                ++failedCount;
                ++signFailed;
                append_result(report, reportCap, &used,
                    L"Signing cancelled: SimplySign Desktop was closed or its session ended. Remaining files were not processed.\r\n");
            }
            break;
        }
        /* Clear both buffers before processing each file. */
        signOutput[0] = L'\0';
        verifyOutput[0] = L'\0';
        static wchar_t args[PATH_CAP * 2];
        DWORD signExit = 1, verifyExit = 1;
        BOOL signLaunched = FALSE, verifyLaunched = FALSE;
        BOOL signOK = verify_only ? TRUE : FALSE;
        BOOL verifyPerformed = FALSE;
        BOOL verifyOK = FALSE;
        wchar_t signerSubject[512] = L"";
        wchar_t signerIssuer[512] = L"";
        wchar_t signerThumbprint[41] = L"";
        BOOL signerDetailsAvailable = FALSE;
        BOOL certificateCompared = FALSE;
        BOOL certificateMatches = FALSE;
        const wchar_t* errorCategory = L"";
        const wchar_t* errorDetails = L"";

        g_fileResult[i] = 0;
        if (verify_only)
        {
            verifyPerformed = TRUE;
            swprintf_s(args, ARRAY_COUNT(args), L"verify /pa /v \"%ls\"", g_files[i]);
            status(L"Verifying selected files...");
            if (is_powershell_script(g_files[i]))
                verifyLaunched = run_powershell_authenticode(g_files[i], L"", ts, FALSE,
                    verifyOutput, ARRAY_COUNT(verifyOutput), &verifyExit);
            else
                verifyLaunched = run_signtool(args, verifyOutput,
                    ARRAY_COUNT(verifyOutput), &verifyExit);
            verifyOK = verifyLaunched && verifyExit == 0;
        }
        else
        {
            if (is_powershell_script(g_files[i])) {
                if (g_certificateSource == 2 || g_autoOperationSource == 2) {
                    /* Certum's SimplySign instructions permit signing through
                       SignTool or JarSigner only. Do not use PowerShell's
                       Set-AuthenticodeSignature path in SimplySign mode. */
                    wcscpy_s(signOutput, ARRAY_COUNT(signOutput),
                        L"Signing skipped: SimplySign mode does not use PowerShell Authenticode. "
                        L"Certum's documented SimplySign workflow requires SignTool or JarSigner.");
                    signExit = ERROR_NOT_SUPPORTED;
                    signLaunched = FALSE;
                    signOK = FALSE;
                }
                else {
                    status(L"Signing PowerShell scripts with Windows Authenticode. Complete the certificate-provider prompt if shown...");
                    signLaunched = run_powershell_authenticode(g_files[i], cert, ts, TRUE,
                        signOutput, ARRAY_COUNT(signOutput), &signExit);
                    signOK = signLaunched && signExit == 0;
                    if (signOK) {
                        verifyPerformed = TRUE;
                        verifyLaunched = run_powershell_authenticode(g_files[i], cert, ts, FALSE,
                            verifyOutput, ARRAY_COUNT(verifyOutput), &verifyExit);
                        verifyOK = verifyLaunched && verifyExit == 0;
                    }
                }
            }
            else {
                ULONGLONG sizeBefore = 0, sizeNow = 0;
                FILETIME timeBefore = { 0 }, timeNow = { 0 };
                BOOL haveSnapshot = file_snapshot(g_files[i], &sizeBefore, &timeBefore);
                FILE_SIGNATURE_STATE sigState = haveSnapshot ?
                    inspect_file_signature(g_files[i], cert) : FILE_SIG_INDETERMINATE;
                /* Check file availability first: without a snapshot, signature
                   inspection was not attempted and must not be reported as indeterminate. */
                if (!haveSnapshot) {
                    wcscpy_s(signOutput, ARRAY_COUNT(signOutput),
                        L"Signing skipped: the file is unavailable or could not be inspected.");
                    signExit = ERROR_FILE_NOT_FOUND;
                }
                else if (sigState == FILE_SIG_OTHER_CERT) {
                    wcscpy_s(signOutput, ARRAY_COUNT(signOutput),
                        L"Signing skipped: the file already has a signature from a different certificate. The existing signature was preserved and the file was not modified.");
                    signExit = ERROR_ALREADY_EXISTS;
                }
                else if (sigState == FILE_SIG_INDETERMINATE) {
                    wcscpy_s(signOutput, ARRAY_COUNT(signOutput),
                        L"Signing skipped: the existing signature state could not be determined safely. The file was not modified.");
                    signExit = ERROR_INVALID_DATA;
                }
                else {
                    /* Recheck immediately before invoking SignTool to catch common
                       file replacement/modification races during batch processing. */
                    if (!file_snapshot(g_files[i], &sizeNow, &timeNow) ||
                        sizeNow != sizeBefore || CompareFileTime(&timeNow, &timeBefore) != 0) {
                        wcscpy_s(signOutput, ARRAY_COUNT(signOutput),
                            L"Signing skipped: the file changed during pre-sign inspection.");
                        signExit = ERROR_FILE_INVALID;
                    }
                    else {
                        swprintf_s(args, ARRAY_COUNT(args),
                            L"sign /fd SHA256 /sha1 %ls /tr \"%ls\" /td SHA256 \"%ls\"",
                            cert, ts, g_files[i]);
                        status(L"Signing selected files. Complete the smart-card prompt if shown...");
                        signLaunched = run_signtool(args, signOutput,
                            ARRAY_COUNT(signOutput), &signExit);
                        signOK = signLaunched && signExit == 0;
                    }
                }

                if (signOK)
                {
                    FILE_SIGNATURE_STATE postState = inspect_file_signature(g_files[i], cert);
                    if (postState != FILE_SIG_MATCHING_CERT) {
                        signOK = FALSE;
                        wcscpy_s(signOutput, ARRAY_COUNT(signOutput),
                            L"Post-sign check failed: the embedded signature could not be confirmed as belonging to the configured certificate.");
                        signExit = ERROR_INVALID_DATA;
                    }
                    else {
                        verifyPerformed = TRUE;
                        swprintf_s(args, ARRAY_COUNT(args), L"verify /pa /v \"%ls\"", g_files[i]);
                        status(L"Verifying signed file...");
                        verifyLaunched = run_signtool(args, verifyOutput,
                            ARRAY_COUNT(verifyOutput), &verifyExit);
                        verifyOK = verifyLaunched && verifyExit == 0;
                    }
                }
            }
        }

        if (verifyPerformed && verifyOK && !is_powershell_script(g_files[i])) {
            signerDetailsAvailable = get_signer_details(g_files[i],
                signerSubject, ARRAY_COUNT(signerSubject),
                signerIssuer, ARRAY_COUNT(signerIssuer),
                signerThumbprint, ARRAY_COUNT(signerThumbprint));
            if (signerDetailsAvailable) {
                wchar_t configuredThumbprint[41];
                if (normalize_sha1(cert, configuredThumbprint)) {
                    certificateCompared = TRUE;
                    certificateMatches = (_wcsicmp(
                        signerThumbprint, configuredThumbprint) == 0);
                }
            }
        }

        BOOL fileOK = verify_only ? verifyOK : (signOK && verifyOK);
        BOOL otherSigner = fileOK && certificateCompared && !certificateMatches;
        BOOL identityUnverified = fileOK && !certificateCompared;
        g_fileResult[i] = !fileOK ? -1 :
            (otherSigner ? 2 : (identityUnverified ? 3 : 1));
        if (fileOK) ++successCount; else ++failedCount;

        if (!verify_only)
        {
            if (signOK) ++signSuccess; else ++signFailed;
        }
        if (verifyPerformed)
        {
            if (verifyOK) ++verifySuccess;
            else ++verifyFailed;
        }

        if (!fileOK)
        {
            if (!verify_only && !signOK)
            {
                errorCategory = classify_signtool_error(signOutput, signExit, signLaunched);
                errorDetails = signOutput;
            }
            else
            {
                errorCategory = classify_signtool_error(verifyOutput, verifyExit, verifyLaunched);
                errorDetails = verifyOutput;
            }
            if (_wcsicmp(errorCategory, L"File is in use or locked by another process") == 0) {
                ++fileInUseCount;
                if (!firstFileInUse[0])
                    StringCchCopyW(firstFileInUse, ARRAY_COUNT(firstFileInUse), g_files[i]);
            }
        }

        /* Keep the stored full path unchanged; only the visible list label changes. */
        static wchar_t display[PATH_CAP + 32];
        swprintf_s(display, ARRAY_COUNT(display), L"%ls %ls",
            fileOK ? L"[SUCCESS]" : L"[FAILED]", g_files[i]);
        /* The main thread owns list-box updates. */
        (void)display;
        if (!PostMessageW(g_hwnd, WM_APP_FILE_RESULT, (WPARAM)i, 0))
            SendMessageW(g_hwnd, WM_APP_FILE_RESULT, (WPARAM)i, 0);

        swprintf_s(line, ARRAY_COUNT(line), L"%ls %ls\r\n",
            !fileOK ? L"[FAILED]" :
            (otherSigner ? L"[VALID - OTHER SIGNER]" :
                (identityUnverified ? L"[VALID - IDENTITY UNVERIFIED]" : L"[SUCCESS]")),
            result_file_name(g_files[i]));
        append_result(report, reportCap, &used, line);

        if (!verify_only)
        {
            swprintf_s(line, ARRAY_COUNT(line), L"Signing: %ls (exit code %lu)\r\n",
                signOK ? L"SUCCESS" : L"FAILED", (unsigned long)signExit);
            append_result(report, reportCap, &used, line);
        }
        if (verifyPerformed)
            swprintf_s(line, ARRAY_COUNT(line), L"Verification: %ls (exit code %lu)\r\n",
                verifyOK ? L"SUCCESS" : L"FAILED", (unsigned long)verifyExit);
        else
            wcscpy_s(line, ARRAY_COUNT(line),
                L"Verification: NOT PERFORMED (signing did not succeed)\r\n");
        append_result(report, reportCap, &used, line);

        if (signerDetailsAvailable) {
            append_result(report, reportCap, &used, L"Signer information:\r\n");
            swprintf_s(line, ARRAY_COUNT(line), L"  Publisher: %ls\r\n",
                signerSubject[0] ? signerSubject : L"(name unavailable)");
            append_result(report, reportCap, &used, line);
            swprintf_s(line, ARRAY_COUNT(line), L"  Certificate issuer: %ls\r\n",
                signerIssuer[0] ? signerIssuer : L"(issuer unavailable)");
            append_result(report, reportCap, &used, line);
            swprintf_s(line, ARRAY_COUNT(line), L"  Signer SHA-1: %ls\r\n",
                signerThumbprint);
            append_result(report, reportCap, &used, line);
            if (certificateCompared) {
                append_result(report, reportCap, &used,
                    certificateMatches ?
                    L"  Configured certificate match: YES\r\n" :
                    L"  Configured certificate match: NO\r\n");
            }
            else {
                append_result(report, reportCap, &used,
                    L"  Configured certificate match: NOT CHECKED (no valid thumbprint entered)\r\n");
            }
        }
        else if (verifyPerformed && verifyOK && !is_powershell_script(g_files[i])) {
            append_result(report, reportCap, &used,
                L"Signer information: Could not extract the embedded signer certificate details.\r\n");
        }

        if (!fileOK)
        {
            swprintf_s(line, ARRAY_COUNT(line), L"Reason: %ls\r\n",
                errorCategory[0] ? errorCategory : L"Unspecified error");
            append_result(report, reportCap, &used, line);
            append_result(report, reportCap, &used,
                L"Technical details are available in CertumTechnicalLog.txt.\r\n\r\n");
        }
        else
        {
            append_result(report, reportCap, &used,
                L"Result: The digital signature passed Windows Authenticode verification.\r\n");
            if (certificateCompared && certificateMatches)
                append_result(report, reportCap, &used,
                    L"Identity: The signer matches the configured certificate.\r\n\r\n");
            else if (certificateCompared && !certificateMatches)
                append_result(report, reportCap, &used,
                    L"Identity: The signer does NOT match the configured certificate. The signature itself is valid.\r\n\r\n");
            else
                append_result(report, reportCap, &used,
                    L"Identity: The signer was reported, but no configured-certificate comparison was made.\r\n\r\n");
        }

        const wchar_t* signState = verify_only ? L"Not performed" :
            (signOK ? L"Success" : L"Failed");
        const wchar_t* verifyState = !verifyPerformed ? L"Not performed" :
            (verifyOK ? L"Success" : L"Failed");
        if (!log_result(verify_only ? L"Verify only" : L"Sign + verify",
            g_files[i], signState, verifyState, errorCategory, errorDetails))
        {
            ++logFailedCount;
            append_result(report, reportCap, &used,
                L"WARNING: The result could not be fully written to the log files. Check the log folder and disk permissions.\r\n\r\n");
        }

        /* A SimplySign login dialog belongs to the provider, not to an
           individual file. If cloud signing fails (including user pressing
           Cancel in the SimplySign login dialog), stop the whole batch so
           the next file cannot trigger the same login dialog again. */
        if (!verify_only && !signOK &&
            (g_certificateSource == 2 || g_autoOperationSource == 2)) {
            cloudBatchStopped = TRUE;
            for (int remaining = i + 1; remaining < g_count; ++remaining) {
                static wchar_t cancelledLine[PATH_CAP + 256];
                g_fileResult[remaining] = -1;
                ++failedCount;
                ++signFailed;
                swprintf_s(cancelledLine, ARRAY_COUNT(cancelledLine),
                    L"[NOT PROCESSED] %ls\r\nReason: Cloud signing stopped after the previous file failed or SimplySign authentication was cancelled. No further login prompts were started.\r\n\r\n",
                    result_file_name(g_files[remaining]));
                append_result(report, reportCap, &used, cancelledLine);
                if (!log_result(L"Sign + verify", g_files[remaining],
                    L"Not performed", L"Not performed",
                    L"Cloud signing batch stopped",
                    L"The previous cloud-signing attempt failed or SimplySign authentication was cancelled; remaining files were not attempted."))
                    ++logFailedCount;
                PostMessageW(g_hwnd, WM_APP_FILE_RESULT, (WPARAM)remaining, 0);
            }
            break;
        }
    }

    wchar_t summary[512];
    if (verify_only)
    {
        swprintf_s(summary, ARRAY_COUNT(summary),
            L"\r\nTOTAL FILES: %d\r\nVerified successfully: %d\r\nFailed verification: %d\r\nLog write failures: %d\r\n",
            g_count, successCount, failedCount, logFailedCount);
    }
    else
    {
        swprintf_s(summary, ARRAY_COUNT(summary),
            L"\r\nTOTAL FILES: %d\r\nSigning successful: %d\r\nSigning failed: %d\r\n"
            L"Verification successful: %d\r\nVerification failed: %d\r\n"
            L"Overall successful: %d\r\nOverall failed: %d\r\nLog write failures: %d\r\n",
            g_count, signSuccess, signFailed, verifySuccess, verifyFailed,
            successCount, failedCount, logFailedCount);
    }
    /* Append the detailed batch totals before adding the report header. */
    append_result(report, reportCap, &used, summary);

    {
        wchar_t topSummary[512];
        swprintf_s(topSummary, ARRAY_COUNT(topSummary),
            L"%ls\r\nFiles: %d    Successful: %d    Failed: %d    Log write failures: %d\r\n"
            L"------------------------------------------------------------\r\n\r\n",
            failedCount ? L"COMPLETED WITH ERRORS" :
            (logFailedCount ? L"COMPLETED WITH WARNINGS" : L"COMPLETED SUCCESSFULLY"),
            g_count, successCount, failedCount, logFailedCount);
        size_t bodyLen = wcslen(report);
        size_t headLen = wcslen(topSummary);
        if (bodyLen + headLen + 1 < reportCap)
        {
            memmove(report + headLen, report, (bodyLen + 1) * sizeof(wchar_t));
            memcpy(report, topSummary, headLen * sizeof(wchar_t));
            used += headLen;
        }
    }

    if (g_resultText) HeapFree(GetProcessHeap(), 0, g_resultText);
    g_resultText = report;

    wchar_t statusText[180];
    if (cloudBatchStopped)
        swprintf_s(statusText, ARRAY_COUNT(statusText),
            L"Cloud signing stopped after the first failure. Remaining files were not attempted.");
    else if (logFailedCount > 0)
        swprintf_s(statusText, ARRAY_COUNT(statusText),
            L"Completed: %d successful, %d failed. WARNING: %d log write failure(s).",
            successCount, failedCount, logFailedCount);
    else if (failedCount > 0)
        swprintf_s(statusText, ARRAY_COUNT(statusText),
            L"Completed: %d successful, %d failed. See results.",
            successCount, failedCount);
    else
        swprintf_s(statusText, ARRAY_COUNT(statusText),
            L"Completed successfully: %d file(s).", successCount);
    status(statusText);

    /* Give a direct, actionable explanation for the common executable-in-use
       failure instead of requiring users to discover it in the technical log. */
    if (fileInUseCount > 0) {
        /* Keep the large user-notification buffer out of the stack. */
        static wchar_t notice[PATH_CAP + 1024];
        if (fileInUseCount == 1) {
            swprintf_s(notice, ARRAY_COUNT(notice),
                L"Windows reported that this file is in use or locked by another process:\r\n\r\n%ls\r\n\r\n"
                L"Close the application that is using the file. Also wait for any build, installer, update, or security scan to finish, then try again.\r\n\r\n"
                L"The signing operation failed. Check the file's signature before retrying. Technical details are available in the results and log.",
                result_file_name(firstFileInUse));
        }
        else {
            swprintf_s(notice, ARRAY_COUNT(notice),
                L"Windows reported that %d file(s) in the batch are in use or locked by another process.\r\n\r\n"
                L"Close the applications using those files. Wait for any build, installer, update, or security scan to finish, then try again.\r\n\r\n"
                L"The failed files are identified in the results and technical log. Check their signatures before retrying.",
                fileInUseCount);
        }
        status(notice);
    }

    InterlockedExchange(&g_cloudSigningActive, 0);
    g_processProducedResults = TRUE;
}

static DWORD WINAPI process_worker(LPVOID parameter)
{
    BOOL verifyOnly = (BOOL)(INT_PTR)parameter;
    process(verifyOnly);
    /* Do not leave the UI permanently disabled if the message queue rejects a post. */
    if (!PostMessageW(g_hwnd, WM_APP_PROCESS_DONE, 0, 0))
        SendMessageW(g_hwnd, WM_APP_PROCESS_DONE, 0, 0);
    return 0;
}

static void set_processing_controls(BOOL processing)
{
    const int ids[] = { ID_TOOL, ID_CERT, ID_TS, ID_LIST, ID_BROWSE, ID_ADD,
        ID_REMOVE, ID_CLEAR, ID_SIGN, ID_VERIFY, ID_DEFAULTS, ID_CERTCHECK,
        ID_CERT_SOURCE, ID_CERT_DETAILS };
    for (size_t i = 0; i < ARRAY_COUNT(ids); ++i) {
        HWND control = GetDlgItem(g_hwnd, ids[i]);
        if (control) EnableWindow(control, !processing);
    }
    if (!processing) update_action_buttons();
}

static BOOL start_process_async(BOOL verifyOnly)
{
    if (InterlockedCompareExchange(&g_processRunning, 1, 0) != 0)
        return FALSE;
    g_processProducedResults = FALSE;
    set_processing_controls(TRUE);
    g_processThread = CreateThread(NULL, 0, process_worker,
        (LPVOID)(INT_PTR)verifyOnly, 0, NULL);
    if (!g_processThread) {
        InterlockedExchange(&g_processRunning, 0);
        set_processing_controls(FALSE);
        MessageBoxW(g_hwnd, L"Could not start the background operation.",
            L"Certum Code Signing Manager", MB_OK | MB_ICONERROR);
        return FALSE;
    }
    status(L"Operation started. The application remains responsive while files are processed...");
    return TRUE;
}

static HWND ctl(HWND p, const wchar_t* c, const wchar_t* t, DWORD st, int x, int y, int w, int h, int id) {
    return CreateWindowExW(0, c, t, WS_CHILD | WS_VISIBLE | st, x, y, w, h, p, (HMENU)(INT_PTR)id, g_hinst, NULL);
}
static void layout(HWND h) {
    RECT rc;
    GetClientRect(h, &rc);

    const int w = rc.right - rc.left;
    const int b = rc.bottom - rc.top;
    const int margin = 20;
    const int labelTop = 18;
    const int buttonH = 30;
    /* Reserve two wrapped status rows below the action buttons. Keep both
       rows visible at the minimum window size and at higher DPI settings. */
    const int buttonY = b - 104;
    const int signStatusY = b - 70;
    const int statusY = b - 36;
    const int statusH = 32;
    const int buttonW = 90;
    const int folderButtonW = 100;
    const int buttonGap = 8;
    const int actionW = 112;

    /* Batch child-window moves to avoid intermediate paint artifacts. */
    HDWP dwp = BeginDeferWindowPos(20);
    if (!dwp) return;

#define DEFER_MOVE(hwndCtl, x, y, cx, cy) \
    dwp = DeferWindowPos(dwp, (hwndCtl), NULL, (x), (y), (cx), (cy), \
        SWP_NOZORDER | SWP_NOACTIVATE)

    DEFER_MOVE(g_tool, 150, labelTop, w - 265, 24);
    DEFER_MOVE(GetDlgItem(h, ID_BROWSE), w - 105, 17, 85, 26);
    DEFER_MOVE(g_cert, 150, 55, w - 280, 24);
    DEFER_MOVE(GetDlgItem(h, ID_CERTCHECK), w - 115, 54, 95, 26);
    DEFER_MOVE(g_ts, 150, 92, w - 170, 24);
    DEFER_MOVE(g_certSourceLabel, 20, 126, 125, 22);
    DEFER_MOVE(g_certSource, 150, 122, 180, 120);
    /* Diagnostics are grouped under Technical details; refresh is inside that window. */
    DEFER_MOVE(GetDlgItem(h, ID_CERT_DETAILS), 350, 122, 170, 26);
    /* Concise status summary; detailed provider data is shown on demand. */
    DEFER_MOVE(g_certSourceStatus, 150, 153, w - 170, 48);
    DEFER_MOVE(g_list, margin, 214, w - 2 * margin,
        buttonY - 224);

    DEFER_MOVE(GetDlgItem(h, ID_ADD), margin, buttonY,
        buttonW, buttonH);
    DEFER_MOVE(GetDlgItem(h, ID_ADD_FOLDER), margin + buttonW + buttonGap,
        buttonY, folderButtonW, buttonH);
    DEFER_MOVE(GetDlgItem(h, ID_REMOVE), margin + buttonW + folderButtonW + 2 * buttonGap,
        buttonY, buttonW, buttonH);
    DEFER_MOVE(GetDlgItem(h, ID_CLEAR), margin + 2 * buttonW + folderButtonW + 3 * buttonGap,
        buttonY, buttonW, buttonH);
    DEFER_MOVE(GetDlgItem(h, ID_DEFAULTS), margin + 3 * buttonW + folderButtonW + 4 * buttonGap,
        buttonY, buttonW, buttonH);

    DEFER_MOVE(GetDlgItem(h, ID_SIGN),
        w - margin - 2 * actionW - buttonGap, buttonY,
        actionW, buttonH);
    DEFER_MOVE(GetDlgItem(h, ID_VERIFY),
        w - margin - actionW, buttonY, actionW, buttonH);

    /* Persistent readiness explanation is separate from transient event status. */
    DEFER_MOVE(g_signStatus, margin, signStatusY, w - 2 * margin, statusH);
    DEFER_MOVE(g_status, margin, statusY, w - 2 * margin, statusH);

#undef DEFER_MOVE

    if (dwp) EndDeferWindowPos(dwp);

    /* Repaint the parent and children after all positions are committed. */
    RedrawWindow(h, NULL, NULL,
        RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

#define ID_TECH_TEXT 5101
#define ID_TECH_REFRESH 5102
#define ID_TECH_CLOSE 5103

static HWND g_techText = NULL;
static BOOL g_techWindowRunning = FALSE;

/* Color one complete Rich Edit line, not every occurrence of its status word.
   The range is obtained from the control after SetWindowText, so Rich Edit's
   CR/LF normalization cannot shift the selection onto an adjacent row. */
static void tech_color_line_containing(HWND edit, const wchar_t* marker, COLORREF color)
{
    FINDTEXTEXW findText;
    CHARRANGE selection;
    CHARFORMAT2W format;
    LONG found;
    LONG line;
    LONG lineStart;
    LONG lineLength;

    if (!edit || !marker || !*marker) return;

    ZeroMemory(&findText, sizeof(findText));
    findText.chrg.cpMin = 0;
    findText.chrg.cpMax = -1;
    findText.lpstrText = (wchar_t*)marker;
    found = (LONG)SendMessageW(edit, EM_FINDTEXTEXW, (WPARAM)FR_DOWN,
        (LPARAM)&findText);
    if (found < 0) return;

    line = (LONG)SendMessageW(edit, EM_LINEFROMCHAR, (WPARAM)found, 0);
    lineStart = (LONG)SendMessageW(edit, EM_LINEINDEX, (WPARAM)line, 0);
    if (lineStart < 0) return;
    lineLength = (LONG)SendMessageW(edit, EM_LINELENGTH, (WPARAM)lineStart, 0);
    if (lineLength <= 0) return;

    selection.cpMin = lineStart;
    selection.cpMax = lineStart + lineLength;
    SendMessageW(edit, EM_EXSETSEL, 0, (LPARAM)&selection);

    ZeroMemory(&format, sizeof(format));
    format.cbSize = sizeof(format);
    format.dwMask = CFM_COLOR | CFM_BOLD;
    format.dwEffects = CFE_BOLD;
    format.crTextColor = color;
    SendMessageW(edit, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&format);
}

/* Color only the exact matching text range. Unlike line-based coloring, this
   remains precise when Rich Edit wraps the explanatory text onto extra lines. */
static void tech_color_exact_text(HWND edit, const wchar_t* text, COLORREF color, BOOL bold)
{
    FINDTEXTEXW findText;
    CHARRANGE selection;
    CHARFORMAT2W format;
    LONG found;
    LONG textLength;

    if (!edit || !text || !*text) return;

    ZeroMemory(&findText, sizeof(findText));
    findText.chrg.cpMin = 0;
    findText.chrg.cpMax = -1;
    findText.lpstrText = (wchar_t*)text;
    found = (LONG)SendMessageW(edit, EM_FINDTEXTEXW, (WPARAM)FR_DOWN,
        (LPARAM)&findText);
    if (found < 0) return;

    textLength = (LONG)wcslen(text);
    selection.cpMin = found;
    selection.cpMax = found + textLength;
    SendMessageW(edit, EM_EXSETSEL, 0, (LPARAM)&selection);

    ZeroMemory(&format, sizeof(format));
    format.cbSize = sizeof(format);
    format.dwMask = CFM_COLOR | CFM_BOLD;
    format.dwEffects = bold ? CFE_BOLD : 0;
    format.crTextColor = color;
    SendMessageW(edit, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&format);
}

static void apply_technical_detail_colors(HWND edit)
{
    COLORREF missing = RGB(190, 0, 0);
    COLORREF warning = RGB(190, 105, 0);
    COLORREF good = RGB(0, 120, 45);
    CHARRANGE allText;
    CHARFORMAT2W baseFormat;
    CHARRANGE caret;

    if (!edit || !g_richEditModule) return;

    /* Reset the complete document first. This guarantees that the explanatory
       tail of a wrapped warning remains black after every Refresh operation. */
    allText.cpMin = 0;
    allText.cpMax = -1;
    SendMessageW(edit, EM_EXSETSEL, 0, (LPARAM)&allText);
    ZeroMemory(&baseFormat, sizeof(baseFormat));
    baseFormat.cbSize = sizeof(baseFormat);
    baseFormat.dwMask = CFM_COLOR | CFM_BOLD;
    baseFormat.dwEffects = 0;
    baseFormat.crTextColor = RGB(0, 0, 0);
    SendMessageW(edit, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&baseFormat);

    /* Common requirements: these are relevant in both signing modes. */
    if (wcsstr(g_certSourceDetails, L"Microsoft SignTool: Missing or invalid") != NULL)
        tech_color_line_containing(edit, L"Microsoft SignTool:", missing);
    else
        tech_color_line_containing(edit, L"Microsoft SignTool:", good);

    if (g_certificateSource == 1) {
        /* Physical-card mode: CardManager, certificate, reader and card matter.
           SimplySign rows are informational and deliberately remain neutral. */
        if (wcsstr(g_certSourceDetails, L"proCertum CardManager: Not detected") != NULL)
            tech_color_line_containing(edit, L"proCertum CardManager:", missing);
        else
            tech_color_line_containing(edit, L"proCertum CardManager:", good);

        if (wcsstr(g_certSourceDetails, L"Certificate: Not found") != NULL)
            tech_color_line_containing(edit, L"Certificate:", missing);
        else
            tech_color_line_containing(edit, L"Certificate:", good);

        if (wcsstr(g_certSourceDetails, L"Smart card reader: No reader detected") != NULL)
            tech_color_line_containing(edit, L"Smart card reader:", missing);
        else if (wcsstr(g_certSourceDetails, L"Smart card reader: Reader enumeration failed") != NULL)
            tech_color_line_containing(edit, L"Smart card reader:", warning);
        else
            tech_color_line_containing(edit, L"Smart card reader:", good);

        if (wcsstr(g_certSourceDetails, L"Smart card: No card inserted") != NULL)
            tech_color_line_containing(edit, L"Smart card:", missing);
        else if (wcsstr(g_certSourceDetails, L"Smart card: Could not determine") != NULL)
            tech_color_line_containing(edit, L"Smart card:", warning);
        else
            tech_color_line_containing(edit, L"Smart card:", good);
    }
    else if (g_certificateSource == 2) {
        /* Cloud mode: CardManager and physical reader/card rows are irrelevant. */
        if (wcsstr(g_certSourceDetails, L"SimplySign Desktop: Not detected") != NULL)
            tech_color_line_containing(edit, L"SimplySign Desktop:", missing);
        else
            tech_color_line_containing(edit, L"SimplySign Desktop:", good);

        if (wcsstr(g_certSourceDetails, L"Certificate: Not found") != NULL)
            tech_color_line_containing(edit, L"Certificate:", missing);
        else
            tech_color_line_containing(edit, L"Certificate:", good);
    }
    else {
        /* Auto Detect: color only the source supported by the live evidence.
           A detected card + Microsoft Smart Card KSP identifies a physical-card
           candidate; in that case CardManager is a required component and its
           missing row must be red. Do not flag SimplySign as missing when a
           physical card is already detected. */
           /* The certificate may still identify the physical-card provider when
              the reader/card has been unplugged. Do not require a currently
              inserted card to classify the source: otherwise Auto Detect leaves
              missing reader/card rows neutral precisely when they need attention. */
        BOOL physicalCardCandidate =
            wcsstr(g_certSourceDetails,
                L"Key provider: Microsoft Smart Card Key Storage Provider") != NULL;
        BOOL simplySignCandidate =
            wcsstr(g_certSourceDetails, L"Key provider:") != NULL &&
            (wcsstr(g_certSourceDetails, L"Key provider: SimplySign") != NULL ||
                (wcsstr(g_certSourceDetails, L"Smart card: No card inserted") != NULL &&
                    wcsstr(g_certSourceDetails, L"SimplySign Desktop: Detected") != NULL));

        if (physicalCardCandidate) {
            if (wcsstr(g_certSourceDetails, L"proCertum CardManager: Not detected") != NULL)
                tech_color_line_containing(edit, L"proCertum CardManager:", missing);
            else
                tech_color_line_containing(edit, L"proCertum CardManager:", good);

            if (wcsstr(g_certSourceDetails, L"Certificate: Not found") != NULL)
                tech_color_line_containing(edit, L"Certificate:", missing);
            else
                tech_color_line_containing(edit, L"Certificate:", good);
            if (wcsstr(g_certSourceDetails,
                L"Smart card reader: No reader detected") != NULL)
                tech_color_line_containing(edit, L"Smart card reader:", missing);
            else if (wcsstr(g_certSourceDetails,
                L"Smart card reader: Reader enumeration failed") != NULL)
                tech_color_line_containing(edit, L"Smart card reader:", warning);
            else
                tech_color_line_containing(edit, L"Smart card reader:", good);

            if (wcsstr(g_certSourceDetails,
                L"Smart card: No card inserted") != NULL ||
                wcsstr(g_certSourceDetails,
                    L"Smart card: Not available (no reader)") != NULL)
                tech_color_line_containing(edit, L"Smart card:", missing);
            else if (wcsstr(g_certSourceDetails,
                L"Smart card: Could not determine") != NULL)
                tech_color_line_containing(edit, L"Smart card:", warning);
            else
                tech_color_line_containing(edit, L"Smart card:", good);
        }
        else if (simplySignCandidate) {
            if (wcsstr(g_certSourceDetails, L"SimplySign Desktop: Not detected") != NULL)
                tech_color_line_containing(edit, L"SimplySign Desktop:", missing);
            else
                tech_color_line_containing(edit, L"SimplySign Desktop:", good);
            if (wcsstr(g_certSourceDetails, L"Certificate: Not found") != NULL)
                tech_color_line_containing(edit, L"Certificate:", missing);
            else
                tech_color_line_containing(edit, L"Certificate:", good);
        }
    }

    /* Highlight only the short actionable headline. The status code and
       explanatory text that follow it deliberately remain black. */
    if (wcsstr(g_certSourceDetails, L"Private key: PIN required during signing") != NULL)
        tech_color_exact_text(edit, L"Private key: PIN required during signing", warning, TRUE);

    if (wcsstr(g_certSourceDetails, L"MISSING:") != NULL ||
        wcsstr(g_certSourceDetails, L"MISSING/RUNNING:") != NULL) {
        tech_color_line_containing(edit, L"MISSING:", missing);
        tech_color_line_containing(edit, L"MISSING/RUNNING:", missing);
    }

    /* Leave the caret at the start; do not leave a colored row selected. */
    caret.cpMin = 0;
    caret.cpMax = 0;
    SendMessageW(edit, EM_EXSETSEL, 0, (LPARAM)&caret);
}

static void technical_details_set_text(void)
{
    if (!g_techText) return;
    SetWindowTextW(g_techText, g_certSourceDetails);
    if (g_richEditModule)
        apply_technical_detail_colors(g_techText);
}

static LRESULT CALLBACK technical_details_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE:
        if (!g_richEditModule)
            g_richEditModule = LoadLibraryW(L"Msftedit.dll");
        g_techText = CreateWindowExW(WS_EX_CLIENTEDGE,
            g_richEditModule ? L"RICHEDIT50W" : L"EDIT", g_certSourceDetails,
            WS_CHILD | WS_VISIBLE | ES_LEFT | ES_MULTILINE | ES_READONLY |
            ES_AUTOVSCROLL | WS_VSCROLL,
            16, 16, 590, 270, h, (HMENU)(INT_PTR)ID_TECH_TEXT, g_hinst, NULL);
        if (g_richEditModule)
            apply_technical_detail_colors(g_techText);
        CreateWindowExW(0, L"BUTTON", L"Refresh", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            430, 302, 82, 28, h, (HMENU)(INT_PTR)ID_TECH_REFRESH, g_hinst, NULL);
        CreateWindowExW(0, L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
            524, 302, 82, 28, h, (HMENU)(INT_PTR)ID_TECH_CLOSE, g_hinst, NULL);
        return 0;
    case WM_SIZE: {
        int w = LOWORD(lp), height = HIWORD(lp);
        if (g_techText)
            MoveWindow(g_techText, 16, 16, w - 32, height - 64, TRUE);
        HWND refresh = GetDlgItem(h, ID_TECH_REFRESH);
        HWND closeButton = GetDlgItem(h, ID_TECH_CLOSE);
        if (refresh) MoveWindow(refresh, w - 192, height - 44, 82, 28, TRUE);
        if (closeButton) MoveWindow(closeButton, w - 98, height - 44, 82, 28, TRUE);
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_TECH_REFRESH:
            refresh_certificate_source_status();
            technical_details_set_text();
            /* Refresh the main-window signing readiness as well. The
               diagnostics view and the Sign button must use the same fresh
               provider/card/middleware state after an install or card change. */
            request_signing_source_check();
            return 0;
        case ID_TECH_CLOSE:
            DestroyWindow(h);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        g_techText = NULL;
        g_techWindowRunning = FALSE;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void show_technical_details(HWND owner)
{
    static const wchar_t className[] = L"CertumTechnicalDetailsWindow";
    WNDCLASSEXW wc;
    HWND window;
    MSG msg;
    BOOL wasEnabled;

    /* Load Rich Edit before creating the window so individual rows can be colored. */
    if (!g_richEditModule)
        g_richEditModule = LoadLibraryW(L"Msftedit.dll");

    /* Always collect fresh data before opening the window. */
    refresh_certificate_source_status();

    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = technical_details_proc;
    wc.hInstance = g_hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = className;
    RegisterClassExW(&wc); /* ERROR_CLASS_ALREADY_EXISTS is harmless. */

    wasEnabled = IsWindowEnabled(owner);
    EnableWindow(owner, FALSE);
    g_techWindowRunning = TRUE;
    window = CreateWindowExW(WS_EX_DLGMODALFRAME, className,
        L"Certificate technical details",
        WS_CAPTION | WS_SYSMENU | WS_VISIBLE | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 640, 390,
        owner, NULL, g_hinst, NULL);
    if (!window) {
        g_techWindowRunning = FALSE;
        if (wasEnabled) EnableWindow(owner, TRUE);
        MessageBoxW(owner, L"Could not open the technical details window.",
            L"Certum Code Signing Manager", MB_OK | MB_ICONERROR);
        return;
    }
    /* Center the owned diagnostics window over its main application window. */
    {
        RECT ownerRect, dialogRect;
        int x, y;
        GetWindowRect(owner, &ownerRect);
        GetWindowRect(window, &dialogRect);
        x = ownerRect.left + ((ownerRect.right - ownerRect.left) -
            (dialogRect.right - dialogRect.left)) / 2;
        y = ownerRect.top + ((ownerRect.bottom - ownerRect.top) -
            (dialogRect.bottom - dialogRect.top)) / 2;

        /* Keep the complete dialog within the work area of the nearest monitor. */
        {
            HMONITOR monitor = MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST);
            MONITORINFO mi;
            ZeroMemory(&mi, sizeof(mi));
            mi.cbSize = sizeof(mi);
            if (monitor && GetMonitorInfoW(monitor, &mi)) {
                int dialogWidth = dialogRect.right - dialogRect.left;
                int dialogHeight = dialogRect.bottom - dialogRect.top;
                int maxX = mi.rcWork.right - dialogWidth;
                int maxY = mi.rcWork.bottom - dialogHeight;
                if (x < mi.rcWork.left) x = mi.rcWork.left;
                if (y < mi.rcWork.top) y = mi.rcWork.top;
                if (x > maxX) x = maxX;
                if (y > maxY) y = maxY;
            }
        }
        SetWindowPos(window, HWND_TOP, x, y, 0, 0,
            SWP_NOSIZE | SWP_SHOWWINDOW);
    }
    UpdateWindow(window);
    SetForegroundWindow(window);

    while (g_techWindowRunning && GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(window, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (wasEnabled) EnableWindow(owner, TRUE);
    SetActiveWindow(owner);
}

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_APP_STATUS_TEXT:
    {
        wchar_t* text = (wchar_t*)lp;
        if (text) {
            if (g_status) SetWindowTextW(g_status, text);
            HeapFree(GetProcessHeap(), 0, text);
        }
        return 0;
    }
    case WM_APP_FILE_RESULT:
    {
        int index = (int)wp;
        if (g_list && index >= 0 && index < g_count) {
            /* PATH_CAP-sized stack buffers inside wndproc caused C6262.
               Allocate the display string on the process heap instead. */
            const size_t displayChars = (size_t)PATH_CAP + 32;
            wchar_t* display = (wchar_t*)HeapAlloc(
                GetProcessHeap(), HEAP_ZERO_MEMORY,
                displayChars * sizeof(wchar_t));
            if (display) {
                const wchar_t* resultLabel =
                    g_fileResult[index] == 1 ? L"[SUCCESS]" :
                    g_fileResult[index] == 2 ? L"[VALID - OTHER SIGNER]" :
                    g_fileResult[index] == 3 ? L"[VALID - IDENTITY UNVERIFIED]" :
                    g_fileResult[index] == -1 ? L"[FAILED]" : L"[PENDING]";
                HRESULT formatResult = StringCchPrintfW(display, displayChars,
                    L"%ls %ls", resultLabel, g_files[index]);
                if (SUCCEEDED(formatResult)) {
                    SendMessageW(g_list, LB_DELETESTRING, index, 0);
                    SendMessageW(g_list, LB_INSERTSTRING, index, (LPARAM)display);
                }
                HeapFree(GetProcessHeap(), 0, display);
            }
        }
        return 0;
    }
    case WM_APP_SOURCE_CHECK_DONE:
        if (g_sourceCheckThread) {
            CloseHandle(g_sourceCheckThread);
            g_sourceCheckThread = NULL;
        }
        InterlockedExchange(&g_sourceCheckRunning, 0);
        update_action_buttons();
        return 0;
    case WM_APP_PROCESS_DONE:
        if (g_processThread) {
            CloseHandle(g_processThread);
            g_processThread = NULL;
        }
        InterlockedExchange(&g_processRunning, 0);
        set_processing_controls(FALSE);
        if (g_processProducedResults) show_results();
        return 0;
    case WM_TIMER:
        if (wp == TIMER_SIMPLYSIGN_STATUS) {
            if (g_certificateSource == 2)
                refresh_simplysign_main_status();
            request_signing_source_check();
            return 0;
        }
        break;
    case WM_DEVICECHANGE:
        /* Keep the main-window provider status current when a smart-card
           reader/card or a virtual smart-card device is connected or removed.
           Do not alter the user's manual/Auto Detect selection. */
        if (g_cert && g_certSourceStatus && g_certificateSource != 0)
            refresh_certificate_source_status();
        request_signing_source_check();
        update_action_buttons();
        return 0;
    case WM_CLOSE:
        if (InterlockedCompareExchange(&g_processRunning, 0, 0) != 0) {
            MessageBoxW(h,
                L"An operation is still running. Wait for it to finish before closing the application.",
                L"Operation in progress", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        break;
    case WM_DROPFILES:
    {
        HDROP drop = (HDROP)wp;
        if (InterlockedCompareExchange(&g_processRunning, 0, 0) != 0) {
            DragFinish(drop);
            return 0;
        }
        UINT dropped = DragQueryFileW(drop, 0xFFFFFFFF, NULL, 0);
        FILE_ADD_COUNTS counts = { 0 };
        for (UINT i = 0; i < dropped; ++i) {
            UINT pathLength = DragQueryFileW(drop, i, NULL, 0);
            if (pathLength == 0 || pathLength >= PATH_CAP) {
                ++counts.invalid;
                continue;
            }

            size_t pathBytes = ((size_t)pathLength + 1) * sizeof(wchar_t);
            wchar_t* path = (wchar_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, pathBytes);
            if (!path) {
                ++counts.invalid;
                continue;
            }

            if (DragQueryFileW(drop, i, path, pathLength + 1) == pathLength) {
                DWORD attrs = GetFileAttributesW(path);
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                    add_folder_files(path, &counts);
                    wcscpy_s(g_lastFolder, ARRAY_COUNT(g_lastFolder), path);
                }
                else {
                    add_one_file(path, &counts);
                }
            }
            else ++counts.invalid;

            HeapFree(GetProcessHeap(), 0, path);
        }
        DragFinish(drop);
        save_settings();
        wchar_t message[1024];
        if (dropped == 1 && counts.emptyFolders == 1 &&
            counts.added == 0 && counts.duplicates == 0 &&
            counts.noSupportedFiles == 0 && counts.invalid == 0 &&
            counts.limit == 0) {
            swprintf_s(message, ARRAY_COUNT(message),
                L"No files were added.\r\nThe dropped folder is empty.\r\n\r\nTotal: %d/%d",
                g_count, MAX_FILES);
            status(L"No files added: the dropped folder is empty.");
            MessageBoxW(h, message, L"Empty folder", MB_OK | MB_ICONINFORMATION);
        }
        else {
            swprintf_s(message, ARRAY_COUNT(message),
                L"Dropped: %u | Added: %u | Duplicates: %u | Empty folders: %u | No supported files: %u | Invalid/unavailable: %u | Limit: %u | Total: %d/%d",
                dropped, counts.added, counts.duplicates, counts.emptyFolders,
                counts.noSupportedFiles, counts.invalid, counts.limit, g_count, MAX_FILES);
            status(message);
            if (counts.invalid || counts.limit || counts.emptyFolders || counts.noSupportedFiles) {
                if (counts.invalid) {
                    size_t used = wcslen(message);
                    swprintf_s(message + used, ARRAY_COUNT(message) - used,
                        L"\r\n\r\nThe rejected item may have an unsupported file type or an unavailable path."
                        L"\r\n\r\nSupported file types:"
                        L"\r\n.exe  .dll  .msi  .sys  .ocx  .cab  .ps1"
                        L"\r\n\r\nShortcuts (.lnk), folders as files, and other file types are not accepted.");
                }
                MessageBoxW(h, message, L"Drag-and-drop results", MB_OK | MB_ICONWARNING);
            }
        }
        return 0;
    }
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mmi = (MINMAXINFO*)lp;
        RECT minRect = { 0, 0, 780, 585 };
        DWORD style = (DWORD)GetWindowLongPtrW(h, GWL_STYLE);
        DWORD exStyle = (DWORD)GetWindowLongPtrW(h, GWL_EXSTYLE);

        /* Minimum client area: 780 x 560 pixels. Convert it to outer size. */
        AdjustWindowRectEx(&minRect, style, FALSE, exStyle);
        mmi->ptMinTrackSize.x = minRect.right - minRect.left;
        mmi->ptMinTrackSize.y = minRect.bottom - minRect.top;
        return 0;
    }
    case WM_CREATE:
        ctl(h, L"STATIC", L"SignTool:", 0, 20, 20, 120, 22, -1);
        g_tool = ctl(h, L"EDIT", DEFAULT_TOOL_PATH, WS_BORDER | ES_AUTOHSCROLL, 150, 18, 700, 24, ID_TOOL);
        ctl(h, L"STATIC", L"Certificate SHA-1:", 0, 20, 57, 120, 22, -1);
        g_cert = ctl(h, L"EDIT", CERT_SHA1, WS_BORDER | ES_AUTOHSCROLL, 150, 55, 700, 24, ID_CERT);
        /* 40 hexadecimal digits plus accepted separators. */
        if (g_cert) SendMessageW(g_cert, EM_SETLIMITTEXT, 59, 0);
        ctl(h, L"BUTTON", L"Check...", BS_PUSHBUTTON, 0, 54, 90, 26, ID_CERTCHECK);
        ctl(h, L"STATIC", L"Timestamp URL:", 0, 20, 94, 120, 22, -1);
        g_ts = ctl(h, L"EDIT", TS_URL, WS_BORDER | ES_AUTOHSCROLL, 150, 92, 700, 24, ID_TS);
        if (g_ts) SendMessageW(g_ts, EM_SETLIMITTEXT, 511, 0);
        ctl(h, L"BUTTON", L"Browse...", BS_PUSHBUTTON, 0, 17, 85, 26, ID_BROWSE);
        g_certSourceLabel = ctl(h, L"STATIC", L"Expected provider:", 0, 20, 126, 125, 22, -1);
        g_certSource = ctl(h, L"COMBOBOX", L"", WS_BORDER | CBS_DROPDOWNLIST | WS_VSCROLL, 150, 122, 180, 120, ID_CERT_SOURCE);
        SendMessageW(g_certSource, CB_ADDSTRING, 0, (LPARAM)L"Auto Detect");
        SendMessageW(g_certSource, CB_ADDSTRING, 0, (LPARAM)L"Physical Card");
        SendMessageW(g_certSource, CB_ADDSTRING, 0, (LPARAM)L"SimplySign (Cloud)");
        SendMessageW(g_certSource, CB_SETCURSEL, (WPARAM)g_certificateSource, 0);
        ctl(h, L"BUTTON", L"Technical details...", BS_PUSHBUTTON, 0, 122, 170, 26, ID_CERT_DETAILS);
        g_certSourceStatus = ctl(h, L"STATIC", L"Certificate status has not been refreshed.", SS_LEFT | SS_NOPREFIX | SS_EDITCONTROL, 150, 153, 800, 48, ID_CERT_SOURCE_STATUS);
        g_list = ctl(h, L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, 20, 214, 900, 376, ID_LIST);
        ctl(h, L"BUTTON", L"Add files...", BS_PUSHBUTTON, 20, 0, 90, 30, ID_ADD);
        ctl(h, L"BUTTON", L"Add folder...", BS_PUSHBUTTON, 118, 0, 100, 30, ID_ADD_FOLDER);
        ctl(h, L"BUTTON", L"Remove", BS_PUSHBUTTON, 226, 0, 90, 30, ID_REMOVE);
        ctl(h, L"BUTTON", L"Clear list", BS_PUSHBUTTON, 324, 0, 90, 30, ID_CLEAR);
        ctl(h, L"BUTTON", L"Defaults", BS_PUSHBUTTON, 422, 0, 90, 30, ID_DEFAULTS);
        ctl(h, L"BUTTON", L"Sign + Verify", BS_DEFPUSHBUTTON | WS_DISABLED, 0, 0, 105, 30, ID_SIGN);
        ctl(h, L"BUTTON", L"Verify only", BS_PUSHBUTTON, 0, 0, 110, 30, ID_VERIFY);
        g_signStatus = ctl(h, L"STATIC", L"Signing unavailable: configure SignTool, certificate SHA-1 and timestamp URL.", SS_LEFT | SS_NOPREFIX | SS_EDITCONTROL, 20, 0, 900, 32, 119);
        g_status = ctl(h, L"STATIC", L"Ready.", SS_LEFT | SS_NOPREFIX | SS_EDITCONTROL, 20, 0, 900, 32, ID_STATUS);
        {
            HMENU menu = CreateMenu();
            HMENU help = CreatePopupMenu();
            HMENU tools = CreatePopupMenu();
            if (menu && help && tools)
            {
                AppendMenuW(tools, MF_STRING, ID_CERTCHECK, L"Check certificate...");
                AppendMenuW(tools, MF_SEPARATOR, 0, NULL);
                AppendMenuW(tools, MF_STRING, ID_LOG_CHOOSE, L"Choose log folder...");
                AppendMenuW(tools, MF_STRING, ID_LOG_OPEN, L"Open log folder");
                AppendMenuW(menu, MF_POPUP, (UINT_PTR)tools, L"&Tools");
                AppendMenuW(help, MF_STRING, ID_ABOUT, L"&About Certum Code Signing Manager...");
                AppendMenuW(menu, MF_POPUP, (UINT_PTR)help, L"&Help");
                SetMenu(h, menu);
            }
            else
            {
                if (tools) DestroyMenu(tools);
                if (help) DestroyMenu(help);
                if (menu) DestroyMenu(menu);
            }
        }
        DragAcceptFiles(h, TRUE);
        /* Allow Explorer's WM_DROPFILES when the application is elevated. */
        ChangeWindowMessageFilterEx(h, WM_DROPFILES, MSGFLT_ALLOW, NULL);
        load_settings();
        return 0;
    case WM_SIZE:
        if (wp != SIZE_MINIMIZED) layout(h);
        return 0;
    case WM_COMMAND:
        if (InterlockedCompareExchange(&g_processRunning, 0, 0) != 0)
            return 0;
        if (HIWORD(wp) == EN_CHANGE &&
            (LOWORD(wp) == ID_TOOL || LOWORD(wp) == ID_CERT || LOWORD(wp) == ID_TS))
        {
            update_configuration_status();
            return 0;
        }
        if (LOWORD(wp) == ID_CERT_SOURCE && HIWORD(wp) == CBN_SELCHANGE) {
            int selectedSource = (int)SendMessageW(g_certSource, CB_GETCURSEL, 0, 0);
            if (selectedSource >= 0 && selectedSource <= 2) {
                /* Persist the current field under the old mode before switching. */
                save_settings();
                g_certificateSource = selectedSource;
                /* Do not reuse readiness cached for the previously selected
                   provider. The new provider must pass its own preflight. */
                InterlockedExchange(&g_cachedSigningSourceAvailable, 0);
                load_certificate_sha1_for_source(g_certificateSource);
                save_settings();
                update_configuration_status();
                refresh_certificate_source_status();
                /* Keep source availability current for Auto Detect and both
                   explicit providers, including SimplySign login/logout. */
                SetTimer(h, TIMER_SIMPLYSIGN_STATUS, SIMPLYSIGN_STATUS_INTERVAL_MS, NULL);
                request_signing_source_check();
            }
            return 0;
        }
        if (HIWORD(wp) == EN_KILLFOCUS &&
            (LOWORD(wp) == ID_TOOL || LOWORD(wp) == ID_CERT || LOWORD(wp) == ID_TS))
        {
            save_settings();
            return 0;
        }
        switch (LOWORD(wp)) {
        case ID_BROWSE: {
            static wchar_t selected[PATH_CAP];
            wchar_t* currentTool = (wchar_t*)HeapAlloc(GetProcessHeap(),
                HEAP_ZERO_MEMORY, (size_t)PATH_CAP * sizeof(wchar_t));
            DWORD dialogError = 0;
            BOOL selectedOk = FALSE;

            if (!currentTool) {
                MessageBoxW(h, L"Not enough memory to open the SignTool file picker.",
                    L"Browse failed", MB_OK | MB_ICONERROR);
                return 0;
            }
            if (g_tool && IsWindow(g_tool))
                GetWindowTextW(g_tool, currentTool, PATH_CAP);

            selectedOk = browse_for_signtool(h, currentTool, selected,
                PATH_CAP, &dialogError);
            HeapFree(GetProcessHeap(), 0, currentTool);
            if (selectedOk) {
                /* A renamed Microsoft-signed executable is not necessarily SignTool.
                   Require both a trusted Microsoft Authenticode signature and the
                   version resource OriginalFilename=signtool.exe. */
                if (!path_is_signtool(selected)) {
                    MessageBoxW(h,
                        L"The selected file is not a verified Microsoft SignTool.\n\n"
                        L"The file must have a valid Microsoft Authenticode signature "
                        L"and OriginalFilename must be signtool.exe.",
                        L"Invalid SignTool", MB_OK | MB_ICONWARNING);
                }
                else if (g_tool && IsWindow(g_tool)) {
                    SetWindowTextW(g_tool, selected);
                    g_manualToolPath = TRUE;
                    if (!save_settings())
                        status(L"SignTool path changed, but could not be saved to settings.");
                    else update_configuration_status();
                }
                else {
                    status(L"SignTool path was selected, but the SignTool input control is unavailable.");
                }
            }
            else if (dialogError != 0) {
                wchar_t message[256];
                StringCchPrintfW(message, ARRAY_COUNT(message),
                    L"The SignTool file picker could not be opened (common dialog error %lu).",
                    (unsigned long)dialogError);
                MessageBoxW(h, message, L"Browse failed", MB_OK | MB_ICONERROR);
            }
            return 0;
        }
        case ID_ADD:add_files(); return 0;
        case ID_ADD_FOLDER:add_folder(); return 0;
        case ID_REMOVE: {
            int selected = (int)SendMessageW(g_list, LB_GETCURSEL, 0, 0);
            if (selected == LB_ERR) { status(L"Select a file to remove."); return 0; }
            SendMessageW(g_list, LB_DELETESTRING, selected, 0);
            for (int i = selected; i < g_count - 1; ++i)
                wcscpy_s(g_files[i], PATH_CAP, g_files[i + 1]);
            --g_count;
            g_files[g_count][0] = L'\0';
            update_action_buttons();
            status(L"Selected file removed from the list. The original file was not deleted.");
            return 0;
        }
        case ID_CLEAR:
            if (g_count == 0) { status(L"The file list is already empty."); return 0; }
            if (MessageBoxW(h, L"Remove all files from the list?\r\n\r\nThe original files on disk will not be deleted.",
                L"Clear file list", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return 0;
            ZeroMemory(g_files, sizeof(g_files));
            g_count = 0;
            SendMessageW(g_list, LB_RESETCONTENT, 0, 0);
            update_action_buttons();
            status(L"File list cleared. No files were deleted from disk.");
            return 0;
        case ID_DEFAULTS:
            if (MessageBoxW(h,
                L"Restore all application settings, including the default log folder?\r\n\r\nExisting log files and archived logs will not be deleted.",
                L"Restore default settings", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES)
                restore_default_settings();
            return 0;
        case ID_CERTCHECK:check_certificate(); return 0;
        case ID_CERT_DETAILS:
            show_technical_details(h);
            return 0;
        case ID_LOG_CHOOSE:choose_log_folder(h); return 0;
        case ID_LOG_OPEN:open_log_folder(h); return 0;
        case ID_ABOUT:show_about(); return 0;
        case ID_SIGN:
            update_configuration_status();
            if (!IsWindowEnabled(GetDlgItem(h, ID_SIGN))) return 0;
            start_process_async(FALSE);
            return 0;
        case ID_VERIFY:
            update_configuration_status();
            if (!IsWindowEnabled(GetDlgItem(h, ID_VERIFY))) return 0;
            start_process_async(TRUE);
            return 0;
        }break;
    case WM_DESTROY:
        if (!save_settings())
            MessageBoxW(h, L"Some application settings could not be saved.",
                L"Settings warning", MB_OK | MB_ICONWARNING);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
int WINAPI wWinMain(
    _In_ HINSTANCE hi,
    _In_opt_ HINSTANCE prev,
    _In_ PWSTR cmd,
    _In_ int show)
{
    (void)prev;
    (void)cmd;
    g_hinst = hi;

    // Prevent multiple instances of the application.
    HANDLE hMutex = CreateMutexW(
        NULL,
        FALSE,
        L"Local\\CertumCodeSigningManager2027_SingleInstance"
    );

    if (hMutex == NULL)
    {
        MessageBoxW(
            NULL,
            L"Unable to create the application mutex.",
            L"Certum Code Signing Manager",
            MB_OK | MB_ICONERROR
        );
        return 1;
    }

    if (GetLastError() == ERROR_ALREADY_EXISTS)
    {
        CloseHandle(hMutex);

        MessageBoxW(
            NULL,
            L"Certum Code Signing Manager is already running.",
            L"Application Already Running",
            MB_OK | MB_ICONINFORMATION
        );

        return 0;
    }

    // Load the application's custom icon from resources.
    HICON hAppIcon = LoadIconW(hi, MAKEINTRESOURCEW(IDI_ICON1));

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wndproc;
    wc.hInstance = hi;
    wc.lpszClassName = L"CertumCSM";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hIcon = hAppIcon;

    if (!RegisterClassW(&wc))
        return 1;

    g_hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"Certum Code Signing Manager",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        1040,
        700,
        NULL,
        NULL,
        hi,
        NULL
    );

    if (!g_hwnd)
        return 1;

    /* WM_CREATE runs before CreateWindowExW returns, so g_hwnd is not
       available while load_settings() executes there. Re-evaluate the
       action buttons now that the main window handle is valid. */
    update_configuration_status();
    refresh_certificate_source_status();
    SetTimer(g_hwnd, TIMER_SIMPLYSIGN_STATUS, SIMPLYSIGN_STATUS_INTERVAL_MS, NULL);
    request_signing_source_check();

    restore_window_placement(g_hwnd);

    // Set both large and small window icons.
    if (hAppIcon)
    {
        SendMessageW(g_hwnd, WM_SETICON, ICON_BIG, (LPARAM)hAppIcon);
        SendMessageW(g_hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hAppIcon);
    }

    ShowWindow(g_hwnd, show);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return (int)msg.wParam;
}

