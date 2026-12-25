// dwmapi.dll HiJack Project - True Dynamic Wrapper
//
// Replaces the previous same-name PE forwarders. The old build exported every
// function as "/EXPORT:Func=DWMAPI.Func" — a forwarder to module name "DWMAPI",
// which is this proxy's OWN base name. Depending on loader order that forwarder
// resolves back to this module (circular), and newer SteamUI.dll builds statically
// import dwmapi!DwmSetWindowAttribute, so the circular forwarder makes SteamUI fail
// to bind at load time -> Steam "Failed to load steamui.dll".
//
// Fix (mirrors xinput1_4.cpp): load the real dwmapi from System32 by ABSOLUTE path
// at runtime and thunk through it. No forwarders, no same-name collision, and no
// extra files shipped — the genuine System32 dwmapi is used directly.
//
// Only the functions actually imported from the Steam directory are wrapped. A scan
// of every root Steam PE shows SteamUI.dll is the sole importer and needs only
// DwmSetWindowAttribute; the rest below are common dwmapi entry points exported as
// cheap insurance against a future SteamUI build adding a call.

#include <windows.h>
#include <string>
#include <cstring>
#include <cstdio>

static HMODULE g_hRealDwm = nullptr;

typedef HRESULT (WINAPI* DwmSetWindowAttribute_t)(HWND, DWORD, LPCVOID, DWORD);
typedef HRESULT (WINAPI* DwmGetWindowAttribute_t)(HWND, DWORD, PVOID, DWORD);
typedef HRESULT (WINAPI* DwmExtendFrameIntoClientArea_t)(HWND, const void*);
typedef HRESULT (WINAPI* DwmEnableBlurBehindWindow_t)(HWND, const void*);
typedef HRESULT (WINAPI* DwmIsCompositionEnabled_t)(BOOL*);
typedef HRESULT (WINAPI* DwmFlush_t)(void);
typedef HRESULT (WINAPI* DwmGetColorizationColor_t)(DWORD*, BOOL*);
typedef BOOL    (WINAPI* DwmDefWindowProc_t)(HWND, UINT, WPARAM, LPARAM, LRESULT*);
typedef HRESULT (WINAPI* DwmEnableComposition_t)(UINT);

static DwmSetWindowAttribute_t        o_DwmSetWindowAttribute        = nullptr;
static DwmGetWindowAttribute_t        o_DwmGetWindowAttribute        = nullptr;
static DwmExtendFrameIntoClientArea_t o_DwmExtendFrameIntoClientArea = nullptr;
static DwmEnableBlurBehindWindow_t    o_DwmEnableBlurBehindWindow    = nullptr;
static DwmIsCompositionEnabled_t      o_DwmIsCompositionEnabled      = nullptr;
static DwmFlush_t                     o_DwmFlush                     = nullptr;
static DwmGetColorizationColor_t      o_DwmGetColorizationColor      = nullptr;
static DwmDefWindowProc_t             o_DwmDefWindowProc             = nullptr;
static DwmEnableComposition_t         o_DwmEnableComposition         = nullptr;

// Bind to the genuine dwmapi in System32 (absolute path -> never resolves back to
// this proxy). The real dwmapi is normally already mapped, so this is a refcount bump.
void LoadRealDwmApi()
{
    if (g_hRealDwm) return;

    char sysDir[MAX_PATH];
    if (!GetSystemDirectoryA(sysDir, MAX_PATH)) return;
    std::string realPath = std::string(sysDir) + "\\dwmapi.dll";

    g_hRealDwm = LoadLibraryA(realPath.c_str());
    if (!g_hRealDwm) return;

    o_DwmSetWindowAttribute        = (DwmSetWindowAttribute_t)       GetProcAddress(g_hRealDwm, "DwmSetWindowAttribute");
    o_DwmGetWindowAttribute        = (DwmGetWindowAttribute_t)       GetProcAddress(g_hRealDwm, "DwmGetWindowAttribute");
    o_DwmExtendFrameIntoClientArea = (DwmExtendFrameIntoClientArea_t)GetProcAddress(g_hRealDwm, "DwmExtendFrameIntoClientArea");
    o_DwmEnableBlurBehindWindow    = (DwmEnableBlurBehindWindow_t)   GetProcAddress(g_hRealDwm, "DwmEnableBlurBehindWindow");
    o_DwmIsCompositionEnabled      = (DwmIsCompositionEnabled_t)     GetProcAddress(g_hRealDwm, "DwmIsCompositionEnabled");
    o_DwmFlush                     = (DwmFlush_t)                    GetProcAddress(g_hRealDwm, "DwmFlush");
    o_DwmGetColorizationColor      = (DwmGetColorizationColor_t)     GetProcAddress(g_hRealDwm, "DwmGetColorizationColor");
    o_DwmDefWindowProc             = (DwmDefWindowProc_t)            GetProcAddress(g_hRealDwm, "DwmDefWindowProc");
    o_DwmEnableComposition         = (DwmEnableComposition_t)        GetProcAddress(g_hRealDwm, "DwmEnableComposition");
}

extern "C" {

HRESULT WINAPI DwmSetWindowAttribute(HWND hwnd, DWORD attr, LPCVOID pv, DWORD cb) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmSetWindowAttribute ? o_DwmSetWindowAttribute(hwnd, attr, pv, cb) : E_FAIL;
}
HRESULT WINAPI DwmGetWindowAttribute(HWND hwnd, DWORD attr, PVOID pv, DWORD cb) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmGetWindowAttribute ? o_DwmGetWindowAttribute(hwnd, attr, pv, cb) : E_FAIL;
}
HRESULT WINAPI DwmExtendFrameIntoClientArea(HWND hwnd, const void* pMarInset) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmExtendFrameIntoClientArea ? o_DwmExtendFrameIntoClientArea(hwnd, pMarInset) : E_FAIL;
}
HRESULT WINAPI DwmEnableBlurBehindWindow(HWND hwnd, const void* pBlurBehind) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmEnableBlurBehindWindow ? o_DwmEnableBlurBehindWindow(hwnd, pBlurBehind) : E_FAIL;
}
HRESULT WINAPI DwmIsCompositionEnabled(BOOL* pfEnabled) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmIsCompositionEnabled ? o_DwmIsCompositionEnabled(pfEnabled) : E_FAIL;
}
HRESULT WINAPI DwmFlush(void) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmFlush ? o_DwmFlush() : E_FAIL;
}
HRESULT WINAPI DwmGetColorizationColor(DWORD* pcrColorization, BOOL* pfOpaqueBlend) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmGetColorizationColor ? o_DwmGetColorizationColor(pcrColorization, pfOpaqueBlend) : E_FAIL;
}
BOOL WINAPI DwmDefWindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam, LRESULT* plResult) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmDefWindowProc ? o_DwmDefWindowProc(hwnd, msg, wParam, lParam, plResult) : FALSE;
}
HRESULT WINAPI DwmEnableComposition(UINT uCompositionAction) {
    if (!g_hRealDwm) LoadRealDwmApi();
    return o_DwmEnableComposition ? o_DwmEnableComposition(uCompositionAction) : E_FAIL;
}

} // extern "C"

// Directory this proxy DLL itself lives in, with a trailing backslash.
static std::string SelfDir()
{
    HMODULE self = NULL;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCSTR>(&SelfDir), &self);

    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(self, path, MAX_PATH);
    std::string s(path, n);

    size_t slash = s.find_last_of('\\');
    return slash == std::string::npos ? std::string() : s.substr(0, slash + 1);
}

static bool FileExists(const std::string& p)
{
    return GetFileAttributesA(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Pre-OST diagnostic log. The OpenSteamTool logger does not exist until OST
// loads, so if injection fails before that this file is the only trace. Debug
// builds only (Release compiles PROXY_LOG to nothing). CRT-only, no new imports.
#ifdef OPENSTEAMTOOL_LOGGING_ENABLED
static void ProxyLog(const std::string& msg)
{
    const std::string dir = SelfDir();
    if (dir.empty()) return;

    const std::string logdir = dir + "opensteamtool";
    CreateDirectoryA(logdir.c_str(), nullptr);

    HANDLE h = CreateFileA((logdir + "\\dwmapi_proxy.log").c_str(),
                           FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st; GetLocalTime(&st);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02u:%02u:%02u.%03u",
                  st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    const std::string line = "[" + std::string(buf) + "] [pid=" +
                             std::to_string(GetCurrentProcessId()) + "] " + msg + "\r\n";   
    DWORD wrote = 0;
    SetFilePointer(h, 0, nullptr, FILE_END);
    WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &wrote, nullptr);
    CloseHandle(h);
}

// This process's own exe name, for the log.
static std::string SelfExeName()
{
    char p[MAX_PATH];
    if (!GetModuleFileNameA(nullptr, p, MAX_PATH)) return "?";
    const char* n = strrchr(p, '\\');
    return n ? n + 1 : p;
}
#define PROXY_LOG(msg) ProxyLog(msg)
#else
#define PROXY_LOG(msg) ((void)0)
#endif

// Decide whether to inject OpenSteamTool.dll into this process and load it by
// absolute path from our own directory. Two deployments share this one binary:
//
//   * Steam-root install: this proxy sits next to steam.exe and is loaded by every
//     Steam process. Inject only into steam.exe — not steamwebhelper.exe etc.
//   * Game-dir install: a copy of this proxy + OpenSteamTool.dll dropped next to a
//     game exe (for titles whose in-process steamclient64.dll needs the 480-cert
//     patch; OST's DllMain confirms it's a real game before patching).
//
// They're told apart by whether steam.exe sits in this proxy's own directory.
// LoadLibraryA guarantees OpenSteamTool.dll's DllMain runs at most once per process.
BOOL OpenSteamToolLoad()
{
    const std::string dir = SelfDir();
    const std::string ost = dir + "OpenSteamTool.dll";

    PROXY_LOG("OpenSteamToolLoad: host=" + SelfExeName() + " selfdir=\"" + dir + "\"");

    const bool steamRoot = !dir.empty() && FileExists(dir + "steam.exe");
    PROXY_LOG(std::string("  install kind: ") +
              (steamRoot ? "steam-root (steam.exe present)" : "game-dir (no steam.exe)") +
              ", OpenSteamTool.dll beside proxy: " + (FileExists(ost) ? "yes" : "NO"));

    if (steamRoot)
    {
        // Steam-root proxy: gate to steam.exe.
        char exePath[MAX_PATH];
        if (GetModuleFileNameA(NULL, exePath, MAX_PATH))
        {
            const char* exeName = strrchr(exePath, '\\');
            exeName = exeName ? exeName + 1 : exePath;

            if (_stricmp(exeName, "steam.exe") != 0) {
                PROXY_LOG("  not steam.exe -> load proxy only, no inject");
                return TRUE;   // other Steam process — load the proxy, don't inject
            }
        }
    }
    else if (!FileExists(ost))
    {
        PROXY_LOG("  game-dir proxy with no payload -> nothing to do");
        return TRUE;   // game-dir proxy with no payload beside it — nothing to do
    }

    const HMODULE h = LoadLibraryA(ost.c_str());
    PROXY_LOG(h ? "  LoadLibrary(OpenSteamTool.dll) OK"
                : "  LoadLibrary(OpenSteamTool.dll) FAILED, err=" +
                      std::to_string(GetLastError()));
    if (h) return TRUE;

    // Injection failed. A game statically imports dwmapi, so failing DllMain here
    // would stop the game launching at all — degrade to "no co-op" instead. Only the
    // steam-root proxy keeps propagating the failure (its historical behaviour).
    return steamRoot ? FALSE : TRUE;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD dwReason, PVOID pvReserved)
{
    switch (dwReason)
    {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        PROXY_LOG("DllMain DLL_PROCESS_ATTACH — dwmapi proxy loaded");

        // Do NOT LoadLibrary the real dwmapi here: this DllMain runs under the
        // loader lock while SteamUI's imports are being bound, and a nested load
        // on that path is fragile. The exported thunks lazy-load it on first call
        // (which happens later, off the loader lock). Only inject OST here.
        if (!OpenSteamToolLoad())
            return FALSE;
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}
