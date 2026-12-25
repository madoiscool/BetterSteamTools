#include "dllmain.h"
#include "Hook/HookManager.h"
#include "Hook/Patch_NetworkCert.h"
#include "Utils/Config/Config.h"
#include "Utils/Config/ConfigFileWatcher.h"
#include "Utils/Config/LuaFileWatcher.h"
#include "Utils/CloudRedirect/CloudRedirectHost.h"
#include "Utils/SteamMetadata/IPCLoader.h"
#include "Utils/SteamMetadata/ManifestDonor.h"
#include "Utils/SteamMetadata/PatternLoader.h"
#include "Utils/SteamMetadata/SteamDiagnostics.h"
#include "Utils/Tokeer/TokeerBridge.h"
#include "Utils/Update/ProxyHeal.h"
#ifdef OST_ENABLE_UPDATER
#include "Utils/Update/AppUpdater.h"
#endif
#include "OSTPlatform/include/Dialog.h"
#include "OSTPlatform/include/DynamicLibrary.h"
#include "OSTPlatform/include/Thread.h"

#include <string>
#include <windows.h>

// prepare key runtime paths.
bool InitializeSteamComponents()
{
    const std::string steamInstallPath = OSTPlatform::DynamicLibrary::GetCurrentDirectoryPath();
    if (steamInstallPath.empty()) {
        return false;
    }
    sprintf_s(SteamInstallPath, kRuntimePathCapacity, "%s", steamInstallPath.c_str());
    sprintf_s(SteamclientPath, kRuntimePathCapacity, "%s\\steamclient64.dll",  SteamInstallPath);
    sprintf_s(SteamUIPath,     kRuntimePathCapacity, "%s\\steamui.dll",        SteamInstallPath);
    sprintf_s(DiversionPath,   kRuntimePathCapacity, "%s\\bin\\diversion.dll", SteamInstallPath);
    sprintf_s(LuaDir,          kRuntimePathCapacity, "%s\\config\\stplug-in",  SteamInstallPath);
    sprintf_s(ConfigPath,      kRuntimePathCapacity, "%s\\opensteamtool.toml", SteamInstallPath);
    
    client_hModule = OSTPlatform::DynamicLibrary::Load(SteamclientPath);
    if (!client_hModule) {
        LOG_ERROR("Load steamclient64.dll failed: {} (err={})",
                  SteamclientPath, OSTPlatform::DynamicLibrary::GetLastErrorCode());
        return false;
    }
    LOG_INFO("Loaded steamclient64.dll from {}", SteamclientPath);
    
    ui_hModule = OSTPlatform::DynamicLibrary::Load(SteamUIPath);
    if(!ui_hModule) {
        LOG_ERROR("Load failed for steamui.dll: err={}", OSTPlatform::DynamicLibrary::GetLastErrorCode());
        return false;
    }
    return true;
}

// All initialisation that touches the filesystem, loads modules, scans
// memory, or installs detours runs here on a worker thread — we MUST NOT do
// any of that from inside DllMain (loader lock).
static uint32_t InitThread(OSTPlatform::DynamicLibrary::ModuleHandle selfModule) {
    Log::Init(selfModule);
    LOG_INFO("OpenSteamTool init thread started");

    if (!InitializeSteamComponents()) {
        LOG_ERROR("InitializeSteamComponents failed");
        return 1;
    }

    Config::Load(ConfigPath);

    // Self-heal the dwmapi hijack proxy: if the on-disk <Steam>\dwmapi.dll is
    // missing or stale (e.g. the old same-name-forwarder build that breaks beta
    // SteamUI), replace it with the fixed copy embedded in this DLL. Runs
    // unconditionally — a broken proxy stops Steam launching, which no build wants,
    // and it's a local filesystem op with no network (unlike the self-updater).
    ProxyHeal::EnsureDwmapiProxy(SteamInstallPath);

    Log::InitModules();
    Log::InstallPlatformLogSink();
    SteamDiagnostics::Initialize(SteamclientPath, SteamUIPath);

    // Load pattern files for steamclient64.dll and steamui.dll.
    // Each call computes the SHA-256 of the DLL on disk, checks the local
    // cache, and downloads from GitHub if needed.  Both calls are synchronous
    // but run on this worker thread, never under the loader lock.
    PatternLoader::Load(ui_hModule, SteamUIPath, "steamui");
    PatternLoader::Load(client_hModule, SteamclientPath, "steamclient");

    // IPC method metadata (funcHash, fencepost, argc, ...)
    IPCLoader::Load(SteamclientPath);

    std::vector<std::string> watchDirs =
        LuaConfig::MergeWatchDirs(Config::GetLuaPaths(), std::string(LuaDir));
    for (const auto& dir : watchDirs)
        LuaConfig::ParseDirectory(dir);

    LuaFileWatcher::Start(watchDirs);
    ConfigFileWatcher::Start(ConfigPath, LuaDir);

    SteamUI::CoreHook();
    SteamClient::CoreHook();

    // No steam.exe-side CheckCertAppID patch here: the operative one runs in-game
    // (GameNetFixThread); Hooks_Misc patches the client only when a -netfix game
    // launches, not for every user.

    // Surface any functions that FindPattern() could not locate.
    PatternLoader::ReportMissingFunctions();

    // Optional Steam Cloud save redirection (CloudRedirect). No-op unless
    // [cloud].enabled is set and cloud_redirect.dll is present.
    CloudRedirectHost::Initialize(SteamInstallPath);

    // Contributes manifest request codes for depots this account owns, on
    // request. Started after the hooks are in place because it needs the
    // netpacket send path; it idles until the license list resolves anyway.
    ManifestDonor::Start();

    // Register the bst:// URI scheme so the website can drive code redemption via this
    // DLL (rundll32 handler). HKCU, no admin; idempotent.
    TokeerBridge::RegisterUriScheme(std::string(SteamInstallPath) + "\\OpenSteamTool.dll");

    // Optional self-update check. Runs on its own detached thread so the network
    // round-trip never delays hook installation; a staged DLL applies next launch.
    //
    // Compiled out entirely by -DOST_ENABLE_UPDATER=OFF. That is deliberately a
    // build-time cut rather than a runtime one: a pinned or private build should
    // not be replaceable by flipping [update] in opensteamtool.toml, and with the
    // updater absent the DLL makes no update request at all.
#ifdef OST_ENABLE_UPDATER
    if (Config::GetUpdateEnabled()) {
        OSTPlatform::Thread::StartDetached([] () -> uint32_t {
            const std::string self = std::string(SteamInstallPath) + "\\OpenSteamTool.dll";
            AppUpdater::CleanupStagedBackup(self);

            const AppUpdater::CheckResult upd = AppUpdater::Check();
            if (!upd.updateAvailable) return 0;
            if (!AppUpdater::DownloadAndStage(upd, self)) return 0;

            const bool restart = OSTPlatform::Dialog::ShowConfirm(
                "BetterSteamTools Updated!",
                upd.oldVersion + " -> " + upd.newVersion +
                "\n\nRestart Steam now to apply?");
            if (restart) AppUpdater::RestartSteam();
            return 0;
        });
    }
#else
    LOG_INFO("Self-updater not compiled in (OST_ENABLE_UPDATER=OFF)");
#endif

    LOG_INFO("OpenSteamTool init complete");
    return 0;
}

// Loaded into a GAME process by runtime injection for a -netfix game (see
// Pipe/Features/Injection) or a dwmapi/xinput proxy beside the game exe. The game's
// steam_api64 loads steamclient64 in-process and GameNetworkingSockets' CheckCertAppID
// runs THERE, not in steam.exe, so the 480-cert patch must run in the game too (as
// netsock's LD_AUDIT does on Linux). Only the cert patch runs here.
static uint32_t GameNetFixThread(OSTPlatform::DynamicLibrary::ModuleHandle selfModule) {
    // pid-unique: injected from the Steam-root DLL, the module dir is Steam's own, so
    // a plain "main" would collide with the Steam client's main.log.
    Log::Init(selfModule, "game-" + std::to_string(GetCurrentProcessId()));
    {
        char exePath[MAX_PATH] = {};
        GetModuleFileNameA(nullptr, exePath, MAX_PATH);

        LOG_INFO("GameNetFixThread: loaded in game process pid={} exe=\"{}\"",
                 GetCurrentProcessId(), exePath);
    }
    LOG_INFO("GameNetFixThread: waiting for steam_api64.dll + steamclient64.dll (<=120s)");

    // steam_api64.dll maps steamclient64.dll lazily (at SteamAPI_Init), after our
    // proxy's DllMain runs. Poll until both are present, then patch before the game
    // opens any P2P connection. Require steam_api64 so we never patch a non-game
    // Steam helper that happened to load the proxy; give up quietly otherwise.
    HMODULE steamclient = nullptr;
    bool loggedApi = false;
    int i = 0;

    for (; i < 480 && !steamclient; ++i) {   // ~120s at 250ms
        if (GetModuleHandleW(L"steam_api64.dll")) {
            if (!loggedApi) {
                loggedApi = true;
                LOG_INFO("GameNetFixThread: steam_api64.dll present after {} polls (~{}ms)",
                         i, i * 250);
            }

            steamclient = GetModuleHandleW(L"steamclient64.dll");
        }
    
        if (!steamclient) Sleep(250);
    }

    if (!steamclient) {
        LOG_WARN("GameNetFixThread: steam_api64/steamclient64 not found after {} polls; "
                 "cert patch skipped (steam_api64 seen={})", i, loggedApi);
        return 0;
    }

    LOG_INFO("GameNetFixThread: steamclient64.dll base={} after {} polls (~{}ms); applying cert patch",
             static_cast<void*>(steamclient), i, i * 250);

    const bool ok = NetworkCertPatch::Apply(
        reinterpret_cast<OSTPlatform::DynamicLibrary::ModuleHandle>(steamclient));
    LOG_INFO("GameNetFixThread: cert patch {} — game-process init complete",
             ok ? "SUCCEEDED (480 cert now accepted for the real appid)"
                : "FAILED (join will still be rejected; check the lines above)");

    return 0;
}

static bool IsProcessNamed(const char* exe)
{
    char exePath[MAX_PATH];
    if (!GetModuleFileNameA(nullptr, exePath, MAX_PATH)) return false;

    const char* name = strrchr(exePath, '\\');
    name = name ? name + 1 : exePath;
    return _stricmp(name, exe) == 0;
}

// True only when the host process is steam.exe. The proxy DLLs already gate injection to
// Steam, but rundll32 loads this DLL directly to service a bst:// link — there we must NOT
// run the Steam-injection machinery (steamclient load, hooks, watchers); the TokeerUri
// export does its work standalone.
static bool IsSteamHost()
{
    return IsProcessNamed("steam.exe");
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD dwReason, PVOID pvReserved)
{
    if (dwReason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        const auto selfModule = reinterpret_cast<OSTPlatform::DynamicLibrary::ModuleHandle>(hModule);

        // Hand off all real work to a worker thread to avoid running file I/O,
        // module loading and detour transactions under the loader lock.
        if (IsSteamHost()) {
            OSTPlatform::Thread::StartDetached([selfModule] { return InitThread(selfModule); });
        } else if (!IsProcessNamed("rundll32.exe")) {
            // Dropped next to a game exe: patch the game's own steamclient64.dll.
            OSTPlatform::Thread::StartDetached([selfModule] { return GameNetFixThread(selfModule); });
        }
        // else rundll32 bst:// handler — no injection here.
    }
    else if (dwReason == DLL_PROCESS_DETACH && IsSteamHost())
    {
        ConfigFileWatcher::Stop();
        LuaFileWatcher::Stop();
        SteamUI::CoreUnhook();
        SteamClient::CoreUnhook();
        CloudRedirectHost::Shutdown();
    }

    return TRUE;
}
