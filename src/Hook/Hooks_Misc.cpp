#include "Hooks_Misc.h"
#include "HookMacros.h"
#include "Utils/HookSupport/VehCommon.h"
#include "Utils/Config/Config.h"
#include "Hook/Patch_NetworkCert.h"
#include "OSTPlatform/include/Memory.h"
#include "dllmain.h"

#include <cstring>

namespace {
    // ── Resolve-only functions ─────────────────────────────────────
    RESOLVE_FUNC(CUtlBufferEnsureCapacity, void*, CUtlBuffer* pCUtlBuffer, uint32 newCapacity);

    // ── VEH-captured functions (one-shot int3) ───────────────────────────────
    // On int3 hit, ctx->Rcx is stored to the named output variable.
    CAPTURE_THIS_FUNC(GetAppDataFromAppInfo,  int64,        g_pCAppInfoCache, void*, AppId_t, const char*, uint8*, int32);

    // Captured from the GetAppIDForCurrentPipe detour's first `this`.
    void* g_steamEngine = nullptr;

    // Assumes one game at a time.  Set by SpawnProcess VEH when -onlinefix
    // is detected; cleared when a non-onlinefix game launches.
    AppId_t   g_OnlineFixRealAppId;
    // The fake (relay) appid for this spawn, resolved from Config at SpawnProcess.
    // Defaults to kOnlineFixAppId (480) so non-onlinefix paths behave as before.
    AppId_t   g_OnlineFixFakeAppId = kOnlineFixAppId;
    // True once the game starts SteamNetworkingSockets P2P (see GetAppID handler).
    bool      g_NetworkingSocketsActive;
    // Set by -realappid on the same command line. Suppresses the P2P appid flip
    // for this launch only — see ShouldReportOnlineFixAppId.
    bool      g_SuppressAppIdFlip;
    std::unordered_map<AppId_t, std::string> g_GameNameCache;

    // ── -netfix state ─────────────────────────────────────────────────────────
    AppId_t   g_NetFixRealAppId;   // real appid of the -netfix game (0 = inactive)
    AppId_t   g_NetFixFakeAppId;   // relay appid its networking pipe is pinned to
    // Real appid for the game-pipe IPC frame currently on this thread (0 outside
    // one), so ResolveAppId stays truthful while the game pipe reports the relay.
    thread_local AppId_t g_NetFixFrameRealAppId = 0;
    // Set on the game pipe's first NetworkingSockets call; from then on GetAppID
    // reports the relay appid (see NetFixReportsRelayAppId).
    bool      g_NetFixSocketsActive = false;
    // Only captures the engine `this`; -netfix changes the stored map value
    // itself (NetFixSetPipeAppId) so every reader sees it, including the
    // off-IPC-thread SteamNetworkingSockets relay a getter spoof never reached.
    HOOK_FUNC(GetAppIDForCurrentPipe, AppId_t, void* pThis)
    {
        g_steamEngine = pThis;
        return oGetAppIDForCurrentPipe(pThis);
    }

    // IClientFriends::GetFriendGamePlayed fills appId at offset 0.
    struct GamePlayed_t { AppId_t appId; uint8_t pad[0x14]; };

    // Inbound mirror of the games-played rewrite: a -netfix peer broadcasts the
    // relay appid, so the game's own "friends playing" query sees the relay and
    // never matches its real appid. Rewrite the relay back to real here only —
    // the Steam UI reads friend state by another path, so it still shows the relay.
    HOOK_FUNC(GetFriendGamePlayed, uint32, void* pThis, uint64 steamId, GamePlayed_t* pGame)
    {
        uint32 ret = oGetFriendGamePlayed(pThis, steamId, pGame);

        if (g_NetFixRealAppId && g_NetFixFakeAppId && pGame
            && pGame->appId == g_NetFixFakeAppId)
            pGame->appId = g_NetFixRealAppId;
        
        return ret;
    }

    // steam-monitor doesn't publish a pattern for GetFriendGamePlayed, so resolve
    // it in-DLL. Prologue of CUserFriends::GetFriendGamePlayed (IClientFriends
    // vtable slot 23) in steamclient64.dll sha
    //   86733271337f4da121be79dbf1112373ffe1dc96484e4f5d8882f4bdafe0a8b1
    //   (Steam stable 2026-12), function RVA 0x0B01710. Verified UNIQUE.
    // The call rel32 (offset 14) and the je disp (offset 25) are wildcarded.
    // Regenerate if a Steam update moves it (Install logs a warning).
    //
    //   48 89 5C 24 08    mov  [rsp+8], rbx
    //   57                push rdi
    //   48 83 EC 20       sub  rsp, 0x20
    //   49 8B F8          mov  rdi, r8     (GamePlayed_t* out)
    //   E8 ?? ?? ?? ??    call GetFriendByID
    //   48 8B D8          mov  rbx, rax
    //   48 85 C0          test rax, rax
    //   74 ??             je
    //   83 B8 D0 00 00 00 00  cmp [rax+0xd0], 0
    constexpr uint8_t kGFGPSig[] = {
        0x48,0x89,0x5C,0x24,0x08, 0x57, 0x48,0x83,0xEC,0x20, 0x49,0x8B,0xF8,
        0xE8, 0,0,0,0,
        0x48,0x8B,0xD8, 0x48,0x85,0xC0, 0x74, 0,
        0x83,0xB8,0xD0,0x00,0x00,0x00,0x00,
    };
    constexpr uint8_t kGFGPMask[] = {
        1,1,1,1,1, 1, 1,1,1,1, 1,1,1,
        1, 0,0,0,0,
        1,1,1, 1,1,1, 1, 0,
        1,1,1,1,1,1,1,
    };

    uint8_t* FindGetFriendGamePlayed(uint8_t* base, size_t size) {
        if (!base || size < sizeof(kGFGPSig)) return nullptr;

        const size_t last = size - sizeof(kGFGPSig);

        for (size_t i = 0; i <= last; ++i) {
            bool ok = true;

            for (size_t j = 0; j < sizeof(kGFGPSig); ++j)
                if (kGFGPMask[j] && base[i + j] != kGFGPSig[j]) { ok = false; break; }
        
            if (ok) return base + i;
        }
    
        return nullptr;
    }

    // ── SpawnProcess interception ────────────────────────────────────────────
    // CUser_SpawnProcess(pCUser, pExePath, pCommandLine, pWorkingDir,
    //                    pGameID, ...)
    // arg1=pCUser, arg2=pExePath, arg3=pCommandLine, arg4=pWorkingDir
    // arg5=pGameID (CGameID*; low 24 bits = AppId)
    static void OnSpawnProcessHit(OSTPlatform::Trap::Context& ctx, const VehCommon::Int3Site& /*site*/) {
        CGameID* pGameID = VehCommon::GetArg<CGameID*>(ctx, 5);
        AppId_t appId = static_cast<AppId_t>(pGameID->AppID(true));
        const char* cmdLine = VehCommon::GetArg<const char*>(ctx, 3);

        if (cmdLine && strstr(cmdLine, "-onlinefix"))
        {
            g_OnlineFixRealAppId = appId;
            g_OnlineFixFakeAppId = Config::ResolveFakeAppId(appId);
            g_NetworkingSocketsActive = false;
            // Opt out of the P2P appid flip for this game. Launch options are
            // already per-game in Steam, so this needs no appid list of its own.
            g_SuppressAppIdFlip = strstr(cmdLine, "-realappid") != nullptr;
            g_NetFixRealAppId = 0;
            g_NetFixFakeAppId = 0;
    
            pGameID->SetAppID(g_OnlineFixFakeAppId);

            LOG_MISC_INFO("SpawnProcess: appid {} -> {}, realappid={}, cmd=\"{}\"",
                          appId, g_OnlineFixFakeAppId, g_SuppressAppIdFlip, cmdLine);
        } else if (cmdLine && strstr(cmdLine, "-netfix")) {
            // pGameID left untouched: the game launches as its real appid (Steam
            // stays on), only its networking frames get the relay appid.
            g_OnlineFixRealAppId = 0;
            g_OnlineFixFakeAppId = kOnlineFixAppId;
            g_SuppressAppIdFlip = false;
            g_NetFixRealAppId = appId;
            g_NetFixFakeAppId = Config::ResolveFakeAppId(appId);
            g_NetFixSocketsActive = false;

            // Safety net for a CheckCertAppID that runs in steam.exe outside a
            // pipe-pinned frame. Once per session; off via netfix_client_cert_patch.
            static bool s_clientCertPatched = false;
            if (Config::GetNetFixClientCertPatch() && !s_clientCertPatched && client_hModule)
                s_clientCertPatched = NetworkCertPatch::Apply(client_hModule);

            LOG_MISC_INFO("SpawnProcess: -netfix appid {} networking -> {}, cmd=\"{}\"",
                          appId, g_NetFixFakeAppId, cmdLine);
        } else {
            g_OnlineFixRealAppId = 0;
            g_OnlineFixFakeAppId = kOnlineFixAppId;
            g_SuppressAppIdFlip = false;
            g_NetFixRealAppId = 0;
            g_NetFixFakeAppId = 0;
        }
    }

    // ── SteamController_OptedInMask ──────────────────────────────────────────
    // Called by CUser_BuildSpawnEnvBlock with pGameID's appid to
    // compute EnableConfiguratorSupport and the SDL_* env vars.
    // With 480 the spawned game inherits Spacewar's Steam Input
    // opt-in and gameoverlayrenderer hijacks the XInput stream.
    HOOK_FUNC(OptedInMask, int64,void* pThis, AppId_t appId)
    {
        if (appId == g_OnlineFixFakeAppId && g_OnlineFixRealAppId) {
            LOG_MISC_INFO("OptedInMask: appid {} -> {}",appId, g_OnlineFixRealAppId);
            appId = g_OnlineFixRealAppId;
        }
        return oOptedInMask(pThis, appId);
    }

    // ── CUser_BuildSpawnEnvBlock ─────────────────────────────────────────────
    // pOverlayCGameID drives SteamOverlayGameId, which the in-game
    // overlay reads for screenshot tags, community URLs, and asset
    // selection.  pCGameID drives SteamGameId / SteamAppId; leave it
    // at 480 so the in-game ownership bypass holds.
    HOOK_FUNC(BuildSpawnEnvBlock, int64,
              void* pThis, CGameID* pCGameID, void* a3, void* env,
              CGameID* pOverlayCGameID, void* a6, int a7,
              void* a8, void* a9, unsigned int a10, char a11)
    {
        if (g_OnlineFixRealAppId && pOverlayCGameID
            && pOverlayCGameID->AppID(true) == g_OnlineFixFakeAppId)
        {
            LOG_MISC_INFO("BuildSpawnEnvBlock: SetAppID in OverlayCGameID {} -> {}",
                          pOverlayCGameID->AppID(true), g_OnlineFixRealAppId);
            pOverlayCGameID->SetAppID(g_OnlineFixRealAppId);
        }
        return oBuildSpawnEnvBlock(pThis, pCGameID, a3, env,
                                    pOverlayCGameID, a6, a7,
                                    a8, a9, a10, a11);
    }

    // CAppInfoCache::GetOrAddAppData
    // Lua-provided ids in PackageInfo::AppIdVec may actually be depot ids, which
    // in offline mode carry only placeholder appinfo. ProcessPendingLicenseUpdates
    // then stalls waiting for every entry to resolve. Mark such entries skip_flag
    // so Steam treats them like PICS unknown_appids instead of staying pending.
    // TODO: find a more robust way
    HOOK_FUNC(GetOrAddAppData,CAppData*,void* pCache, AppId_t appId,bool bCreate)
    {
        CAppData* pData = oGetOrAddAppData(pCache, appId, bCreate);
        if (LuaConfig::HasDepot(appId, false) && pData && !bCreate && pData->IsUnresolvedAppInfo()) {
            LOG_MISC_DEBUG("GetOrAddAppData: Marking appId {} as skip_flag=true to bypass license update blocking", appId);
            pData->bSkipFlag = true;
        }
        return pData;
    }
}

namespace Hooks_Misc {
    void Install() {
        RESOLVE_C(CUtlBufferEnsureCapacity);

        ARM_CAPTURE_C(GetAppDataFromAppInfo);

        ARM_INT3_C(SpawnProcess, true, &OnSpawnProcessHit, nullptr);

        HOOK_BEGIN();
        INSTALL_HOOK_C(GetAppIDForCurrentPipe);

        // Resolved by in-DLL signature, not the pattern TOML (steam-monitor
        // doesn't track it), so it never joins the missing-functions popup.
        if (auto image = OSTPlatform::Memory::GetModuleImage(client_hModule)) {
            if (uint8_t* p = FindGetFriendGamePlayed(image->base, image->size)) {
                oGetFriendGamePlayed = reinterpret_cast<GetFriendGamePlayed_t>(p);

                if (!OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetFriendGamePlayed),
                                                 reinterpret_cast<void*>(hkGetFriendGamePlayed))) {
                    // Leave no raw target behind: Uninstall's UNINSTALL_HOOK only
                    // skips a null o*, so a non-null unattached pointer would make it
                    // detach a hook that was never installed and fail the transaction.
                    oGetFriendGamePlayed = nullptr;
                    LOG_MISC_WARN("GetFriendGamePlayed: detour attach failed");
                }
            } else {
                LOG_MISC_WARN("GetFriendGamePlayed signature not found (Steam update? regenerate)");
            }
        }
        INSTALL_HOOK_C(BuildSpawnEnvBlock);
        INSTALL_HOOK_C(OptedInMask);
        // INSTALL_HOOK_C(GetOrAddAppData);
        HOOK_END();
    }

    void Uninstall() {
        UNHOOK_BEGIN();
        UNINSTALL_HOOK(GetAppIDForCurrentPipe);
        UNINSTALL_HOOK(GetFriendGamePlayed);
        UNINSTALL_HOOK(BuildSpawnEnvBlock);
        UNINSTALL_HOOK(OptedInMask);
        // UNINSTALL_HOOK(GetOrAddAppData);
        UNHOOK_END();
    }

    AppId_t GetAppIDForCurrentPipeWrap() {
        if (!g_steamEngine || !oGetAppIDForCurrentPipe) {
            LOG_MISC_WARN("GetAppIDForCurrentPipeWrap called before capture — returning 0");
            return 0;
        }
        auto appid = oGetAppIDForCurrentPipe(g_steamEngine);
        if (!appid) {
            LOG_MISC_TRACE("GetAppIDForCurrentPipeWrap: AppId=0(Not GamePipe)");
        } else {
            LOG_MISC_TRACE("GetAppIDForCurrentPipeWrap: AppId={}", appid);
        }
        return appid;
    }

    
    AppId_t ResolveAppId() {
        // -netfix pins the pipe's stored appid to the relay appid, so the
        // trampoline below would report the relay appid during a game-pipe frame;
        // the per-frame value keeps us on the real appid instead.
        if (g_NetFixFrameRealAppId) return g_NetFixFrameRealAppId;
        if (g_OnlineFixRealAppId) return g_OnlineFixRealAppId;

        return GetAppIDForCurrentPipeWrap();
    }

    bool IsOnlineFixActive() {
        return g_OnlineFixRealAppId != 0;
    }

    AppId_t OnlineFixFakeAppId() {
        return g_OnlineFixFakeAppId;
    }

    void NotifyNetworkingSocketsUsed() {
        if (g_OnlineFixRealAppId && !g_NetworkingSocketsActive) {
            g_NetworkingSocketsActive = true;
            LOG_MISC_INFO("NetworkingSockets active: GetAppID now reports {} for cert match", g_OnlineFixFakeAppId);
        }
    }

    bool ShouldReportOnlineFixAppId() {
        // The flip makes a P2P socket's appid match the 480 session cert, which
        // some titles need (#146). But once it trips, every GetAppID answer is the
        // fake appid for the rest of the process life, so a game that queries its
        // own appid later gets 480 and misbehaves (Bodycam 2406770 black-screens).
        // Different games need either behaviour and the call can't distinguish
        // them, so -realappid opts out per launch.
        if (g_SuppressAppIdFlip) return false;
        return g_OnlineFixRealAppId != 0 && g_NetworkingSocketsActive;
    }

    bool    IsNetFixActive()   { return g_NetFixRealAppId != 0; }
    AppId_t NetFixRealAppId()  { return g_NetFixRealAppId; }
    AppId_t NetFixFakeAppId()  { return g_NetFixFakeAppId; }

    void NetFixEnterFrame(AppId_t realAppId) { g_NetFixFrameRealAppId = realAppId; }
    void NetFixLeaveFrame()                  { g_NetFixFrameRealAppId = 0; }
    bool NetFixReportsRelayAppId()           { return g_NetFixRealAppId && g_NetFixSocketsActive; }

    void NetFixNotifySocketsUsed() {
        if (g_NetFixRealAppId && !g_NetFixSocketsActive) {
            g_NetFixSocketsActive = true;
            LOG_MISC_INFO("netfix: NetworkingSockets active, GetAppID now reports {}", g_NetFixFakeAppId);
        }
    }
    // CSteamEngine keeps a pipe -> appid CUtlMap; GetAppIDForCurrentPipe (RVA
    // 0x0A77F60) walks it as: key = current pipe [E+0xd8], root index [E+0x1198],
    // node array [E+0x11b0], node stride 0x18 {left +0, right +4, key +0x10,
    // appid +0x14}, -1 = no child. We update the value in place, which is what
    // SLSsteam's SetAppIdForCurrentPipe calls achieve. Re-derive the offsets from
    // that getter if a Steam update moves them.
    bool NetFixSetPipeAppId(AppId_t appId) {
        auto* e = static_cast<uint8_t*>(g_steamEngine);
        if (!e) {
            LOG_MISC_TRACE("NetFixSetPipeAppId({}): engine not captured yet", appId);
            return false;
        }

        // Offsets are hardcoded against one steamclient build; probe before
        // dereferencing so a layout shift after a Steam update fails safe.
        if (!OSTPlatform::Memory::IsReadable(e + 0xd8, sizeof(int32_t)) ||
            !OSTPlatform::Memory::IsReadable(e + 0x1198, sizeof(int32_t)) ||
            !OSTPlatform::Memory::IsReadable(e + 0x11b0, sizeof(void*))) {
            LOG_MISC_TRACE("NetFixSetPipeAppId({}): engine layout not readable (Steam update?)", appId);
            return false;
        }

        const int32_t key = *reinterpret_cast<int32_t*>(e + 0xd8);
        int32_t idx = *reinterpret_cast<int32_t*>(e + 0x1198);
        uint8_t* nodes = *reinterpret_cast<uint8_t**>(e + 0x11b0);
        LOG_MISC_TRACE("NetFixSetPipeAppId({}): engine={} key(pipe)={} rootIdx={} nodes={}",
                       appId, static_cast<void*>(e), key, idx, static_cast<void*>(nodes));
                    
        for (int depth = 0; nodes && idx != -1 && depth < 64; ++depth) {
            uint8_t* n = nodes + static_cast<size_t>(idx) * 0x18;
            if (!OSTPlatform::Memory::IsReadable(n, 0x18)) {
                LOG_MISC_TRACE("NetFixSetPipeAppId({}): node at idx {} not readable", appId, idx);
                return false;
            }

            const int32_t k = *reinterpret_cast<int32_t*>(n + 0x10);

            if (key < k)      idx = *reinterpret_cast<int32_t*>(n);
            else if (key > k) idx = *reinterpret_cast<int32_t*>(n + 4);
            else {
                const AppId_t old = *reinterpret_cast<AppId_t*>(n + 0x14);

                *reinterpret_cast<volatile AppId_t*>(n + 0x14) = appId;
            
                LOG_MISC_TRACE("NetFixSetPipeAppId: found node {} at depth {}, appid {} -> {}",
                               static_cast<void*>(n), depth, old, appId);
                return true;
            }
        }
        
        LOG_MISC_TRACE("NetFixSetPipeAppId({}): pipe key {} not found in map", appId, key);
        return false;
    }

    bool EnsureBufferCapacity(CUtlBuffer* pWrite, uint32 newCapacity,bool updatePut)
    {
        if (oCUtlBufferEnsureCapacity) {
            LOG_MISC_DEBUG("Before ensuring CUtlBuffer capacity: {}", pWrite->DebugString());
            oCUtlBufferEnsureCapacity(pWrite, newCapacity);
            LOG_MISC_DEBUG("After ensuring CUtlBuffer capacity: {}", pWrite->DebugString());
            if(updatePut) pWrite->m_Put = newCapacity;
            return true;
        }
        LOG_MISC_WARN("EnsureBufferCapacity: oCUtlBufferEnsureCapacity not resolved");
        return false;
    }

    // ── Game name ────────────────────────────────────────────────
    std::string GetGameNameByAppID(AppId_t appId)
    {
        auto it = g_GameNameCache.find(appId);
        if (it != g_GameNameCache.end()) return it->second;

        std::string name;

        if (CAPTURE_READY(GetAppDataFromAppInfo)) {
            char buf[256] = {};
            // "common/name" triggers auto-localization: the function detects
            // prefix "common" (keyType=2) + key "name", then tries
            // "name_localized/<current_lang>" before falling back to "name".
            // Returns strlen+1 on success, -1 on failure.
            int64 len = oGetAppDataFromAppInfo(g_pCAppInfoCache, appId, "common/name",
                reinterpret_cast<uint8*>(buf), sizeof(buf));
            if (len > 1)
                name.assign(buf, static_cast<size_t>(len - 1));
        }

        LOG_MISC_DEBUG("GetGameNameByAppID({}): {}", appId, name);
        g_GameNameCache[appId] = name;
        return name;
    }

    std::string GetDisplayName(AppId_t appId)
    {
        std::string title = Config::ResolveGameTitle(appId);
        if (!title.empty()) return title;
        return GetGameNameByAppID(appId);
    }

}
