#pragma once

#include "dllmain.h"

// Catch-all for lightweight info-capture int3 traps and launch-time rewrites
// that don't fit a dedicated category — currently:
//   * GetAppIDForCurrentPipe  -> detour: captures the engine pointer and, in a
//                                -netfix networking frame, reports the relay appid
//   * SpawnProcess            -> OnlineFix/-netfix detection + relay-appid rewrite
//   * GetAppDataFromAppInfo   -> captures the CAppInfoCache pointer
namespace Hooks_Misc {
    void Install();
    void Uninstall();

    // Returns the AppId for the current Steam pipe via the captured engine
    // pointer, or 0 if we haven't yet observed the host calling
    // GetAppIDForCurrentPipe.
    AppId_t GetAppIDForCurrentPipeWrap();

    // True while a -onlinefix game is the active spawn.
    bool IsOnlineFixActive();

    // The fake (relay) appid for the active -onlinefix spawn. Resolved from
    // Config::ResolveFakeAppId at SpawnProcess (default 480). Other TUs compare
    // incoming appids against this instead of the hardcoded 480.
    AppId_t OnlineFixFakeAppId();

    // Call when the game uses SteamNetworkingSockets (IPC interface 46).
    void NotifyNetworkingSocketsUsed();

    // True once P2P started — GetAppID reports 480; before, the real appid.
    bool ShouldReportOnlineFixAppId();

    // ── -netfix: run as the real appid, relay only networking ────────────────
    // For games that refuse to launch as the relay appid (Pave the Universe turns
    // Steam off unless launched as 5551820). The game keeps its real appid, but
    // networking-class IPC frames report the relay appid so lobby + P2P + cert sit
    // in the shared relay (480) pool. Mirrors SLSsteam's FakeAppIds + runIPCFrame.
    bool    IsNetFixActive();      // a -netfix game is the active spawn
    AppId_t NetFixRealAppId();     // its real appid (0 when inactive)
    AppId_t NetFixFakeAppId();     // the relay appid its networking pipe is pinned to

    // Overwrite the current Steam pipe's stored appid in CSteamEngine's pipe map.
    // Returns false if the pipe has no entry yet or the engine isn't captured.
    bool NetFixSetPipeAppId(AppId_t appId);

    // Make ResolveAppId report 'realAppId' for the rest of this thread's current
    // game-pipe frame, so BTS stays truthful while the game pipe reports the relay
    // appid to steamclient. Pair them around the frame.
    void NetFixEnterFrame(AppId_t realAppId);
    void NetFixLeaveFrame();

    // SteamNetworkingSockets stamps GetAppID's answer on its connect request, and
    // the peer rejects it unless it matches the 480 session cert ("Cert is not
    // authorized for appid X, only 480"). Hooks_IPC notifies on the game pipe's
    // first NetworkingSockets call; GetAppID reports the relay appid from then on
    // (after the game's startup appid checks).
    void NetFixNotifySocketsUsed();
    bool NetFixReportsRelayAppId();


    // Grow a CUtlBuffer to at least 'newCapacity' bytes and set m_Put = newCapacity.
    // Uses CUtlBuffer::EnsureCapacity from steamclient, resolved on first call.
    bool EnsureBufferCapacity(CUtlBuffer* pWrite, uint32 newCapacity,bool updatePut = false);

    // Resolve the real appid: if OnlineFix is active return real appid,
    // otherwise fall back to GetAppIDForCurrentPipe().
    AppId_t ResolveAppId();

    // Get localized game name via GetAppDataFromAppInfo (cached).
    std::string GetGameNameByAppID(AppId_t appId);

    // The name friends should see: the [network.game_titles] override if set,
    // else the real localized name (SLSsteam GameTitles parity).
    std::string GetDisplayName(AppId_t appId);

}
