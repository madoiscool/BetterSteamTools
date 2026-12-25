#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "Steam/Types.h"

namespace Config {

    enum class LogLevel { Trace, Debug, Info, Warn, Error };

    struct ManifestTimeouts {
        uint32_t resolve = 5000;
        uint32_t connect = 5000;
        uint32_t send    = 10000;
        uint32_t recv    = 10000;
    };

    // [[inject]] entry: a DLL loaded into a matching game process at the IPC handshake.
    struct InjectDll {
        std::string                 path;        // resolved absolute path
        std::string                 whenCmdline; // substring required in the game command line
        std::unordered_set<AppId_t> whenAppids;  // appids this entry applies to
        bool                        allGames = false;  // false: only Lua-unlocked games
    };

    struct CloudSettings {
        bool enabled = false;
        std::string library;
    };

    struct LoadResult {
        bool applied = false;
        bool luaPathsChanged = false;
    };

    LoadResult Load(const std::string& configPath);

    ManifestTimeouts GetManifestTimeouts();
    LogLevel GetLogLevel();
    std::string GetLogDir();
    std::vector<std::string> GetLuaPaths();
    std::vector<std::string> GetRemoteUrlTemplates();
    CloudSettings GetCloudSettings();
    bool GetStatsEnableApi();
    bool GetUpdateEnabled();

    // [network] — parity with SLSsteam's FakeAppIds. Resolve the fake (relay)
    // appid used for a -onlinefix game: an explicit real->fake mapping, else the
    // 0 (wildcard) default, else 480 (Spacewar), the historical hardcoded value.
    AppId_t ResolveFakeAppId(AppId_t realAppId);

    // [network.game_titles] — SLSsteam GameTitles parity. The name friends see for
    // a relayed game, overriding the real localized name. Empty = use the real name.
    std::string ResolveGameTitle(AppId_t realAppId);

    // [network] server_browser_relay — see the inline var. Default false.
    bool GetServerBrowserRelay();

    // [network] netfix_auto_inject — see the inline var. Default true.
    bool GetNetFixAutoInject();

    // [network] netfix_client_cert_patch — see the inline var. Default true.
    bool GetNetFixClientCertPatch();

    // [network] server_browser_appid_offset / server_browser_rtti_name — see the
    // inline vars. Only consulted when server_browser_relay is on.
    size_t GetServerBrowserAppIdOffset();
    std::string GetServerBrowserRttiName();

    // [donate] — contribute manifest request codes for depots this account owns.
    struct DonateSettings {
        bool        enabled  = true;
        std::string url;                       // base; empty = built-in default
        uint32_t    intervalSecs        = 30;
        uint32_t    maxMintsPerCycle    = 25;
        uint32_t    minMintIntervalMs   = 2000;
        uint32_t    maxMintsPerSession  = 0;     // 0 = unlimited (mint all session)
        uint32_t    wantedRefreshSecs   = 300;   // re-pull the (large) wanted list only this often; minting still runs every intervalSecs
    };
    DonateSettings GetDonateSettings();

    // [manifest] — provider selection lives in ManifestClient (table-driven).
    inline uint32_t manifestTimeoutResolve = 5000;
    inline uint32_t manifestTimeoutConnect = 5000;
    inline uint32_t manifestTimeoutSend    = 10000;
    inline uint32_t manifestTimeoutRecv    = 10000;

    // [log]
    inline LogLevel logLevel = LogLevel::Debug;

    // derived from configPath: <steam>/opensteamtool/
    inline std::string logDir;

    // [lua]
    inline std::vector<std::string> luaPaths;

    // [remote] — one or more mirror templates, tried in order. Empty = built-in defaults.
    inline std::vector<std::string> remoteUrlTemplates;

    // [stats]
    inline bool statsEnableApi = true;

    // [update] - self-update check on startup (staged for next Steam launch).
    inline bool updateEnabled = true;

    // [network] fake_app_ids — real appid -> fake (relay) appid for -onlinefix.
    // Key 0 is the wildcard default. Empty -> every -onlinefix game uses 480.
    inline std::unordered_map<AppId_t, AppId_t> fakeAppIds;

    // [network.game_titles] appid -> displayed title (SLSsteam GameTitles parity).
    inline std::unordered_map<AppId_t, std::string> gameTitles;

    // [network] server_browser_relay — route a -netfix game's internet server-list
    // query through the relay appid and restore the real appid on the results, so a
    // cracked dedicated-server browser meets peers in the relay pool (SLSsteam
    // parity). Default OFF: detours two steamclient functions by RTTI, UNTESTED.
    inline bool serverBrowserRelay = false;

    // [network] netfix_auto_inject — inject the injector into a -netfix game (vs
    // hand-placing the game-folder proxy). Default ON. See the example toml.
    inline bool netfixAutoInject = true;

    // [network] netfix_client_cert_patch — also patch CheckCertAppID in steam.exe when
    // a -netfix game launches. Default ON (safety net). Off = SLSsteam-exact: the
    // client cert is left untouched; the in-game patch still runs.
    inline bool netfixClientCertPatch = true;

    // [network] server_browser_appid_offset — gameserverdetails_t appId field offset
    // (default 0x90, SLSsteam's Linux layout, UNVERIFIED on Windows). Override if a
    // real steamclient64 shows a different offset.
    inline size_t serverBrowserAppIdOffset = 0x90;

    // [network] server_browser_rtti_name — decorated RTTI name of the matchmaking-
    // servers class whose vtable the relay hooks. Override if a Steam build differs.
    inline std::string serverBrowserRttiName = ".?AVCSteamMatchMakingServers@@";

    // [donate] - mint manifest request codes on request for depots this account
    // owns. Codes are bound to (depot, manifest) and rotate within minutes, so
    // they are minted on demand and sent straight on, never stored. The caps
    // exist because this calls Steam as the signed-in user.
    inline DonateSettings donate;

    // [[inject]] - optional DLL injection into matching game processes.
    inline std::vector<InjectDll> injectDlls;

    // [cloud] - optional Steam Cloud save redirection via CloudRedirect.
    inline bool cloudEnabled = false;
    inline std::string cloudLibrary;

}
