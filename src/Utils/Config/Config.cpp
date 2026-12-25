#include "Config.h"
#include "Utils/Logging/Log.h"
#include "Utils/SteamMetadata/ManifestClient.h"

#include <toml++/toml.hpp>

#include <cstdlib>
#include <filesystem>
#include <mutex>

namespace Config {
namespace {

    struct Snapshot {
        std::string manifestProvider = "opensteamtool";
        ManifestTimeouts manifestTimeouts;
        LogLevel logLevel = LogLevel::Debug;
        std::string logDir;
        std::vector<std::string> luaPaths;
        std::vector<std::string> remoteUrlTemplates;
        bool statsEnableApi = true;
        bool updateEnabled = true;
        DonateSettings donate;
        std::vector<InjectDll> injectDlls;
        CloudSettings cloud;
        std::unordered_map<AppId_t, AppId_t> fakeAppIds;
        std::unordered_map<AppId_t, std::string> gameTitles;
        bool serverBrowserRelay = false;
        bool netfixAutoInject = true;
        bool netfixClientCertPatch = true;
        size_t serverBrowserAppIdOffset = 0x90;
        std::string serverBrowserRttiName = ".?AVCSteamMatchMakingServers@@";
    };

    std::mutex g_mutex;
    bool g_loadedOnce = false;

    const char* ToString(LogLevel level) {
        switch (level) {
        case LogLevel::Trace: return "trace";
        case LogLevel::Debug: return "debug";
        case LogLevel::Info:  return "info";
        case LogLevel::Warn:  return "warn";
        case LogLevel::Error: return "error";
        }
        return "???";
    }

    Snapshot MakeDefaultSnapshot(const std::string& configPath) {
        Snapshot snapshot;
        std::filesystem::path p(configPath);
        snapshot.logDir = (p.parent_path() / "opensteamtool").string();
        return snapshot;
    }

    void ApplySnapshot(const Snapshot& snapshot) {
        manifestTimeoutResolve = snapshot.manifestTimeouts.resolve;
        manifestTimeoutConnect = snapshot.manifestTimeouts.connect;
        manifestTimeoutSend    = snapshot.manifestTimeouts.send;
        manifestTimeoutRecv    = snapshot.manifestTimeouts.recv;
        logLevel               = snapshot.logLevel;
        logDir                 = snapshot.logDir;
        luaPaths               = snapshot.luaPaths;
        remoteUrlTemplates     = snapshot.remoteUrlTemplates;
        statsEnableApi         = snapshot.statsEnableApi;
        updateEnabled          = snapshot.updateEnabled;
        donate                 = snapshot.donate;
        injectDlls             = snapshot.injectDlls;
        cloudEnabled           = snapshot.cloud.enabled;
        cloudLibrary           = snapshot.cloud.library;
        fakeAppIds             = snapshot.fakeAppIds;
        gameTitles             = snapshot.gameTitles;
        serverBrowserRelay     = snapshot.serverBrowserRelay;
        netfixAutoInject       = snapshot.netfixAutoInject;
        netfixClientCertPatch  = snapshot.netfixClientCertPatch;
        serverBrowserAppIdOffset = snapshot.serverBrowserAppIdOffset;
        serverBrowserRttiName  = snapshot.serverBrowserRttiName;
    }

    void ApplyManifestProvider(const std::string& provider) {
        if (!ManifestClient::SetProvider(provider)) {
            LOG_WARN("Unknown manifest.url \"{}\", keeping default", provider);
            ManifestClient::SetProvider("opensteamtool");
        }
    }

    LoadResult ApplySnapshotLocked(const Snapshot& snapshot) {
        std::lock_guard lock(g_mutex);
        LoadResult result;
        result.luaPathsChanged = luaPaths != snapshot.luaPaths;
        ApplySnapshot(snapshot);
        g_loadedOnce = true;
        result.applied = true;
        return result;
    }

} // namespace

    LoadResult Load(const std::string& configPath) {
        Snapshot snapshot = MakeDefaultSnapshot(configPath);
        if (!std::filesystem::exists(configPath)) {
            LOG_INFO("Config file not found, using defaults");
            ApplyManifestProvider(snapshot.manifestProvider);
            LoadResult result = ApplySnapshotLocked(snapshot);
            LOG_INFO("Config loaded: manifest.url={} log.level={} lua.paths={} stats.enable_api={} remote.url_templates={}",
                     ManifestClient::ActiveProviderName(),
                     ToString(GetLogLevel()),
                     (uint32_t)GetLuaPaths().size(),
                     GetStatsEnableApi(),
                     (uint32_t)GetRemoteUrlTemplates().size());
            return result;
        }

        try {
            auto tbl = toml::parse_file(configPath);

            // [manifest]
            if (auto manifest = tbl["manifest"].as_table()) {
                if (auto val = (*manifest)["url"].value<std::string>()) {
                    snapshot.manifestProvider = *val;
                }
                if (auto val = (*manifest)["timeout_resolve_ms"].value<int64_t>())
                    snapshot.manifestTimeouts.resolve = static_cast<uint32_t>(*val);
                if (auto val = (*manifest)["timeout_connect_ms"].value<int64_t>())
                    snapshot.manifestTimeouts.connect = static_cast<uint32_t>(*val);
                if (auto val = (*manifest)["timeout_send_ms"].value<int64_t>())
                    snapshot.manifestTimeouts.send = static_cast<uint32_t>(*val);
                if (auto val = (*manifest)["timeout_recv_ms"].value<int64_t>())
                    snapshot.manifestTimeouts.recv = static_cast<uint32_t>(*val);
            }

            // [log]
            if (auto log = tbl["log"].as_table()) {
                if (auto val = (*log)["level"].value<std::string>()) {
                    if (*val == "trace")           snapshot.logLevel = LogLevel::Trace;
                    else if (*val == "debug")       snapshot.logLevel = LogLevel::Debug;
                    else if (*val == "info")        snapshot.logLevel = LogLevel::Info;
                    else if (*val == "warn")        snapshot.logLevel = LogLevel::Warn;
                    else if (*val == "error")       snapshot.logLevel = LogLevel::Error;
                }
            }

            // [lua]
            if (auto lua = tbl["lua"].as_table()) {
                if (auto arr = (*lua)["paths"].as_array()) {
                    for (auto& elem : *arr) {
                        if (auto str = elem.value<std::string>()) {
                            snapshot.luaPaths.push_back(*str);
                        }
                    }
                }
            }

            // [remote] — url_template may be a single string or an array of strings.
            if (auto remote = tbl["remote"].as_table()) {
                if (auto arr = (*remote)["url_template"].as_array()) {
                    for (auto& elem : *arr) {
                        if (auto str = elem.value<std::string>()) {
                            snapshot.remoteUrlTemplates.push_back(*str);
                        }
                    }
                } else if (auto val = (*remote)["url_template"].value<std::string>()) {
                    snapshot.remoteUrlTemplates.push_back(*val);
                }
            }

            // [stats]
            if (auto stats = tbl["stats"].as_table()) {
                if (auto val = (*stats)["enable_api"].value<bool>()) {
                    snapshot.statsEnableApi = *val;
                }
            }

            // [update]
            if (auto update = tbl["update"].as_table()) {
                if (auto val = (*update)["enabled"].value<bool>()) {
                    snapshot.updateEnabled = *val;
                }
            }

            // [donate]
            if (auto donate = tbl["donate"].as_table()) {
                if (auto v = (*donate)["enabled"].value<bool>())        snapshot.donate.enabled = *v;
                if (auto v = (*donate)["url"].value<std::string>())     snapshot.donate.url = *v;

                // Clamped rather than trusted: a mistyped 0 here would mean an
                // unthrottled loop hammering Steam as the signed-in user.
                auto readClamped = [&](const char* key, uint32_t lo, uint32_t hi, uint32_t& out) {
                    auto v = (*donate)[key].value<int64_t>();
                    if (!v) return;
                    if (*v < lo || *v > hi) {
                        LOG_WARN("[donate] {} = {} out of range [{}, {}], keeping {}",
                                 key, *v, lo, hi, out);
                        return;
                    }
                    out = static_cast<uint32_t>(*v);
                };
                readClamped("interval_secs",        30,  86400, snapshot.donate.intervalSecs);
                readClamped("max_mints_per_cycle",   1,    500, snapshot.donate.maxMintsPerCycle);
                readClamped("min_mint_interval_ms",  0,  60000, snapshot.donate.minMintIntervalMs);
                readClamped("max_mints_per_session", 0, 100000, snapshot.donate.maxMintsPerSession);
                readClamped("wanted_refresh_secs",  30,  86400, snapshot.donate.wantedRefreshSecs);
            }

            // [[inject]]
            if (auto arr = tbl["inject"].as_array()) {
                std::filesystem::path steamDir = std::filesystem::path(configPath).parent_path();
                for (auto& node : *arr) {
                    auto t = node.as_table();
                    if (!t) continue;
                    auto path = (*t)["path"].value<std::string>();
                    if (!path || path->empty()) continue;

                    // Bare names resolve next to steam.exe.
                    std::filesystem::path full = *path;
                    if (full.is_relative()) full = steamDir / full;
                    if (!std::filesystem::exists(full)) {
                        LOG_WARN("inject dll not found: {}", full.string());
                        continue;
                    }

                    InjectDll dll;
                    dll.path = full.string();
                    if (auto val = (*t)["when_cmdline"].value<std::string>()) dll.whenCmdline = *val;
                    if (auto val = (*t)["all_games"].value<bool>())           dll.allGames   = *val;
                    if (auto ids = (*t)["when_appids"].as_array())
                        for (auto& id : *ids)
                            if (auto v = id.value<int64_t>()) dll.whenAppids.insert(static_cast<AppId_t>(*v));
                    snapshot.injectDlls.push_back(std::move(dll));
                }
            }

            // [cloud]
            if (auto cloud = tbl["cloud"].as_table()) {
                if (auto val = (*cloud)["enabled"].value<bool>())
                    snapshot.cloud.enabled = *val;
                if (auto val = (*cloud)["library"].value<std::string>())
                    snapshot.cloud.library = *val;
            }

            // [network.fake_app_ids] — map of real appid (quoted-int key) to relay
            // appid; key "0" is the wildcard default. Docs in the example toml.
            if (auto network = tbl["network"].as_table()) {
                if (auto fake = (*network)["fake_app_ids"].as_table()) {
                    for (auto&& [key, node] : *fake) {
                        auto val = node.value<int64_t>();
                        if (!val || *val <= 0) continue;

                        const std::string ks(key.str());
                        char* end = nullptr;
                        const unsigned long real = std::strtoul(ks.c_str(), &end, 10);

                        if (!ks.empty() && end && *end == '\0') {
                            snapshot.fakeAppIds[static_cast<AppId_t>(real)] =
                                static_cast<AppId_t>(*val);
                        }
                    }
                }

                // [network.game_titles] — SLSsteam GameTitles parity: override the
                // name friends see for a relayed game (quoted-int appid -> title).
                if (auto titles = (*network)["game_titles"].as_table()) {
                    for (auto&& [key, node] : *titles) {
                        auto val = node.value<std::string>();
                        if (!val || val->empty()) continue;

                        const std::string ks(key.str());
                        char* end = nullptr;
                        const unsigned long real = std::strtoul(ks.c_str(), &end, 10);

                        if (!ks.empty() && end && *end == '\0')
                            snapshot.gameTitles[static_cast<AppId_t>(real)] = *val;
                    }
                }
    
                if (auto v = (*network)["server_browser_relay"].value<bool>())
                    snapshot.serverBrowserRelay = *v;
                if (auto v = (*network)["netfix_auto_inject"].value<bool>())
                    snapshot.netfixAutoInject = *v;
                if (auto v = (*network)["netfix_client_cert_patch"].value<bool>())
                    snapshot.netfixClientCertPatch = *v;
                if (auto v = (*network)["server_browser_appid_offset"].value<int64_t>())
                    if (*v >= 0) snapshot.serverBrowserAppIdOffset = static_cast<size_t>(*v);
                if (auto v = (*network)["server_browser_rtti_name"].value<std::string>())
                    if (!v->empty()) snapshot.serverBrowserRttiName = *v;
            }

            ApplyManifestProvider(snapshot.manifestProvider);
            LoadResult result = ApplySnapshotLocked(snapshot);
            LOG_INFO("Config loaded: manifest.url={} log.level={} lua.paths={} stats.enable_api={} remote.url_templates={}",
                     ManifestClient::ActiveProviderName(),
                     ToString(snapshot.logLevel),
                     (uint32_t)snapshot.luaPaths.size(),
                     snapshot.statsEnableApi,
                     (uint32_t)snapshot.remoteUrlTemplates.size());
            return result;

        } catch (const toml::parse_error& e) {
            LOG_WARN("Config parse error: {}", e.what());
        } catch (...) {
            LOG_WARN("Config load failed");
        }
        bool shouldApplyDefault = false;
        {
            std::lock_guard lock(g_mutex);
            shouldApplyDefault = !g_loadedOnce;
        }
        if (shouldApplyDefault) {
            ApplyManifestProvider(snapshot.manifestProvider);
            std::lock_guard lock(g_mutex);
            const bool luaChanged = luaPaths != snapshot.luaPaths;
            ApplySnapshot(snapshot);
            g_loadedOnce = true;
            return {true, luaChanged};
        }
        return {};
    }

    ManifestTimeouts GetManifestTimeouts() {
        std::lock_guard lock(g_mutex);
        return {
            manifestTimeoutResolve,
            manifestTimeoutConnect,
            manifestTimeoutSend,
            manifestTimeoutRecv,
        };
    }

    LogLevel GetLogLevel() {
        std::lock_guard lock(g_mutex);
        return logLevel;
    }

    std::string GetLogDir() {
        std::lock_guard lock(g_mutex);
        return logDir;
    }

    std::vector<std::string> GetLuaPaths() {
        std::lock_guard lock(g_mutex);
        return luaPaths;
    }

    std::vector<std::string> GetRemoteUrlTemplates() {
        std::lock_guard lock(g_mutex);
        return remoteUrlTemplates;
    }

    bool GetStatsEnableApi() {
        std::lock_guard lock(g_mutex);
        return statsEnableApi;
    }

    DonateSettings GetDonateSettings() {
        std::lock_guard lock(g_mutex);
        return donate;
    }

    bool GetUpdateEnabled() {
        std::lock_guard lock(g_mutex);
        return updateEnabled;
    }

    CloudSettings GetCloudSettings() {
        std::lock_guard lock(g_mutex);
        return {
            cloudEnabled,
            cloudLibrary,
        };
    }

    AppId_t ResolveFakeAppId(AppId_t realAppId) {
        std::lock_guard lock(g_mutex);

        if (auto it = fakeAppIds.find(realAppId); it != fakeAppIds.end())
            return it->second;
        if (auto it = fakeAppIds.find(0); it != fakeAppIds.end())
            return it->second;

        return 480;  // kOnlineFixAppId (Spacewar) — historical default
    }

    std::string ResolveGameTitle(AppId_t realAppId) {
        std::lock_guard lock(g_mutex);
        if (auto it = gameTitles.find(realAppId); it != gameTitles.end())
            return it->second;
        return {};
    }

    bool GetServerBrowserRelay() {
        std::lock_guard lock(g_mutex);
        return serverBrowserRelay;
    }

    bool GetNetFixAutoInject() {
        std::lock_guard lock(g_mutex);
        return netfixAutoInject;
    }

    bool GetNetFixClientCertPatch() {
        std::lock_guard lock(g_mutex);
        return netfixClientCertPatch;
    }

    size_t GetServerBrowserAppIdOffset() {
        std::lock_guard lock(g_mutex);
        return serverBrowserAppIdOffset;
    }

    std::string GetServerBrowserRttiName() {
        std::lock_guard lock(g_mutex);
        return serverBrowserRttiName;
    }

}
