#include "Utils/Config/Config.h"
#include "Utils/SteamMetadata/ManifestClient.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

// Config parsing needs a provider name, not a network client. No Steam or
// manifest endpoint is contacted by this test executable.
namespace ManifestClient {
    bool SetProvider(std::string_view) { return true; }
    const char* ActiveProviderName() { return "test"; }
}

#define CHECK(condition) do { if (!(condition)) throw std::runtime_error( \
    std::string(__FILE__) + ":" + std::to_string(__LINE__) + ": " #condition); } while (false)

int main() {
    namespace fs = std::filesystem;
    const auto scratch = fs::current_path() / ("family_config_test_" + std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    if (!fs::create_directory(scratch)) return 1;
    const auto path = scratch / "opensteamtool.toml";
    auto load = [&](const char* contents) {
        std::ofstream out(path);
        out << contents;
        out.close();
        return Config::Load(path.string());
    };
    int exitCode = 0;
    try {
        CHECK(!Config::GetFamilySharingSettings().experimentalPresenceFilter);
        CHECK(!Config::GetFamilySharingSettings().allLuaApps);
        CHECK(!Config::GetFamilySharingSettings().allFamilyApps);
        CHECK(Config::Load(path.string()).applied);
        CHECK(Config::GetFamilySharingSettings().appIds.empty());
        std::cout << "PASS: missing config defaults off\n";

        CHECK(load("[family_sharing]\nexperimental_presence_filter = true\n"
                   "appids = [12345, 67890, 12345]\n").applied);
        auto settings = Config::GetFamilySharingSettings();
        CHECK(settings.experimentalPresenceFilter);
        CHECK(settings.appIds.size() == 2);
        CHECK(settings.appIds.contains(12345) && settings.appIds.contains(67890));
        std::cout << "PASS: explicit enable and deduplicated AppIDs\n";

        CHECK(load("[family_sharing]\nexperimental_presence_filter = true\n"
                   "appids = [0, -1, 480, 16777216, 9223372036854775807, \"12345\", "
                   "12345.0, true, 16777215, 42]\n").applied);
        settings = Config::GetFamilySharingSettings();
        CHECK(settings.appIds.size() == 2);
        CHECK(settings.appIds.contains(16777215) && settings.appIds.contains(42));
        std::cout << "PASS: malformed, reserved and out-of-range IDs excluded\n";

        CHECK(!load("[family_sharing\n").applied);
        CHECK(Config::GetFamilySharingSettings().appIds == settings.appIds);
        CHECK(Config::GetFamilySharingSettings().experimentalPresenceFilter);
        std::cout << "PASS: malformed reload keeps last valid settings\n";

        CHECK(load("[family_sharing]\nexperimental_presence_filter = true\n").applied);
        CHECK(Config::GetFamilySharingSettings().appIds.empty());
        std::cout << "PASS: missing list selects nothing\n";

        CHECK(load("[family_sharing]\nexperimental_presence_filter = \"true\"\n"
                   "appids = [12345]\n").applied);
        CHECK(!Config::GetFamilySharingSettings().experimentalPresenceFilter);
        std::cout << "PASS: non-boolean enable value stays disabled\n";

        CHECK(load("[family_sharing]\nexperimental_presence_filter = true\n"
                   "all_lua_apps = true\nall_family_apps = true\n").applied);
        settings = Config::GetFamilySharingSettings();
        CHECK(settings.experimentalPresenceFilter && settings.allLuaApps && settings.allFamilyApps);
        CHECK(settings.appIds.empty());
        std::cout << "PASS: automatic scopes work without an AppID list\n";

        CHECK(!load("[family_sharing\n").applied);
        CHECK(Config::GetFamilySharingSettings().allLuaApps && Config::GetFamilySharingSettings().allFamilyApps);
        std::cout << "PASS: malformed reload preserves automatic scopes\n";

        CHECK(load("[family_sharing]\nexperimental_presence_filter = true\n"
                   "all_lua_apps = \"true\"\nall_family_apps = 1\n").applied);
        settings = Config::GetFamilySharingSettings();
        CHECK(!settings.allLuaApps && !settings.allFamilyApps);
        std::cout << "PASS: automatic scope flags require booleans\n";

        CHECK(load("[log]\nlevel = \"info\"\n").applied);
        settings = Config::GetFamilySharingSettings();
        CHECK(!settings.experimentalPresenceFilter && !settings.allLuaApps && !settings.allFamilyApps && settings.appIds.empty());
        std::cout << "PASS: removing section resets the experiment\n";
        std::cout << "10/10 config scenarios passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        exitCode = 1;
    }
    fs::remove(path);
    fs::remove(scratch);
    return exitCode;
}
