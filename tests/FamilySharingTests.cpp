#include "Utils/FamilySharing/PresenceFilter.h"

#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#define CHECK(condition) do { if (!(condition)) throw std::runtime_error( \
    std::string(__FILE__) + ":" + std::to_string(__LINE__) + ": " #condition); } while (false)

namespace {
    using namespace FamilySharing;
    constexpr uint32_t target = 12345;
    constexpr uint32_t other = 67890;

    CMsgClientGamesPlayed Games(std::initializer_list<uint64_t> ids) {
        CMsgClientGamesPlayed message;
        for (auto id : ids) message.add_games_played()->set_game_id(id);
        return message;
    }

    void Disabled() {
        auto games = Games({target, other});
        const auto original = games.SerializeAsString();
        CHECK(!FilterGamesPlayed(games, {}));
        CHECK(games.SerializeAsString() == original);

        CFamilyGroupsClient_NotifyRunningApps_Notification locks;
        auto* app = locks.add_running_apps();
        app->set_appid(target);
        app->set_is_locked(true);
        const auto locked = locks.SerializeAsString();
        CHECK(!FilterRunningApps(locks, {}));
        CHECK(locks.SerializeAsString() == locked);

        CMsgClientSharedLibraryStopPlaying stop;
        stop.set_seconds_left(180);
        stop.add_stop_apps()->set_app_id(target);
        const auto stopping = stop.SerializeAsString();
        CHECK(!FilterStopPlaying(stop, {}));
        CHECK(stop.SerializeAsString() == stopping);
    }

    void TargetSelection() {
        int calls = 0;
        const AppIds configured{0, 480, 0x1000000, target, other, 730};
        auto eligible = [&](uint32_t id, bool excludeOwned) {
            ++calls;
            CHECK(!excludeOwned);
            // These AppIDs have no loaded Lua depot.
            return id != other && id != 730;
        };
        CHECK(SelectTargets(false, configured, eligible).empty());
        CHECK(calls == 0);
        const auto selected = SelectTargets(true, configured, eligible);
        CHECK(calls == 3);
        CHECK(selected == AppIds{target});
        CHECK(SelectTargets(true, {}, eligible).empty());
    }

    void OwnershipHintMustNotDisableExplicitTarget() {
        AppIds luaApps{target, other};
        AppIds locallyOwned;
        auto hasDepot = [&](uint32_t id, bool excludeOwned) {
            return luaApps.contains(id) && (!excludeOwned || !locallyOwned.contains(id));
        };
        const AppIds configured{target, 730}; // 730 has no Lua; other is not opted in.
        const auto before = SelectTargets(true, configured, hasDepot);
        CHECK(before == AppIds{target});
        // Regression: the live package-count heuristic marked the target owned
        // after startup, silently removing it from the experiment2 filter.
        locallyOwned.insert(target);
        CHECK(!hasDepot(target, true));
        const auto after = SelectTargets(true, configured, hasDepot);
        CHECK(after == before);
        auto message = Games({target, other, 730});
        CHECK(FilterGamesPlayed(message, after));
        CHECK(message.games_played_size() == 2);
        CHECK(message.games_played(0).game_id() == other);
        CHECK(message.games_played(1).game_id() == 730);
        luaApps.erase(target);
        CHECK(SelectTargets(true, configured, hasDepot).empty());
    }

    void MixedGames() {
        auto message = Games({target, other, target, 730});
        auto* keep = message.mutable_games_played(1);
        keep->set_owner_id(77);
        keep->set_token("opaque-token");
        keep->set_game_data_blob("opaque-blob");
        keep->add_process_id_list()->set_process_id(123);
        const auto untouched = keep->SerializeAsString();
        message.set_client_os_type(20);
        CHECK(FilterGamesPlayed(message, {target}));
        CHECK(message.games_played_size() == 2);
        CHECK(message.games_played(0).SerializeAsString() == untouched);
        CHECK(message.games_played(1).game_id() == 730);
        CHECK(message.client_os_type() == 20);
    }

    void DynamicScopeSelection() {
        const AppIds lua{target, other, 0, 480, 0x1000000};
        const AppIds family{730, 440, other};
        const AppIds configured{target, 999};
        CHECK(SelectTargets(false, configured, lua, family, true, true).empty());
        CHECK(SelectTargets(true, configured, lua, family, false, false) == AppIds{target});
        CHECK((SelectTargets(true, configured, lua, family, true, false) == AppIds{target, other}));
        CHECK((SelectTargets(true, configured, lua, family, false, true) == AppIds{target, other, 730, 440}));
        CHECK((SelectTargets(true, {}, lua, family, true, true) == AppIds{target, other, 730, 440}));
        CHECK(SelectTargets(true, {730}, {}, family, false, false) == AppIds{730});
    }

    void DynamicLuaReload() {
        AppIds lua{target};
        CHECK(SelectTargets(true, {}, lua, {}, true, false) == AppIds{target});
        lua.insert(other);
        CHECK((SelectTargets(true, {}, lua, {}, true, false) == AppIds{target, other}));
        lua.erase(target);
        auto message = Games({target, other});
        CHECK(FilterGamesPlayed(message, SelectTargets(true, {}, lua, {}, true, false)));
        CHECK(message.games_played_size() == 1 && message.games_played(0).game_id() == target);
    }

    void NativeFamilyWithoutLua() {
        FamilyAppTracker tracker;
        CHECK(SelectTargets(true, {}, {}, tracker.Snapshot(), false, true).empty());
        CHECK(tracker.Update(target, true));
        auto selected = SelectTargets(true, {}, {}, tracker.Snapshot(), false, true);
        CHECK(selected == AppIds{target});
        auto games = Games({target, other});
        CHECK(FilterGamesPlayed(games, selected));
        CHECK(games.games_played_size() == 1 && games.games_played(0).game_id() == other);
        CFamilyGroupsClient_NotifyRunningApps_Notification locks;
        for (auto id : {target, other}) {
            auto* app = locks.add_running_apps();
            app->set_appid(id);
            app->set_is_locked(true);
        }
        CHECK(FilterRunningApps(locks, selected));
        CHECK(!locks.running_apps(0).is_locked() && locks.running_apps(1).is_locked());
        CHECK(tracker.Update(target, false)); // Native ownership no longer reports a loan.
        selected = SelectTargets(true, {}, {}, tracker.Snapshot(), false, true);
        CHECK(selected.empty());
        games = Games({target, other});
        CHECK(!FilterGamesPlayed(games, selected));
    }

    void TrackerBoundsAndReset() {
        FamilyAppTracker tracker;
        for (auto id : {0u, 480u, 0x1000000u}) CHECK(!tracker.Update(id, true));
        CHECK(tracker.Snapshot().empty());
        CHECK(tracker.Update(target, true));
        CHECK(!tracker.Update(target, true));
        auto copy = tracker.Snapshot();
        copy.insert(other);
        CHECK(tracker.Snapshot() == AppIds{target});
        tracker.Clear(); // Logoff/session boundary.
        CHECK(tracker.Snapshot().empty());
        CHECK(!tracker.Update(target, false));
        CHECK(tracker.Update(0xFFFFFF, true));
    }

    void EmptyListMustBeSent() {
        auto message = Games({target, target});
        CHECK(FilterGamesPlayed(message, {target}));
        CHECK(message.games_played_size() == 0);
        CHECK(message.ByteSizeLong() == 0);
        char output = 0;
        CHECK(message.SerializeToArray(&output, 0));
        CMsgClientGamesPlayed decoded;
        CHECK(decoded.ParseFromArray(&output, 0));
        CHECK(decoded.games_played_size() == 0);
    }

    void NonSteamAndOnlineFix() {
        const uint64_t shortcut = (uint64_t{0x80000001} << 32) | (uint64_t{2} << 24) | target;
        const uint64_t mod = (uint64_t{99} << 32) | (uint64_t{1} << 24) | target;
        auto message = Games({shortcut, mod, uint64_t{3} << 24 | target, 480, 0, target});
        CHECK(FilterGamesPlayed(message, {target, 480, 0}));
        CHECK(message.games_played_size() == 5);
        CHECK(message.games_played(0).game_id() == shortcut);
        CHECK(message.games_played(1).game_id() == mod);
        CHECK(message.games_played(3).game_id() == 480);
    }

    void UnknownFieldsSurvive() {
        auto message = Games({target, other});
        const std::string unknown("\xA0\x06\x7B", 3); // field 100, varint 123
        CHECK(message.ParseFromString(message.SerializeAsString() + unknown));
        CHECK(FilterGamesPlayed(message, {target}));
        const auto encoded = message.SerializeAsString();
        CHECK(encoded.ends_with(unknown));
        CMsgClientGamesPlayed decoded;
        CHECK(decoded.ParseFromString(encoded));
        CHECK(decoded.games_played_size() == 1);
        CHECK(decoded.games_played(0).game_id() == other);
    }

    void ScopedLocks() {
        CFamilyGroupsClient_NotifyRunningApps_Notification message;
        message.set_family_groupid(42);
        for (auto id : {target, other}) {
            auto* app = message.add_running_apps();
            app->set_appid(id);
            app->set_is_locked(true);
            auto* member = app->add_playing_members();
            member->set_member_steamid(111);
            member->set_owner_steamid(222);
        }
        const auto untouched = message.running_apps(1).SerializeAsString();
        CHECK(FilterRunningApps(message, {target}));
        CHECK(message.family_groupid() == 42);
        CHECK(message.running_apps_size() == 2);
        CHECK(message.running_apps(0).has_is_locked());
        CHECK(!message.running_apps(0).is_locked());
        CHECK(message.running_apps(0).playing_members_size() == 0);
        CHECK(message.running_apps(1).SerializeAsString() == untouched);
        CHECK(!FilterRunningApps(message, {target}));
    }

    void ScopedStop() {
        CMsgClientSharedLibraryStopPlaying message;
        message.set_seconds_left(180);
        message.add_stop_apps()->set_app_id(target);
        auto* keep = message.add_stop_apps();
        keep->set_app_id(other);
        keep->set_owner_id(77);
        const auto untouched = keep->SerializeAsString();
        CHECK(FilterStopPlaying(message, {target}));
        CHECK(message.seconds_left() == 180);
        CHECK(message.stop_apps_size() == 1);
        CHECK(message.stop_apps(0).SerializeAsString() == untouched);
        CHECK(!FilterStopPlaying(message, {target}));
    }

    void AllSelectedStop() {
        CMsgClientSharedLibraryStopPlaying message;
        message.set_seconds_left(180);
        message.add_stop_apps()->set_app_id(target);
        CHECK(FilterStopPlaying(message, {target}));
        CHECK(message.stop_apps_size() == 0);
        CHECK(!message.has_seconds_left());
        CHECK(message.SerializeAsString().empty());
    }

    void GlobalStopPreserved() {
        CMsgClientSharedLibraryStopPlaying message;
        message.set_seconds_left(180);
        const auto untouched = message.SerializeAsString();
        CHECK(!FilterStopPlaying(message, {target}));
        CHECK(message.SerializeAsString() == untouched);
    }

    void MissingIdsPreserved() {
        auto message = Games({other});
        message.add_games_played()->set_game_extra_info("non-Steam");
        const auto untouched = message.SerializeAsString();
        CHECK(!FilterGamesPlayed(message, {0}));
        CHECK(message.SerializeAsString() == untouched);
        CMsgClientSharedLibraryStopPlaying stop;
        stop.add_stop_apps()->set_owner_id(99);
        CHECK(!FilterStopPlaying(stop, {0}));
        CHECK(stop.stop_apps_size() == 1);
    }

    void RoutedRichPresenceOnly() {
        CMsgProtoBufHeader header;
        CHECK(!ShouldSuppressRichPresence(header, {target}));
        header.set_routing_appid(other);
        CHECK(!ShouldSuppressRichPresence(header, {target}));
        header.set_routing_appid(target);
        CHECK(ShouldSuppressRichPresence(header, {target}));
        CHECK(!ShouldSuppressRichPresence(header, {}));
        header.set_routing_appid(480);
        CHECK(!ShouldSuppressRichPresence(header, {480}));
    }

    void ServiceNotificationEnvelope() {
        CMsgProtoBufHeader header;
        header.set_target_job_name("FamilyGroupsClient.NotifyRunningApps#1");
        CHECK(IsRunningAppsServiceMessage(146, header));
        CHECK(IsRunningAppsServiceMessage(147, header));
        CHECK(!IsRunningAppsServiceMessage(151, header));
        CHECK(!IsRunningAppsServiceMessage(766, header));
        CMsgProtoBufHeader parsed;
        CHECK(parsed.ParseFromString(header.SerializeAsString()));
        CFamilyGroupsClient_NotifyRunningApps_Notification message;
        auto* app = message.add_running_apps();
        app->set_appid(target);
        app->set_is_locked(true);
        app->add_playing_members()->set_member_steamid(123);
        // Regression: the old 147-only dispatch skipped this exact 146 path.
        CHECK(IsRunningAppsServiceMessage(146, parsed) && FilterRunningApps(message, {target}));
        CHECK(!message.running_apps(0).is_locked());
        CHECK(message.running_apps(0).playing_members_size() == 0);
        header.set_target_job_name("Player.GetUserStats#1");
        CHECK(!IsRunningAppsServiceMessage(146, header));
        CHECK(!IsRunningAppsServiceMessage(147, header));
        header.set_target_job_name("FamilyGroupsClient.NotifyRunningApps#2");
        CHECK(!IsRunningAppsServiceMessage(146, header));
        header.clear_target_job_name();
        CHECK(!IsRunningAppsServiceMessage(146, header));
    }

    void BoundaryAndIdempotence() {
        auto message = Games({0xFFFFFF, 0x1000000, target, other});
        CHECK(FilterGamesPlayed(message, {0xFFFFFF, 0x1000000, target}));
        CHECK(message.games_played_size() == 2);
        CHECK(message.games_played(0).game_id() == 0x1000000);
        const auto filtered = message.SerializeAsString();
        CHECK(!FilterGamesPlayed(message, {0xFFFFFF, 0x1000000, target}));
        CHECK(message.SerializeAsString() == filtered);
    }
}

int main() {
    const std::vector<std::pair<const char*, void(*)()>> tests = {
        {"disabled preserves packet bytes", Disabled},
        {"selection requires enable, explicit list and Lua eligibility", TargetSelection},
        {"local ownership hints cannot disable an explicit Lua target", OwnershipHintMustNotDisableExplicitTarget},
        {"automatic scopes preserve opt-in boundaries and exclude unknown IDs", DynamicScopeSelection},
        {"automatic Lua scope follows additions and removals", DynamicLuaReload},
        {"native family loans work without Lua and revoke dynamically", NativeFamilyWithoutLua},
        {"family tracker rejects reserved IDs and resets at logoff", TrackerBoundsAndReset},
        {"mixed games preserve unrelated metadata and order", MixedGames},
        {"all-selected list remains a sendable empty message", EmptyListMustBeSent},
        {"non-Steam IDs and onlinefix stay untouched", NonSteamAndOnlineFix},
        {"unknown protobuf fields survive", UnknownFieldsSurvive},
        {"only selected app locks change", ScopedLocks},
        {"unrelated stop instructions and timer survive", ScopedStop},
        {"all-selected stop removes its timer", AllSelectedStop},
        {"unscoped global stop stays untouched", GlobalStopPreserved},
        {"missing app IDs stay untouched", MissingIdsPreserved},
        {"RP suppression requires an explicit route", RoutedRichPresenceOnly},
        {"146 family notifications are filtered; unrelated services pass through", ServiceNotificationEnvelope},
        {"24-bit CGameID boundary and idempotence", BoundaryAndIdempotence},
    };
    int failed = 0;
    for (const auto& [name, run] : tests) {
        try { run(); std::cout << "PASS: " << name << '\n'; }
        catch (const std::exception& error) {
            ++failed;
            std::cerr << "FAIL: " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << tests.size() - failed << '/' << tests.size() << " passed\n";
    return failed ? 1 : 0;
}
