#include "PresenceFilter.h"

namespace FamilySharing {
namespace {
    bool Contains(const AppIds& targets, uint32_t appId) {
        // Spacewar belongs to the separate -onlinefix path.
        return appId != 0 && appId <= 0xFFFFFF && appId != 480 && targets.contains(appId);
    }
}

    AppIds SelectTargets(bool enabled, const AppIds& configured,
                         const AppIds& luaApps, const AppIds& familyApps,
                         bool allLuaApps, bool allFamilyApps) {
        if (!enabled) return {};
        AppIds candidates = configured;
        if (allLuaApps) candidates.insert(luaApps.begin(), luaApps.end());
        if (allFamilyApps) candidates.insert(familyApps.begin(), familyApps.end());
        return SelectTargets(true, candidates, [&](uint32_t id, bool) {
            return luaApps.contains(id) || familyApps.contains(id);
        });
    }

    bool FamilyAppTracker::Update(uint32_t appId, bool shared) {
        if (appId == 0 || appId > 0xFFFFFF || appId == 480) return false;
        std::lock_guard lock(mutex_);
        if (shared) return apps_.insert(appId).second;
        return apps_.erase(appId) != 0;
    }

    AppIds FamilyAppTracker::Snapshot() const {
        std::lock_guard lock(mutex_);
        return apps_;
    }

    void FamilyAppTracker::Clear() {
        std::lock_guard lock(mutex_);
        apps_.clear();
    }

    FamilyAppTracker& ObservedFamilyApps() {
        static FamilyAppTracker tracker;
        return tracker;
    }

    bool IsRunningAppsServiceMessage(uint32_t messageType, const CMsgProtoBufHeader& header) {
        // Steam sends unsolicited UM notifications as ServiceMethod (146).
        // Keep 147 for compatibility with the previous response dispatch.
        return (messageType == 146 || messageType == 147) && header.has_target_job_name() &&
            header.target_job_name() == "FamilyGroupsClient.NotifyRunningApps#1";
    }

    bool FilterGamesPlayed(CMsgClientGamesPlayed& message, const AppIds& targets) {
        bool changed = false;
        for (int i = message.games_played_size() - 1; i >= 0; --i) {
            const auto& game = message.games_played(i);
            // CGameID: AppID 24 bits, type 8 bits, mod/shortcut ID 32 bits.
            // Only a plain Steam AppID is eligible. A shortcut's low bits
            // must never make an unrelated non-Steam game match this list.
            const uint64_t id = game.game_id();
            if (game.has_game_id() && (id >> 24) == 0 &&
                Contains(targets, static_cast<uint32_t>(id))) {
                message.mutable_games_played()->DeleteSubrange(i, 1);
                changed = true;
            }
        }
        // Keep the message even when the list becomes empty. Sending an empty
        // list clears the CM's previous running-game state; dropping it doesn't.
        return changed;
    }

    bool FilterRunningApps(CFamilyGroupsClient_NotifyRunningApps_Notification& message,
                           const AppIds& targets) {
        bool changed = false;
        for (auto& app : *message.mutable_running_apps()) {
            if (!Contains(targets, app.appid())) continue;
            if (app.is_locked() || app.playing_members_size() != 0) {
                app.set_is_locked(false);
                app.clear_playing_members();
                changed = true;
            }
        }
        return changed;
    }

    bool FilterStopPlaying(CMsgClientSharedLibraryStopPlaying& message, const AppIds& targets) {
        bool changed = false;
        for (int i = message.stop_apps_size() - 1; i >= 0; --i) {
            if (Contains(targets, message.stop_apps(i).app_id())) {
                message.mutable_stop_apps()->DeleteSubrange(i, 1);
                changed = true;
            }
        }
        // An empty list received from Steam may have global semantics. Only
        // clear the timer when every explicitly listed entry was ours.
        if (changed && message.stop_apps_size() == 0)
            message.clear_seconds_left();
        return changed;
    }

    bool ShouldSuppressRichPresence(const CMsgProtoBufHeader& header, const AppIds& targets) {
        // Do not guess from the topmost local game: several games may be
        // running, and an unrouted upload could belong to an unrelated one.
        return header.has_routing_appid() && Contains(targets, header.routing_appid());
    }
}
