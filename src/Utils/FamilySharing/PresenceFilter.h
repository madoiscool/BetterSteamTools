#pragma once

#include "steam_messages.pb.h"

#include <cstdint>
#include <mutex>
#include <unordered_set>

namespace FamilySharing {
    using AppIds = std::unordered_set<uint32_t>;

    template<class HasLuaDepot>
    AppIds SelectTargets(bool enabled, const AppIds& configured, HasLuaDepot hasLuaDepot) {
        AppIds result;
        if (!enabled) return result;
        for (uint32_t id : configured) {
            // The explicit allowlist controls this experiment. MarkOwned uses
            // a package-count heuristic which can also match injected/family
            // packages, so it must not silently disable a configured target.
            if (id > 0 && id <= 0xFFFFFF && id != 480 && hasLuaDepot(id, false))
                result.insert(id);
        }
        return result;
    }

    AppIds SelectTargets(bool enabled, const AppIds& configured,
                         const AppIds& luaApps, const AppIds& familyApps,
                         bool allLuaApps, bool allFamilyApps);

    // Ownership is observed before the Lua hook modifies its result. The
    // ownership and network hooks can run on different Steam threads.
    class FamilyAppTracker {
    public:
        bool Update(uint32_t appId, bool shared);
        AppIds Snapshot() const;
        void Clear();
    private:
        mutable std::mutex mutex_;
        AppIds apps_;
    };

    FamilyAppTracker& ObservedFamilyApps();

    // Packet-only experiment. These helpers neither grant server licenses nor
    // modify the game's local AppID, tickets, or the CM connection lifecycle.
    bool IsRunningAppsServiceMessage(uint32_t messageType, const CMsgProtoBufHeader& header);
    bool FilterGamesPlayed(CMsgClientGamesPlayed& message, const AppIds& targets);
    bool FilterRunningApps(CFamilyGroupsClient_NotifyRunningApps_Notification& message,
                           const AppIds& targets);
    bool FilterStopPlaying(CMsgClientSharedLibraryStopPlaying& message, const AppIds& targets);
    bool ShouldSuppressRichPresence(const CMsgProtoBufHeader& header, const AppIds& targets);
}
