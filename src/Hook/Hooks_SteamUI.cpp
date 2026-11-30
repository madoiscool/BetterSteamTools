#include "Hooks_SteamUI.h"
#include "HookManager.h"
#include "HookMacros.h"
#include "dllmain.h"
#include "steam_messages.pb.h"
#include "Utils/HookSupport/VehCommon.h"
#include <chrono>
#include <mutex>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace
{
    RESOLVE_FUNC(RepeatedFieldUint32_Add, void, void* field, const uint32* value);

    CAPTURE_THIS_FUNC(GetAppByID, CSteamApp*, g_pController,void* pThis, AppId_t appId, bool bCreate);
    CAPTURE_THIS_FUNC(MarkAppChange,void*,g_pAppChangeSource,void* pThis,AppId_t appId, EAppChangeFlags changeFlags);

    // Apps currently downloading/updating (AppStateFlags UpdateRunning/Started).
    // Maintained here on the UI thread; read from other threads under the lock.
    std::mutex g_activeDlMutex;
    std::unordered_set<AppId_t> g_activeDl;

    HOOK_FUNC(FillInAppOverview, void *, void *pThis, void *pAppOverview, CSteamApp *pApp)
    {
        if (pApp)
        {
            // Track whether this app is actively downloading, so the manifest
            // path can tell a real user download from a background scheduled
            // update. UpdateRunning|UpdateStarted = a download is actually going.
            const bool active = (pApp->AppStateFlags &
                (k_EAppStateUpdateRunning | k_EAppStateUpdateStarted)) != 0;
            {
                std::lock_guard<std::mutex> lock(g_activeDlMutex);
                if (active) g_activeDl.insert(pApp->nAppID);
                else        g_activeDl.erase(pApp->nAppID);
            }

            if (LuaConfig::HasDepot(pApp->nAppID, false))
            {
                uint32_t t = LuaConfig::GetPurchaseTime(pApp->nAppID);
                if (t)
                {
                    pApp->PurchasedTime = t;
                    LOG_STEAMUI_TRACE("FillInAppOverview: set PurchasedTime={} for appId={}",
                                      pApp->PurchasedTime, pApp->nAppID);
                }
            }
        }
        return oFillInAppOverview(pThis, pAppOverview, pApp);
    }

    // Apps to drop from the library: queued off-thread, marked on the UI thread.
    std::mutex g_removalMutex;
    std::vector<AppId_t> g_pendingRemovals;
    std::unordered_set<AppId_t> g_removedAppIds;

    // ── Depot-config re-eval (instant-complete self-heal) ──────────────────────
    // When BuildDepotDependency hands Steam an unusable config (empty or all
    // zero-gid), its guard fails the call and queues the app here. On the UI
    // thread we fire MarkAppChange(AppInfoOrConfig) so Steam rebuilds the config
    // once appinfo has settled — automating the manual "retry download" that
    // fixes it. Throttled + capped so a persistently-unbuildable app (manifest
    // genuinely missing) can't spin forever; it then just stays uninstalled, the
    // same as today's fallback.
    std::mutex                        g_reevalMutex;
    std::set<AppId_t>                 g_pendingReeval;
    std::unordered_map<AppId_t, int>  g_reevalAttempts;
    std::chrono::steady_clock::time_point g_lastReeval{};
    constexpr int  kMaxReeval      = 8;
    constexpr auto kReevalInterval = std::chrono::seconds(3);

    // A full rebuild never lists removed_appid for apps still in the map
    // so re-assert our set after the snapshot is built.
    HOOK_FUNC(BuildCompleteAppOverviewChange, void, void *pController,
              CAppOverview_Change *pChange, void *optionalCallbackSlot)
    {
        oBuildCompleteAppOverviewChange(pController, pChange, optionalCallbackSlot);
        std::lock_guard<std::mutex> lock(g_removalMutex);
        if (pChange && !g_removedAppIds.empty() && oRepeatedFieldUint32_Add)
        {
            auto* field = pChange->mutable_removed_appid();
            for (AppId_t appId : g_removedAppIds){
                oRepeatedFieldUint32_Add(field, &appId);
            }
            LOG_STEAMUI_DEBUG("BuildCompleteAppOverviewChange: appended {} removed_appid entries",
                              g_removedAppIds.size());
        }
    }


    // Clearing ownership makes ShouldShowAppInLibrary() false (delta drops it,
    // the full snapshot skips it); MarkAppChange triggers the flush.
    HOOK_FUNC(CSteamUIAppControllerRunFrame, void *, void *pController)
    {
        if (CAPTURE_READY(GetAppByID) && CAPTURE_READY(MarkAppChange))
        {
            std::vector<AppId_t> draining;
            {
                std::lock_guard<std::mutex> lock(g_removalMutex);
                draining.swap(g_pendingRemovals);
            }
            for (AppId_t appId : draining)
            {
                if (LuaConfig::IsOwned(appId))
                {
                    LOG_STEAMUI_DEBUG("RunFrame: appId {} is owned again, skipping removal", appId);
                    continue;
                }
                if (CSteamApp *pApp = oGetAppByID(g_pController, appId, false))
                {
                    // Only remove from the library if it's not already uninstalled
                    pApp->OwnershipFlags = k_EAppOwnershipFlags_None;
                    if(pApp->AppStateFlags == k_EAppStateUninstalled){
                        std::lock_guard<std::mutex> lock(g_removalMutex);
                        g_removedAppIds.insert(appId);
                    }
                }
                
                oMarkAppChange(g_pAppChangeSource, appId, EAppChangeFlags::AppInfoOrConfig);
            }

            // Self-heal: re-eval apps whose depot config came back unusable.
            // Throttled so each MarkAppChange has a few seconds to let appinfo
            // settle before the guard can re-queue the app.
            const auto now = std::chrono::steady_clock::now();
            if (now - g_lastReeval >= kReevalInterval)
            {
                std::vector<AppId_t> reeval;
                {
                    std::lock_guard<std::mutex> lock(g_reevalMutex);
                    for (AppId_t appId : g_pendingReeval)
                        if (g_reevalAttempts[appId] < kMaxReeval)
                            reeval.push_back(appId);
                    // Clear the queue; a still-bad app is re-queued by the guard,
                    // a capped-out one is intentionally dropped.
                    g_pendingReeval.clear();
                }
                for (AppId_t appId : reeval)
                {
                    int n;
                    {
                        std::lock_guard<std::mutex> lock(g_reevalMutex);
                        n = ++g_reevalAttempts[appId];
                    }
                    oMarkAppChange(g_pAppChangeSource, appId, EAppChangeFlags::AppInfoOrConfig);
                    LOG_STEAMUI_DEBUG("[reeval] MarkAppChange app {} (attempt {}/{})",
                                      appId, n, kMaxReeval);
                }
                if (!reeval.empty()) g_lastReeval = now;
            }
        }
        return oCSteamUIAppControllerRunFrame(pController);
    }
}

namespace Hooks_SteamUI
{
    void Install()
    {
        ARM_CAPTURE_U(GetAppByID);
        ARM_CAPTURE_U(MarkAppChange);

        RESOLVE_U(RepeatedFieldUint32_Add);

        HOOK_BEGIN();
        INSTALL_HOOK_U(FillInAppOverview);
        INSTALL_HOOK_U(BuildCompleteAppOverviewChange);
        INSTALL_HOOK_U(CSteamUIAppControllerRunFrame);
        HOOK_END();
    }

    void Uninstall()
    {
        UNHOOK_BEGIN();
        UNINSTALL_HOOK(FillInAppOverview);
        UNINSTALL_HOOK(BuildCompleteAppOverviewChange);
        UNINSTALL_HOOK(CSteamUIAppControllerRunFrame);
        UNHOOK_END();
    }

    void QueueRemoval(AppId_t appId)
    {
        std::lock_guard<std::mutex> lock(g_removalMutex);
        g_pendingRemovals.push_back(appId);
    }

    void CancelRemoval(AppId_t appId)
    {
        std::lock_guard<std::mutex> lock(g_removalMutex);
        std::erase(g_pendingRemovals, appId);
        g_removedAppIds.erase(appId);
    }

    void QueueReeval(AppId_t appId)
    {
        std::lock_guard<std::mutex> lock(g_reevalMutex);
        g_pendingReeval.insert(appId);
    }

    size_t ActiveDownloadCount()
    {
        std::lock_guard<std::mutex> lock(g_activeDlMutex);
        return g_activeDl.size();
    }
}
