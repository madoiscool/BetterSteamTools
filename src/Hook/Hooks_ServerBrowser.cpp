#include "Hooks_ServerBrowser.h"

#include "Hooks_Misc.h"
#include "dllmain.h"
#include "OSTPlatform/include/Detour.h"
#include "OSTPlatform/include/Memory.h"
#include "Utils/Config/Config.h"
#include "Utils/Logging/Log.h"

#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>

// SLSsteam parity for the internet server browser (feats/fakeappid.cpp): a -netfix
// game's server-list query searches the real pool, but cracked peers' servers live
// in the relay (480) pool. Rewrite the query appid to the relay, remember the
// handle, and restore the real appid in each result's gameserverdetails_t. Only the
// internet list is relayed, not single-server pings (SLSsteam's ServerResponded path
// relies on a non-portable CGameInfoDialog vtable order).
//
// OFF by default ([network] server_browser_relay), irrelevant to P2P titles, and
// UNTESTED on Windows: functions found by RTTI (stripped DLL) and the
// gameserverdetails_t offset is SLSsteam's Linux layout (server_browser_appid_offset).
namespace {

    // ISteamMatchmakingServers is a public SDK interface, so its vtable slot order
    // is the same on every platform — SLSsteam's Linux indices port as-is.
    constexpr unsigned kSlotRequestInternetServerList = 0;
    constexpr unsigned kSlotGetServerDetails          = 7;

    // HServerListRequest is an opaque pointer (void*) in the SDK, so the handle is
    // pointer-width: typing it as uint32_t would truncate the value handed back to
    // Steam and break the request. Key the map on the pointer value.
    using HServerListRequest = void*;
    using RequestInternetServerList_t =
        HServerListRequest (*)(void*, AppId_t, uint32_t, uint32_t, uint32_t);
    using GetServerDetails_t = void* (*)(void*, HServerListRequest, uint32_t);

    RequestInternetServerList_t oRequestInternetServerList = nullptr;
    GetServerDetails_t          oGetServerDetails          = nullptr;

    std::mutex g_mapMutex;
    std::unordered_map<HServerListRequest, AppId_t> g_handleToReal;  // query handle -> real appid

    // Walk MSVC x64 RTTI in a mapped module to the vtable of the class whose
    // type-descriptor name is `mangled` (e.g. ".?AVCSteamMatchMakingServers@@").
    // Mapped image: section RVAs == offsets from base, so pointers are direct.
    // Returns the in-memory vtable (array of method pointers), or nullptr.
    void** FindVtableByRtti(uint8_t* base, size_t size, const char* mangled) {
        const size_t mlen = std::strlen(mangled);
        if (size < mlen + 0x10) return nullptr;

        // 1) type-descriptor name -> TD base (TypeDescriptor = pVFTable+spare+name,
        //    so the name sits 0x10 into it).
        uint8_t* name = nullptr;
        for (size_t i = 0; i + mlen <= size; ++i)
        {
            if (base[i] == static_cast<uint8_t>(mangled[0]) &&
                std::memcmp(base + i, mangled, mlen) == 0) {
                name = base + i;
                break;
            }
        }

        if (!name || name - base < 0x10) return nullptr;
        const uint32_t tdRva = static_cast<uint32_t>((name - 0x10) - base);

        // 2) Complete Object Locator (x64): signature(+0)==1,
        //    pTypeDescriptor(+0xC)==tdRva, pSelf(+0x14)==the COL's own RVA.
        uint32_t colRva = 0;

        for (size_t p = 0; p + 0x18 <= size; p += 4) {
            if (*reinterpret_cast<uint32_t*>(base + p + 0xC) != tdRva) continue;
            if (*reinterpret_cast<uint32_t*>(base + p + 0x0) != 1) continue;
            if (*reinterpret_cast<uint32_t*>(base + p + 0x14) != static_cast<uint32_t>(p)) continue;

            colRva = static_cast<uint32_t>(p);

            break;
        }

        if (!colRva) return nullptr;

        // 3) vtable: a pointer to the COL; the methods start one slot after it.
        const uintptr_t colVa = reinterpret_cast<uintptr_t>(base + colRva);

        for (size_t q = 0; q + 16 <= size; q += 8) {
            if (*reinterpret_cast<uintptr_t*>(base + q) != colVa) continue;

            // The caller dereferences up to slot kSlotGetServerDetails; refuse a
            // match too close to the image end to read every slot it will touch.
            if (q + 8 + 8 * (kSlotGetServerDetails + 1) > size) return nullptr;
    
            return reinterpret_cast<void**>(base + q + 8);
        }

        return nullptr;
    }

    // Relay appid for this query, or 0 to leave it alone. Only -netfix needs it:
    // -onlinefix already runs as the relay appid, so its query is already correct.
    AppId_t RelayFor(AppId_t appId) {
        if (Hooks_Misc::IsNetFixActive() && appId == Hooks_Misc::NetFixRealAppId())
            return Hooks_Misc::NetFixFakeAppId();

        return 0;
    }

    HServerListRequest hkRequestInternetServerList(void* pThis, AppId_t appId,
                                         uint32_t a2, uint32_t a3, uint32_t a4) {
        const AppId_t relay = RelayFor(appId);
        const HServerListRequest handle =
            oRequestInternetServerList(pThis, relay ? relay : appId, a2, a3, a4);
        {
            std::lock_guard lock(g_mapMutex);

            if (relay && handle) {
                // Steam frees request handles we never observe here, so bound the
                // map rather than let repeated refreshes grow it without limit.
                if (g_handleToReal.size() >= 256) g_handleToReal.clear();

                g_handleToReal[handle] = appId;

                LOG_MISC_INFO("serverbrowser: query appid {} -> {} (handle {})",
                              appId, relay, handle);
            } else {
                // Clear any stale mapping: Steam recycles handle values, so a reused
                // handle must not restore a previous query's real appid.
                g_handleToReal.erase(handle);
            }
        }
        return handle;
    }

    void* hkGetServerDetails(void* pThis, HServerListRequest handle, uint32_t serverIdx) {
        void* ret = oGetServerDetails(pThis, handle, serverIdx);
        if (!ret) return ret;

        AppId_t real = 0;
        {
            std::lock_guard lock(g_mapMutex);
            if (auto it = g_handleToReal.find(handle); it != g_handleToReal.end())
                real = it->second;
        }
    
        const size_t off = Config::GetServerBrowserAppIdOffset();

        if (real && OSTPlatform::Memory::IsReadable(ret, off + sizeof(AppId_t))) {
            auto* pAppId = reinterpret_cast<AppId_t*>(static_cast<uint8_t*>(ret) + off);
            if (*pAppId != real) *pAppId = real;  // restore so the browser lists it
        }

        return ret;
    }

} // namespace

namespace Hooks_ServerBrowser {

    void Install() {
        if (!Config::GetServerBrowserRelay()) return;

        auto image = OSTPlatform::Memory::GetModuleImage(client_hModule);
        if (!image) {
            LOG_MISC_WARN("serverbrowser: steamclient image unavailable; relay disabled");
            return;
        }

        const std::string rttiName = Config::GetServerBrowserRttiName();
        void** vt = FindVtableByRtti(image->base, image->size, rttiName.c_str());
        if (!vt) {
            LOG_MISC_WARN("serverbrowser: vtable for '{}' not found "
                          "(Steam update / wrong name? relay disabled)", rttiName);
            return;
        }

        void* fnReq = vt[kSlotRequestInternetServerList];
        void* fnGet = vt[kSlotGetServerDetails];
        uint8_t* lo = image->base;
        uint8_t* hi = image->base + image->size;
        auto inImage = [&](void* p) {
            return p >= lo && p < hi && OSTPlatform::Memory::IsReadable(p, 1);
        };

        if (!inImage(fnReq) || !inImage(fnGet) || fnReq == fnGet) {
            LOG_MISC_WARN("serverbrowser: resolved slots look wrong "
                          "(req={} get={}); relay disabled",
                          fnReq, fnGet);
            return;
        }

        oRequestInternetServerList = reinterpret_cast<RequestInternetServerList_t>(fnReq);
        oGetServerDetails          = reinterpret_cast<GetServerDetails_t>(fnGet);

        // DetourAttach must run inside a transaction (as HOOK_BEGIN/HOOK_END do).
        // Commit unconditionally so a failed attach doesn't leave one open.
        bool ok = OSTPlatform::Detour::BeginTransaction();
        ok = OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oRequestInternetServerList),
                                         reinterpret_cast<void*>(hkRequestInternetServerList)) && ok;
        ok = OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetServerDetails),
                                         reinterpret_cast<void*>(hkGetServerDetails)) && ok;
        ok = OSTPlatform::Detour::CommitTransaction() && ok;
        LOG_MISC_INFO("serverbrowser: relay {} (RequestInternetServerList@{}, GetServerDetails@{})",
                      ok ? "installed" : "FAILED to attach", fnReq, fnGet);
        if (!ok) {
            // Attach/commit failed and Detours rolled back, but o* still hold the
            // raw targets from above. Clear them so Uninstall doesn't try to detach
            // hooks that were never attached.
            oRequestInternetServerList = nullptr;
            oGetServerDetails          = nullptr;
        }
    }

    void Uninstall() {
        if (!oRequestInternetServerList && !oGetServerDetails) return;

        OSTPlatform::Detour::BeginTransaction();
    
        if (oRequestInternetServerList)
            OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oRequestInternetServerList),
                                        reinterpret_cast<void*>(hkRequestInternetServerList));
        if (oGetServerDetails)
            OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetServerDetails),
                                        reinterpret_cast<void*>(hkGetServerDetails));
    
        OSTPlatform::Detour::CommitTransaction();
    }

}
