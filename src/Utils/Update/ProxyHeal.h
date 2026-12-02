#pragma once

#include <string>

// Self-heal for the dwmapi hijack proxy.
//
// The fixed dwmapi.dll is embedded into OpenSteamTool.dll at build time
// (see cmake/Bin2Header.cmake + the dwmapi_blob.gen.h it generates). On startup
// OST compares the on-disk <Steam>\dwmapi.dll against the embedded copy and, if it
// is missing or stale (e.g. the old same-name-forwarder proxy that breaks beta
// SteamUI), rewrites it. This lets the proxy fix ride the OpenSteamTool.dll
// auto-update channel, which otherwise only replaces OpenSteamTool.dll itself.
namespace ProxyHeal {

    // Ensure <steamInstallDir>\dwmapi.dll matches the embedded fixed proxy.
    // Uses the rename-aside-then-write trick so it works even when the file is
    // currently loaded (NTFS allows renaming a mapped image; the new bytes apply
    // on the next Steam start). On stable the proxy isn't loaded, so it takes
    // effect immediately. No network, always safe to call.
    void EnsureDwmapiProxy(const std::string& steamInstallDir);

}
