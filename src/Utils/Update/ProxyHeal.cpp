#include "ProxyHeal.h"

#include "OSTPlatform/include/Hash.h"
#include "Utils/Logging/Log.h"

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

// Embedded fixed dwmapi.dll (generated from the built dwmapi target):
//   kDwmapiProxyBytes[] / kDwmapiProxyLen
#include "dwmapi_blob.gen.h"

namespace ProxyHeal {

void EnsureDwmapiProxy(const std::string& steamInstallDir)
{
    namespace fs = std::filesystem;
    std::error_code ec;

    const fs::path path = fs::path(steamInstallDir) / "dwmapi.dll";

    // Hash the embedded copy once; if hashing is unavailable, do nothing rather
    // than risk a needless rewrite.
    const std::string wantSha =
        OSTPlatform::Hash::Sha256OfBuffer(kDwmapiProxyBytes, kDwmapiProxyLen);
    if (wantSha.empty())
        return;

    const bool exists = fs::exists(path, ec);
    if (exists) {
        const std::string haveSha = OSTPlatform::Hash::Sha256OfFile(path);
        if (!haveSha.empty() && haveSha == wantSha) {
            LOG_INFO("ProxyHeal: dwmapi.dll already up to date");
            return;
        }
    }

    // Replace it. The file may be mapped (on beta, SteamUI imports it), so it
    // cannot be overwritten in place — but NTFS allows renaming a loaded image,
    // so move it aside and write the fixed bytes at the canonical path. The new
    // file applies on the next Steam start. On stable the proxy isn't loaded, so
    // the replacement is effective immediately.
    const std::string target = path.string();
    const std::string backup = target + ".old";

    if (exists) {
        if (!MoveFileExA(target.c_str(), backup.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            LOG_WARN("ProxyHeal: could not move dwmapi.dll aside (err={}); leaving it",
                     GetLastError());
            return;
        }
    }

    {
        std::ofstream ofs(target, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            LOG_WARN("ProxyHeal: could not open dwmapi.dll for writing; restoring backup");
            if (exists)
                MoveFileExA(backup.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING);
            return;
        }
        ofs.write(reinterpret_cast<const char*>(kDwmapiProxyBytes),
                  static_cast<std::streamsize>(kDwmapiProxyLen));
        ofs.flush();
        if (!ofs) {
            LOG_WARN("ProxyHeal: write failed for dwmapi.dll; restoring backup");
            ofs.close();
            if (exists)
                MoveFileExA(backup.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING);
            return;
        }
    }

    LOG_INFO("ProxyHeal: wrote fixed dwmapi.dll ({} bytes); applies on next Steam start",
             kDwmapiProxyLen);
}

}  // namespace ProxyHeal
