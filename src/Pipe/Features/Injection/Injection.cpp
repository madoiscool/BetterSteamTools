#include "Pipe/Features/Injection/Injection.h"

#include "OSTPlatform/include/Process.h"
#include "OSTPlatform/include/RemoteProcess.h"
#include "Utils/Config/Config.h"
#include "Utils/Logging/Log.h"

#include <windows.h>

#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_set>

namespace PipeManager::Injection {
namespace {

    // Keyed on (process, path) so each DLL injects at most once per process
    // while several [[inject]] entries can still target the same game.
    struct InjectedKey {
        ProcessKey  process;
        std::string path;
        bool operator==(const InjectedKey&) const = default;
    };
    struct InjectedKeyHash {
        std::size_t operator()(const InjectedKey& key) const noexcept {
            return ProcessKeyHash{}(key.process) ^ std::hash<std::string>{}(key.path);
        }
    };

    std::mutex g_mutex;
    std::unordered_set<InjectedKey, InjectedKeyHash> g_injected;

    bool ClaimInjection(const InjectedKey& key) {
        std::scoped_lock lock(g_mutex);
        return g_injected.insert(key).second;
    }

    void ReleaseInjection(const InjectedKey& key) {
        std::scoped_lock lock(g_mutex);
        g_injected.erase(key);
    }

    bool Matches(const Config::InjectDll& dll, const PipeContext& ctx,
                 const std::optional<std::string>& cmdLine) {
        if (!dll.allGames && !ctx.trackedApp) return false;
        if (!dll.whenAppids.empty() && !dll.whenAppids.count(ctx.appId)) return false;
        if (!dll.whenCmdline.empty() &&
            (!cmdLine || cmdLine->find(dll.whenCmdline) == std::string::npos)) {
            return false;
        }
        return true;
    }

    // This running OpenSteamTool.dll's own path, resolved by address so the name
    // doesn't matter. Cached: it never changes for the process lifetime.
    const std::filesystem::path& SelfDllPath() {
        static const std::filesystem::path path = [] {
            char buf[MAX_PATH] = {};
            HMODULE self = nullptr;

            if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                       GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   reinterpret_cast<LPCSTR>(&SelfDllPath), &self) &&
                GetModuleFileNameA(self, buf, MAX_PATH)) {
                return std::filesystem::path(buf);
            }
    
            return std::filesystem::path{};
        }();
        return path;
    }

    // Inject this OpenSteamTool.dll into a -netfix game so GameNetFixThread can patch
    // the cert check inside the game. The Windows analog of netsock's LD_AUDIT: the
    // -netfix launch option is the opt-in, and nothing lands in the game folder.
    void ApplyNetFix(const PipeContext& ctx, const std::optional<std::string>& cmdLine) {
        if (!cmdLine || cmdLine->find("-netfix") == std::string::npos) return;
        if (!Config::GetNetFixAutoInject()) return;  // user proxies the game folder themselves

        const std::filesystem::path& self = SelfDllPath();
        if (self.empty()) {
            LOG_INJECT_WARN("netfix: could not resolve own OpenSteamTool.dll path; "
                            "pid={} appid={}", ctx.process.pid, ctx.appId);
            return;
        }

        const InjectedKey key{ctx.process, self.string()};
        if (!ClaimInjection(key)) return;  // once per game process

        // OpenSteamTool.dll is x64; starting it as a remote thread in a 32-bit game
        // would run a bad entry point in the GAME. Refuse (the claim stays, so this
        // is logged once, not every handshake).
        if (OSTPlatform::RemoteProcess::GetArchitecture(ctx.process.pid) ==
            OSTPlatform::RemoteProcess::Architecture::X86) {
            LOG_INJECT_WARN("netfix: game is 32-bit, cannot inject x64 injector; "
                            "pid={} appid={}", ctx.process.pid, ctx.appId);
            return;
        }

        const auto status = OSTPlatform::RemoteProcess::InjectLibrary(ctx.process.pid, self);
        if (status == OSTPlatform::RemoteProcess::InjectStatus::Ok) {
            LOG_INJECT_INFO("netfix: injected OpenSteamTool.dll pid={} appid={}",
                            ctx.process.pid, ctx.appId);
        } else {
            // Likely the game was not ready at this handshake; drop the claim so a
            // later handshake retries rather than silently disabling netfix.
            ReleaseInjection(key);
            LOG_INJECT_WARN("netfix: inject failed pid={} appid={} status={} (will retry)",
                            ctx.process.pid, ctx.appId,
                            OSTPlatform::RemoteProcess::ToString(status));
        }
    }

} // namespace

void Apply(const PipeContext& ctx) {
    if (!ctx.gameProcess) return;

    // Resolved once, shared by ApplyNetFix and the inject entries below.
    std::optional<std::string> cmdLine;
    bool cmdLineResolved = false;
    auto commandLine = [&]() -> const std::optional<std::string>& {
        if (!cmdLineResolved) {
            cmdLine = OSTPlatform::Process::GetProcessCommandLine(ctx.process.pid);
            cmdLineResolved = true;
        }
        return cmdLine;
    };

    ApplyNetFix(ctx, commandLine());

    if (Config::injectDlls.empty()) return;

    for (const auto& dll : Config::injectDlls) {
        const std::optional<std::string>& cmd = dll.whenCmdline.empty() ? cmdLine : commandLine();
        if (!Matches(dll, ctx, cmd)) continue;
        if (!ClaimInjection({ctx.process, dll.path})) continue;

        const std::filesystem::path path(dll.path);
        const auto status = OSTPlatform::RemoteProcess::InjectLibrary(ctx.process.pid, path);
        if (status == OSTPlatform::RemoteProcess::InjectStatus::Ok) {
            LOG_INJECT_INFO("injected pid={} appid={} dll=\"{}\"",
                            ctx.process.pid, ctx.appId, path.filename().string());
        } else {
            LOG_INJECT_WARN("inject failed pid={} appid={} status={} dll=\"{}\"",
                            ctx.process.pid, ctx.appId,
                            OSTPlatform::RemoteProcess::ToString(status),
                            path.filename().string());
        }
    }
}

} // namespace PipeManager::Injection
