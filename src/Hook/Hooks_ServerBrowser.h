#pragma once

// SLSsteam server-browser appid relay (RequestInternetServerList / GetServerDetails).
// Off unless [network] server_browser_relay = true. See Hooks_ServerBrowser.cpp.
namespace Hooks_ServerBrowser {
    void Install();
    void Uninstall();
}
