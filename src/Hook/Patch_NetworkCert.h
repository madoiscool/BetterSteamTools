#pragma once

#include "OSTPlatform/include/DynamicLibrary.h"

// NetworkCertPatch — the Windows half of SLSsteam + yesyes0649/steamnetsock-patch.
// Forces GameNetworkingSockets' CheckCertAppID() in steamclient64.dll to return
// true, so a 480 relay session cert is accepted while a game runs under its real
// appid (used with -netfix / addappid for titles that reject appid 480).
//
// WARNING: memory patch of steam's cert check — never enable for an anti-cheat game.

namespace NetworkCertPatch {

    // Scan steamclient64.dll for CheckCertAppID and overwrite its prologue with
    // `mov eax, 1 ; ret`. Call once at startup after the module is loaded.
    bool Apply(OSTPlatform::DynamicLibrary::ModuleHandle steamclient);

} // namespace NetworkCertPatch
