#include "Patch_NetworkCert.h"

#include "OSTPlatform/include/Memory.h"
#include "Utils/Logging/Log.h"

#include <cstdint>
#include <cstring>

namespace NetworkCertPatch {
namespace {

    // Prologue of:
    //   bool CheckCertAppID(const CMsgSteamDatagramCertificate&,
    //                       const CertAuthScope*, AppId_t nAppID,
    //                       SteamNetworkingErrMsg&)
    // in GameNetworkingSockets (steamnetworkingsockets_certstore.cpp), as compiled
    // into steamclient64.dll. Its failure path formats the string
    //   "Cert is not authorized for appid %u, only %u".
    //
    // Located by finding that string's single rip-relative xref and walking back
    // to the int3-padded function start. Verified UNIQUE in steamclient64.dll
    //   sha256 86733271337f4da121be79dbf1112373ffe1dc96484e4f5d8882f4bdafe0a8b1
    //   (Steam stable, 2026-12), function RVA 0x0B94320.
    //
    //   40 53              push rbx
    //   55                 push rbp
    //   56                 push rsi
    //   57                 push rdi
    //   41 56              push r14
    //   48 83 EC 30        sub  rsp, 0x30
    //   48 8D 69 28        lea  rbp, [rcx+0x28]
    //   4D 8B F1           mov  r14, r9
    //   48 8B CD           mov  rcx, rbp
    //   41 8B F8           mov  edi, r8d   (nAppID)
    //
    // Regenerate if a Steam update moves it (the patch logs "signature not found").
    constexpr uint8_t kSig[] = {
        0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x56,
        0x48, 0x83, 0xEC, 0x30,
        0x48, 0x8D, 0x69, 0x28,
        0x4D, 0x8B, 0xF1,
        0x48, 0x8B, 0xCD,
        0x41, 0x8B, 0xF8,
    };

    // mov eax, 1 ; ret  — return true unconditionally. Win64 returns bool in al/eax
    // and the caller cleans the stack, so an immediate ret from the entry is safe
    // (nothing has been pushed yet). Same patch as the Linux netsock fix.
    constexpr uint8_t kPatch[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };

    uint8_t* FindSig(uint8_t* base, size_t size) {
        if (!base || size < sizeof(kSig)) return nullptr;

        const size_t last = size - sizeof(kSig);

        for (size_t i = 0; i <= last; ++i) {
            if (base[i] == kSig[0] &&
                std::memcmp(base + i, kSig, sizeof(kSig)) == 0) {
                return base + i;
            }
        }
    
        return nullptr;
    }

} // namespace

bool Apply(OSTPlatform::DynamicLibrary::ModuleHandle steamclient) {
    const auto image = OSTPlatform::Memory::GetModuleImage(steamclient);
    if (!image) {
        LOG_WARN("NetworkCertPatch: could not get steamclient64 module image");
        return false;
    }

    LOG_INFO("NetworkCertPatch: scanning steamclient64 image base={} size=0x{:X} for CheckCertAppID",
             static_cast<void*>(image->base), image->size);

    uint8_t* target = FindSig(image->base, image->size);
    if (!target) {
        LOG_WARN("NetworkCertPatch: CheckCertAppID signature NOT FOUND in a 0x{:X}-byte image "
                 "(Steam update? the on-disk DLL differs from sha 86733271… — regenerate the signature)",
                 image->size);
        return false;
    }

    LOG_INFO("NetworkCertPatch: CheckCertAppID found at {} (RVA 0x{:X})",
             static_cast<void*>(target),
             static_cast<size_t>(target - image->base));

    // Roll back any bytes already written if a later write fails, so a partial
    // failure leaves the original prologue intact rather than a corrupt mix.
    uint8_t original[sizeof(kPatch)];
    std::memcpy(original, target, sizeof(kPatch));
    LOG_DEBUG("NetworkCertPatch: prologue before patch: "
              "{:02X} {:02X} {:02X} {:02X} {:02X} {:02X}",
              original[0], original[1], original[2], original[3], original[4], original[5]);
        
    for (size_t i = 0; i < sizeof(kPatch); ++i) {
        if (!OSTPlatform::Memory::WriteExecutableByte(target + i, kPatch[i])) {
            LOG_ERROR("NetworkCertPatch: write failed at offset {} of CheckCertAppID, rolling back",
                      i);
            for (size_t j = 0; j < i; ++j)
                OSTPlatform::Memory::WriteExecutableByte(target + j, original[j]);
            return false;
        }
    }

    LOG_DEBUG("NetworkCertPatch: prologue after patch:  "
              "{:02X} {:02X} {:02X} {:02X} {:02X} {:02X} (expect B8 01 00 00 00 C3 = mov eax,1;ret)",
              target[0], target[1], target[2], target[3], target[4], target[5]);

    LOG_INFO("NetworkCertPatch: CheckCertAppID forced true at {} "
             "(480 relay cert now accepted for the real appid)",
             static_cast<void*>(target));
        
    return true;
}

} // namespace NetworkCertPatch
