#pragma once

#include <string>

struct KeyValues;

namespace Hooks_KeyValues {
    //   Hook
    void Install();
    void Uninstall();

    // Read a string child value from a KeyValues node by key name
    // (case-insensitive; supports '/'-separated subkeys). Empty string if the
    // key is missing or its value is not a string.
    std::string FindKeyString(KeyValues* root, const char* key);
}