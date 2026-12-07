// B-2FA
// © Benoit Saint-Moulin - 2026
// Version du fichier : 1.0.2
// Fonction du fichier : Declares the update check that asks GitHub for the latest B-2FA release when the user clicks the About button.

// The only network access of the program, and only on request: WinHTTP is loaded from System32 at that moment,
// never imported, so a program that never clicks the button never touches the network.
// Copyright (C) 2026 Benoit Saint-Moulin. SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

namespace b2 {

inline constexpr const wchar_t* kReleasesPage = L"https://github.com/bsm3d/B-2FA/releases/latest";

// -1, 0 or 1 like strcmp; "v1.2" and "1.2.0" are equal. False when either text is not a dotted version.
bool compareVersions(std::string_view a, std::string_view b, int& result);

// tag_name of a GitHub "latest release" answer, empty when absent.
std::string latestTagFromJson(std::string_view body);

struct UpdateResult {
    bool ok = false;
    std::string latest;   // the release tag, as GitHub gives it
    std::wstring error;   // when not ok, a short reason for the user
};

// Blocking (a few seconds at most): call it from a worker thread.
UpdateResult fetchLatestRelease();

}  // namespace b2
