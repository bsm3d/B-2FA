// B-2FA
// © Benoit Saint-Moulin - 2026
// Version du fichier : 1.0.2
// Fonction du fichier : Asks the GitHub API for the latest B-2FA release over HTTPS and compares its tag with the running version.

// Copyright (C) 2026 Benoit Saint-Moulin. SPDX-License-Identifier: GPL-3.0-or-later
#include <windows.h>
#include <winhttp.h>

#include "update.h"

#include <vector>

#include "json.h"
#include "util.h"
#include "version.h"

namespace b2 {

namespace {

// "v1.0.2" or "1.0.2": anything else (a suffix like "-beta", spaces) is refused rather than guessed
bool versionParts(std::string_view s, std::vector<unsigned long>& out) {
    out.clear();
    if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) s.remove_prefix(1);
    if (s.empty() || s.size() > 32) return false;
    unsigned long n = 0;
    bool digit = false;
    for (char c : s) {
        if (c >= '0' && c <= '9') {
            n = n * 10 + static_cast<unsigned long>(c - '0');
            digit = true;
            if (n > 1000000) return false;
        } else if (c == '.' && digit) {
            out.push_back(n);
            n = 0;
            digit = false;
        } else {
            return false;
        }
    }
    if (!digit) return false;
    out.push_back(n);
    return true;
}

// ---------------------------------------------------------------------------
struct Handle {
    HINTERNET h = nullptr;
    decltype(&WinHttpCloseHandle) closer = nullptr;
    ~Handle() { if (h && closer) closer(h); }
};

std::wstring winHttpError(DWORD e) {
    switch (e) {
        case ERROR_WINHTTP_NAME_NOT_RESOLVED: return L"No internet connection (github.com not found).";
        case ERROR_WINHTTP_TIMEOUT: return L"GitHub did not answer in time.";
        case ERROR_WINHTTP_CANNOT_CONNECT: return L"Could not connect to GitHub.";
        case ERROR_WINHTTP_SECURE_FAILURE: return L"The secure connection to GitHub failed.";
    }
    return L"Could not reach GitHub (error " + std::to_wstring(e) + L").";
}

}  // namespace

bool compareVersions(std::string_view a, std::string_view b, int& result) {
    std::vector<unsigned long> x, y;
    if (!versionParts(a, x) || !versionParts(b, y)) return false;
    size_t n = x.size() > y.size() ? x.size() : y.size();
    x.resize(n, 0);
    y.resize(n, 0);
    result = 0;
    for (size_t i = 0; i < n && result == 0; ++i) {
        if (x[i] != y[i]) result = x[i] < y[i] ? -1 : 1;
    }
    return true;
}

std::string latestTagFromJson(std::string_view body) {
    try {
        Json j = Json::parse(body);
        return j.stringOr("tag_name");
    } catch (const JsonError&) {
        return {};
    }
}

UpdateResult fetchLatestRelease() {
    UpdateResult r;
    // never freed: a second check may still be running in its own thread
    HMODULE dll = LoadLibraryExW(L"winhttp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dll) {
        r.error = L"WinHTTP is not available on this PC.";
        return r;
    }
    auto pOpen = reinterpret_cast<decltype(&WinHttpOpen)>(GetProcAddress(dll, "WinHttpOpen"));
    auto pTimeouts = reinterpret_cast<decltype(&WinHttpSetTimeouts)>(GetProcAddress(dll, "WinHttpSetTimeouts"));
    auto pConnect = reinterpret_cast<decltype(&WinHttpConnect)>(GetProcAddress(dll, "WinHttpConnect"));
    auto pRequest = reinterpret_cast<decltype(&WinHttpOpenRequest)>(GetProcAddress(dll, "WinHttpOpenRequest"));
    auto pSend = reinterpret_cast<decltype(&WinHttpSendRequest)>(GetProcAddress(dll, "WinHttpSendRequest"));
    auto pReceive = reinterpret_cast<decltype(&WinHttpReceiveResponse)>(GetProcAddress(dll, "WinHttpReceiveResponse"));
    auto pQuery = reinterpret_cast<decltype(&WinHttpQueryHeaders)>(GetProcAddress(dll, "WinHttpQueryHeaders"));
    auto pRead = reinterpret_cast<decltype(&WinHttpReadData)>(GetProcAddress(dll, "WinHttpReadData"));
    auto pClose = reinterpret_cast<decltype(&WinHttpCloseHandle)>(GetProcAddress(dll, "WinHttpCloseHandle"));
    if (!pOpen || !pTimeouts || !pConnect || !pRequest || !pSend || !pReceive || !pQuery || !pRead || !pClose) {
        r.error = L"WinHTTP is not available on this PC.";
        return r;
    }

    std::wstring agent = std::wstring(kAppName) + L"/" + kVersion;
    Handle session{pOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0), pClose};
    if (!session.h) {
        r.error = winHttpError(GetLastError());
        return r;
    }
    pTimeouts(session.h, 8000, 8000, 8000, 8000);
    Handle connection{pConnect(session.h, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0), pClose};
    if (!connection.h) {
        r.error = winHttpError(GetLastError());
        return r;
    }
    Handle request{pRequest(connection.h, L"GET", L"/repos/bsm3d/B-2FA/releases/latest", nullptr, WINHTTP_NO_REFERER,
                            WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE),
                   pClose};
    if (!request.h) {
        r.error = winHttpError(GetLastError());
        return r;
    }
    const wchar_t* headers = L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
    if (!pSend(request.h, headers, static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !pReceive(request.h, nullptr)) {
        r.error = winHttpError(GetLastError());
        return r;
    }
    DWORD status = 0, size = sizeof(status);
    if (!pQuery(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                WINHTTP_NO_HEADER_INDEX)) {
        r.error = winHttpError(GetLastError());
        return r;
    }
    if (status == 404) {
        r.error = L"No release is published on GitHub yet.";
        return r;
    }
    if (status == 403 || status == 429) {
        r.error = L"GitHub refused the request for now (too many checks). Try again later.";
        return r;
    }
    if (status != 200) {
        r.error = L"GitHub answered with HTTP " + std::to_wstring(status) + L".";
        return r;
    }

    // the answer is a few kilobytes: a larger one is not what we asked for
    constexpr size_t kMaxBody = 1u << 20;
    std::string body;
    char chunk[8192];
    for (;;) {
        DWORD got = 0;
        if (!pRead(request.h, chunk, sizeof(chunk), &got)) {
            r.error = winHttpError(GetLastError());
            return r;
        }
        if (got == 0) break;
        if (body.size() + got > kMaxBody) {
            r.error = L"The answer from GitHub is too large.";
            return r;
        }
        body.append(chunk, got);
    }
    r.latest = latestTagFromJson(body);
    int unused = 0;
    if (!compareVersions(r.latest, kVersionA, unused)) {
        r.error = L"The answer from GitHub has no usable version.";
        r.latest.clear();
        return r;
    }
    r.ok = true;
    return r;
}

}  // namespace b2
