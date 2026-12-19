#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <aclapi.h>
#include <sddl.h>
#include <comdef.h>
#include <wbemidl.h>
#include <tlhelp32.h>
#include <winhttp.h>

#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <sstream>
#include <fstream>
#include <iostream>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <cwctype>
#include <thread>
#include <filesystem>
#include <chrono>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "winhttp.lib")

namespace fs = std::filesystem;

// === КОНФИГУРАЦИЯ И ВЕРСИЯ ===
static const std::string APP_VERSION = "v3.8.0";
static const std::string GITHUB_REPO = "WortexDev/WinCleanRoot"; // Замените на ваш репозиторий

// === УТИЛИТЫ ===
static std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

static std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}

static std::string json_escape(const std::string& s) {
    std::string out; out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) { char buf[8]; std::snprintf(buf, sizeof(buf), "\\u%04x", c); out += buf; }
            else out += (char)c;
        }
    }
    return out;
}

static std::string json_str(const std::string& s) { return "\"" + json_escape(s) + "\""; }
static std::string lower_ascii(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
static std::wstring lower_wide(std::wstring s) { for (auto& c : s) c = (wchar_t)::towlower(c); return s; }

static void run_hidden(const std::wstring& cmd) {
    STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof(pi));
    if (CreateProcessW(nullptr, (LPWSTR)cmd.c_str(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 30000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
}

// === БЕЗОПАСНОСТЬ И ТОКЕН ===
static std::wstring data_dir() {
    wchar_t* base = nullptr; std::wstring path;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &base))) { path = base; CoTaskMemFree(base); }
    else path = L"C:\\ProgramData";
    path += L"\\WinCleanRoot"; CreateDirectoryW(path.c_str(), nullptr);
    return path;
}

static std::wstring token_path() { return data_dir() + L"\\token.txt"; }
static std::wstring config_path() { return data_dir() + L"\\config.json"; }

static bool set_dir_acl_public_read(const std::wstring& dir) {
    const wchar_t* sddl = L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    BOOL ok = SetFileSecurityW(dir.c_str(), DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd); return ok != FALSE;
}

static void secure_paths() {
    std::wstring dir = data_dir();
    set_dir_acl_public_read(dir);
    if (fs::exists(token_path())) {
        const wchar_t* sddl_file = L"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_file, SDDL_REVISION_1, &sd, nullptr)) {
            SetFileSecurityW(token_path().c_str(), DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd);
        }
    }
}

static std::string generate_token(size_t len) {
    std::vector<unsigned char> buf(len);
    BCryptGenRandom(nullptr, buf.data(), (ULONG)buf.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::string out; out.reserve(len);
    for (unsigned char b : buf) out += alphabet[b % 62];
    return out;
}

static std::string load_or_create_token() {
    std::wstring p = token_path();
    std::ifstream in(p);
    if (in) {
        std::string t; std::getline(in, t);
        while (!t.empty() && (t.back() == '\r' || t.back() == '\n' || t.back() == ' ')) t.pop_back();
        if (t.size() >= 32) return t;
    }
    std::string t = generate_token(64);
    std::ofstream out(p); out << t; out.close();
    secure_paths();
    return t;
}

// === МУЛЬТИЯЗЫЧНОСТЬ ===
enum Lang { RU, UA, EN };
static Lang get_system_lang() {
    LANGID lid = GetUserDefaultUILanguage();
    WORD primary = PRIMARYLANGID(lid);
    WORD sub = SUBLANGID(lid);

    if (primary == LANG_UKRAINIAN) return UA;
    if (primary == LANG_RUSSIAN) return RU;
    if (primary == LANG_ENGLISH) return EN;

    if (sub == SUBLANG_ENGLISH_US || sub == SUBLANG_ENGLISH_UK) return EN;
    return EN;
}

static std::string get_disk_name_lang(const std::wstring& volName, Lang lang) {
    std::string name = wide_to_utf8(volName);
    if (!name.empty() && name != "Local Disk" && name != "Локальный диск" && name != "Локальний диск") return name;

    switch (lang) {
    case UA: return "Локальний диск";
    case RU: return "Локальный диск";
    default: return "Local Disk";
    }
}

// === АУДИТ И СОСТОЯНИЕ ===
struct AuditEntry { uint64_t ts; std::string msg; };
struct AutoCleanConfig { bool enabled; int interval_minutes; };

struct State {
    std::string token;
    Lang lang;
    AutoCleanConfig auto_clean;
    std::mutex audit_mu;
    std::vector<AuditEntry> audit;
};
static State g_state;

static void add_audit(const std::string& msg) {
    AuditEntry e{ (uint64_t)std::time(nullptr), msg };
    std::lock_guard<std::mutex> lk(g_state.audit_mu);
    g_state.audit.push_back(e);
    if (g_state.audit.size() > 500) g_state.audit.erase(g_state.audit.begin());
}

// === ПРОВЕРКА ОБНОВЛЕНИЙ (GitHub API) ===
static void check_for_updates() {
    HINTERNET hSession = WinHttpOpen(L"WinCleanAgent/3.8", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return;

    std::wstring path = L"/repos/" + utf8_to_wide(GITHUB_REPO) + L"/releases/latest";
    HINTERNET hConnect = WinHttpConnect(hSession, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return; }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", path.c_str(), NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (hRequest) {
        WinHttpAddRequestHeaders(hRequest, L"User-Agent: WinCleanAgent\r\nAccept: application/vnd.github.v3+json\r\n", -1L, WINHTTP_ADDREQ_FLAG_ADD);

        if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
            if (WinHttpReceiveResponse(hRequest, NULL)) {
                DWORD dwSize = 0;
                WinHttpQueryDataAvailable(hRequest, &dwSize);

                if (dwSize > 0 && dwSize < 1024 * 1024) { // Макс 1MB
                    std::string response(dwSize, '\0');
                    DWORD dwDownloaded = 0;
                    if (WinHttpReadData(hRequest, (LPVOID)response.data(), dwSize, &dwDownloaded)) {
                        response.resize(dwDownloaded);

                        // Парсинг tag_name
                        size_t pos = response.find("\"tag_name\":\"");
                        if (pos != std::string::npos) {
                            pos += 12;
                            size_t end = response.find("\"", pos);
                            if (end != std::string::npos) {
                                std::string latestVer = response.substr(pos, end - pos);
                                if (latestVer > APP_VERSION) {
                                    add_audit("Update available: " + latestVer + " (current: " + APP_VERSION + ")");

                                    // Поиск ссылки на .exe
                                    size_t exePos = response.find(".exe", pos);
                                    if (exePos != std::string::npos) {
                                        size_t urlStart = response.rfind("https://", exePos);
                                        if (urlStart != std::string::npos && urlStart > pos) {
                                            std::string updateUrl = response.substr(urlStart, exePos + 4 - urlStart);
                                            add_audit("Update URL: " + updateUrl);
                                            // Можно сохранить в глобальную переменную для UI
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        WinHttpCloseHandle(hRequest);
    }
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
}

// === HTTP СЕРВЕР ===
static std::string http_reason(int code) {
    switch (code) {
    case 200: return "OK"; case 204: return "No Content"; case 400: return "Bad Request";
    case 401: return "Unauthorized"; case 403: return "Forbidden"; case 404: return "Not Found";
    case 405: return "Method Not Allowed"; case 500: return "Internal Server Error";
    default: return "OK";
    }
}

static std::string make_204() {
    std::ostringstream o;
    o << "HTTP/1.1 204 No Content\r\n";
    o << "Access-Control-Allow-Origin: *\r\n";
    o << "Access-Control-Allow-Headers: Authorization, Content-Type\r\n";
    o << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n";
    o << "Content-Length: 0\r\n";
    o << "Connection: close\r\n\r\n";
    return o.str();
}

static std::string make_response(int code, const std::string& body) {
    std::ostringstream o;
    o << "HTTP/1.1 " << code << " " << http_reason(code) << "\r\n";
    o << "Content-Type: application/json; charset=utf-8\r\n";
    o << "Content-Length: " << body.size() << "\r\n";
    o << "Cache-Control: no-store\r\n";
    o << "Access-Control-Allow-Origin: *\r\n";
    o << "Access-Control-Allow-Headers: Authorization, Content-Type\r\n";
    o << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n";
    o << "Connection: close\r\n\r\n";
    o << body; return o.str();
}

struct Request {
    std::string method, path, query, body;
    std::map<std::string, std::string> headers;
};

static bool read_request(SOCKET s, Request& r) {
    std::string buf; char tmp[4096]; size_t header_end = std::string::npos;
    while ((header_end = buf.find("\r\n\r\n")) == std::string::npos) {
        int n = recv(s, tmp, sizeof(tmp), 0); if (n <= 0) return false;
        buf.append(tmp, n); if (buf.size() > 64 * 1024) return false;
    }
    std::string head = buf.substr(0, header_end);
    std::string rest = buf.substr(header_end + 4);
    size_t line_end = head.find("\r\n");
    std::string line0 = head.substr(0, line_end);
    std::istringstream ls(line0); std::string full_path; ls >> r.method >> full_path;
    size_t q = full_path.find('?');
    if (q == std::string::npos) r.path = full_path;
    else { r.path = full_path.substr(0, q); r.query = full_path.substr(q + 1); }

    size_t pos = (line_end == std::string::npos) ? head.size() : line_end + 2;
    while (pos < head.size()) {
        size_t e = head.find("\r\n", pos); if (e == std::string::npos) e = head.size();
        std::string line = head.substr(pos, e - pos);
        size_t c = line.find(':');
        if (c != std::string::npos) {
            std::string k = lower_ascii(line.substr(0, c));
            std::string v = line.substr(c + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r' || v.back() == '\n')) v.pop_back();
            r.headers[k] = v;
        }
        pos = e + 2;
    }

    size_t clen = 0;
    auto it = r.headers.find("content-length");
    if (it != r.headers.end()) clen = (size_t)std::strtoull(it->second.c_str(), nullptr, 10);
    r.body = rest;
    while (r.body.size() < clen) { int n = recv(s, tmp, sizeof(tmp), 0); if (n <= 0) break; r.body.append(tmp, n); }
    if (r.body.size() > clen) r.body.resize(clen);
    return true;
}

static bool check_auth(const Request& r) {
    auto it = r.headers.find("authorization");
    if (it == r.headers.end()) return false;
    std::string auth = it->second;
    if (auth.rfind("Bearer ", 0) == 0) auth = auth.substr(7);
    return auth == g_state.token;
}

// === WMI HELPER ===
static IWbemServices* wmi_connect(const wchar_t* ns = L"ROOT\\CIMV2") {
    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&loc))) return nullptr;
    BSTR bns = SysAllocString(ns); IWbemServices* svc = nullptr;
    HRESULT hr = loc->ConnectServer(bns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
    SysFreeString(bns); loc->Release();
    if (FAILED(hr) || !svc) return nullptr;
    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    return svc;
}

// === ОБРАБОТЧИКИ ЗАПРОСОВ ===
static std::string handle_health() {
    wchar_t host[256] = { 0 }; DWORD sz = 256; GetComputerNameW(host, &sz);
    uint64_t up = GetTickCount64() / 1000;
    std::ostringstream o;
    o << "{\"ok\":true,\"version\":\"" << APP_VERSION << "\",\"hostname\":" << json_str(wide_to_utf8(host))
        << ",\"uptime_sec\":" << up
        << ",\"lang\":" << json_str(g_state.lang == RU ? "ru" : (g_state.lang == UA ? "ua" : "en")) << "}";
    return o.str();
}

static std::string handle_disk() {
    Lang lang = g_state.lang;
    std::ostringstream o; o << "[";
    wchar_t drives[512] = { 0 }; DWORD n = GetLogicalDriveStringsW(511, drives);
    bool first = true;
    if (n > 0) for (wchar_t* p = drives; *p; p += wcslen(p) + 1) {
        std::wstring root = p; UINT type = GetDriveTypeW(root.c_str());
        if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) continue;
        ULARGE_INTEGER freeAvail, total, totalFree;
        if (!GetDiskFreeSpaceExW(root.c_str(), &freeAvail, &total, &totalFree)) continue;
        double totalGb = (double)total.QuadPart / 1073741824.0;
        double freeGb = (double)freeAvail.QuadPart / 1073741824.0;
        double usedPct = totalGb > 0 ? ((totalGb - freeGb) / totalGb) * 100.0 : 0.0;

        wchar_t volName[256] = { 0 }; GetVolumeInformationW(root.c_str(), volName, 255, nullptr, nullptr, nullptr, nullptr, 0);
        std::string displayName = get_disk_name_lang(volName[0] ? volName : L"", lang);

        if (!first) o << ","; first = false;
        o << "{\"name\":" << json_str(displayName)
            << ",\"mount\":" << json_str(wide_to_utf8(root))
            << ",\"total_gb\":" << std::fixed.precision(1) << totalGb
            << ",\"free_gb\":" << freeGb
            << ",\"used_pct\":" << usedPct << "}";
    }
    o << "]"; return o.str();
}

static std::string handle_memory() {
    MEMORYSTATUSEX ms; ZeroMemory(&ms, sizeof(ms)); ms.dwLength = sizeof(ms); GlobalMemoryStatusEx(&ms);
    double totalGb = (double)ms.ullTotalPhys / 1073741824.0;
    double usedGb = (double)(ms.ullTotalPhys - ms.ullAvailPhys) / 1073741824.0;
    double pct = totalGb > 0 ? (usedGb / totalGb) * 100.0 : 0.0;
    std::ostringstream o; o << "{\"total_gb\":" << totalGb << ",\"used_gb\":" << usedGb << ",\"used_pct\":" << pct << "}";
    return o.str();
}

static std::string handle_cpu() {
    SYSTEM_INFO si; GetSystemInfo(&si); wchar_t brand[256] = { 0 }; HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD sz = sizeof(brand); RegQueryValueExW(hk, L"ProcessorNameString", nullptr, nullptr, (LPBYTE)brand, &sz); RegCloseKey(hk);
    }
    auto sample = []() -> std::pair<uint64_t, uint64_t> {
        FILETIME idle, kern, user; if (!GetSystemTimes(&idle, &kern, &user)) return { 0, 0 };
        ULARGE_INTEGER i, k, u;
        i.LowPart = idle.dwLowDateTime; i.HighPart = idle.dwHighDateTime;
        k.LowPart = kern.dwLowDateTime; k.HighPart = kern.dwHighDateTime;
        u.LowPart = user.dwLowDateTime; u.HighPart = user.dwHighDateTime;
        return { i.QuadPart, k.QuadPart + u.QuadPart };
        };
    auto p1 = sample(); Sleep(500); auto p2 = sample();
    uint64_t di = p2.first - p1.first, dt = p2.second - p1.second;
    double usage = dt > 0 ? (1.0 - (double)di / (double)dt) * 100.0 : 0.0;
    if (usage < 0) usage = 0; if (usage > 100) usage = 100;
    std::ostringstream o; o << "{\"brand\":" << json_str(wide_to_utf8(brand[0] ? brand : L"unknown")) << ",\"cores\":" << si.dwNumberOfProcessors << ",\"usage_pct\":" << usage << "}";
    return o.str();
}

static std::string handle_startup() {
    std::ostringstream o; o << "["; bool first = true;
    struct Scope { HKEY root; const wchar_t* path; const char* label; };
    Scope scopes[] = {
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM" },
    };
    for (auto& sc : scopes) {
        HKEY hk; if (RegOpenKeyExW(sc.root, sc.path, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
        DWORD idx = 0; wchar_t vname[512]; DWORD vnameLen; wchar_t vdata[2048]; DWORD vdataLen;
        while (true) {
            vnameLen = 512; vdataLen = sizeof(vdata);
            LONG r = RegEnumValueW(hk, idx++, vname, &vnameLen, nullptr, nullptr, (LPBYTE)vdata, &vdataLen);
            if (r != ERROR_SUCCESS) break;
            if (!first) o << ","; first = false;
            o << "{\"name\":" << json_str(wide_to_utf8(vname)) << ",\"path\":" << json_str(wide_to_utf8(vdata)) << ",\"enabled\":true,\"scope\":" << json_str(sc.label) << "}";
        }
        RegCloseKey(hk);
    }
    o << "]"; return o.str();
}

static std::string handle_software() {
    struct App { std::string name, version, publisher; double size_mb; };
    std::vector<App> apps;
    struct Scope { HKEY root; const wchar_t* path; };
    Scope scopes[] = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall" },
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" },
    };
    for (auto& sc : scopes) {
        HKEY hk; if (RegOpenKeyExW(sc.root, sc.path, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
        DWORD idx = 0; wchar_t subname[512]; DWORD sublen;
        while (true) {
            sublen = 512; LONG r = RegEnumKeyExW(hk, idx++, subname, &sublen, nullptr, nullptr, nullptr, nullptr);
            if (r != ERROR_SUCCESS) break;
            HKEY sk; if (RegOpenKeyExW(hk, subname, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
            auto getStr = [&](const wchar_t* name) -> std::string {
                wchar_t buf[1024]; DWORD sz = sizeof(buf);
                if (RegQueryValueExW(sk, name, nullptr, nullptr, (LPBYTE)buf, &sz) == ERROR_SUCCESS) { buf[sz / 2 < 1023 ? sz / 2 : 1023] = 0; return wide_to_utf8(buf); }
                return {};
                };
            std::string name = getStr(L"DisplayName"); if (name.empty()) { RegCloseKey(sk); continue; }
            std::string version = getStr(L"DisplayVersion"); std::string publisher = getStr(L"Publisher");
            DWORD szkb = 0, szsz = sizeof(szkb); RegQueryValueExW(sk, L"EstimatedSize", nullptr, nullptr, (LPBYTE)&szkb, &szsz);
            apps.push_back({ name, version, publisher, (double)szkb / 1024.0 });
            RegCloseKey(sk);
        }
        RegCloseKey(hk);
    }
    std::sort(apps.begin(), apps.end(), [](const App& a, const App& b) { return lower_ascii(a.name) < lower_ascii(b.name); });
    std::ostringstream o; o << "["; bool first = true;
    for (auto& a : apps) { if (!first) o << ","; first = false; o << "{\"name\":" << json_str(a.name) << ",\"version\":" << json_str(a.version) << ",\"publisher\":" << json_str(a.publisher) << ",\"size_mb\":" << a.size_mb << "}"; }
    o << "]"; return o.str();
}

static std::string handle_restore_list() {
    std::ostringstream o; o << "["; IWbemServices* svc = wmi_connect(); if (!svc) { o << "]"; return o.str(); }
    IEnumWbemClassObject* en = nullptr; BSTR q = SysAllocString(L"SELECT SequenceNumber, Description, CreationTime FROM SystemRestore");
    if (SUCCEEDED(svc->ExecQuery(BSTR(L"WQL"), q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en))) {
        bool first = true; IWbemClassObject* obj = nullptr; ULONG u = 0;
        while (en && SUCCEEDED(en->Next(2000, 1, &obj, &u)) && u == 1) {
            VARIANT vSeq; VariantInit(&vSeq); VARIANT vDesc; VariantInit(&vDesc); VARIANT vTime; VariantInit(&vTime);
            obj->Get(L"SequenceNumber", 0, &vSeq, nullptr, nullptr); obj->Get(L"Description", 0, &vDesc, nullptr, nullptr); obj->Get(L"CreationTime", 0, &vTime, nullptr, nullptr);
            std::wstring desc = (vDesc.vt == VT_BSTR) ? std::wstring(vDesc.bstrVal, SysStringLen(vDesc.bstrVal)) : L"";
            std::wstring tm = (vTime.vt == VT_BSTR) ? std::wstring(vTime.bstrVal, SysStringLen(vTime.bstrVal)) : L"";
            long seq = (vSeq.vt == VT_I4) ? vSeq.lVal : 0;
            if (!first) o << ","; first = false;
            o << "{\"seq\":" << seq << ",\"desc\":" << json_str(wide_to_utf8(desc)) << ",\"time\":" << json_str(wide_to_utf8(tm)) << "}";
            VariantClear(&vSeq); VariantClear(&vDesc); VariantClear(&vTime); obj->Release();
        }
        en->Release();
    }
    SysFreeString(q); svc->Release(); o << "]"; return o.str();
}

static std::string handle_restore_create(const std::string& body) {
    std::string desc = "WinClean restore point";
    size_t p = body.find("\"desc\"");
    if (p != std::string::npos) { p = body.find(':', p); if (p != std::string::npos) { p = body.find('"', p); if (p != std::string::npos) { size_t e = body.find('"', p + 1); if (e != std::string::npos) desc = body.substr(p + 1, e - p - 1); } } }
    std::wstring wdesc = utf8_to_wide(desc);
    IWbemServices* svc = wmi_connect(L"ROOT\\DEFAULT"); if (!svc) return "{\"ok\":false,\"err\":\"wmi init failed\"}";
    IWbemClassObject* cls = nullptr; BSTR bcls = SysAllocString(L"SystemRestore");
    HRESULT hr = svc->GetObject(bcls, 0, nullptr, &cls, nullptr); SysFreeString(bcls);
    if (FAILED(hr) || !cls) { svc->Release(); return "{\"ok\":false,\"err\":\"class not found\"}"; }
    IWbemClassObject* in = nullptr; hr = cls->GetMethod(L"CreateRestorePoint", 0, &in, nullptr);
    if (FAILED(hr) || !in) { cls->Release(); svc->Release(); return "{\"ok\":false,\"err\":\"method not found\"}"; }
    IWbemClassObject* inst = nullptr; in->SpawnInstance(0, &inst);
    VARIANT vDesc; VariantInit(&vDesc); vDesc.vt = VT_BSTR; vDesc.bstrVal = SysAllocString(wdesc.c_str()); inst->Put(L"Description", 0, &vDesc, 0); VariantClear(&vDesc);
    VARIANT vType; VariantInit(&vType); vType.vt = VT_I4; vType.lVal = 0; inst->Put(L"RestorePointType", 0, &vType, 0); VariantClear(&vType);
    VARIANT vEvt; VariantInit(&vEvt); vEvt.vt = VT_I4; vEvt.lVal = 100; inst->Put(L"EventType", 0, &vEvt, 0); VariantClear(&vEvt);
    BSTR mname = SysAllocString(L"CreateRestorePoint"); IWbemClassObject* out = nullptr;
    hr = svc->ExecMethod(BSTR(L"SystemRestore"), mname, 0, nullptr, inst, &out, nullptr);
    SysFreeString(mname); bool ok = SUCCEEDED(hr);
    if (out) out->Release(); inst->Release(); in->Release(); cls->Release(); svc->Release();
    add_audit(std::string("RestorePoint: ") + (ok ? "created" : "failed"));
    return ok ? "{\"ok\":true}" : "{\"ok\":false,\"err\":\"exec failed\"}";
}

// === ОЧИСТКА ===
static std::wstring expand_env(const std::wstring& s) {
    wchar_t buf[1024]; DWORD n = ExpandEnvironmentStringsW(s.c_str(), buf, 1024);
    if (n == 0 || n > 1024) return s;
    return std::wstring(buf, n - 1);
}

static bool path_in_allowlist(const std::wstring& path) {
    std::wstring p = lower_wide(path);
    for (auto& c : p) if (c == L'/') c = L'\\';
    while (p.find(L"\\\\") != std::wstring::npos) p.replace(p.find(L"\\\\"), 2, L"\\");
    if (!p.empty() && p.back() != L'\\') p += L'\\';

    auto starts = [&](const std::wstring& root) -> bool {
        std::wstring r = lower_wide(root);
        for (auto& c : r) if (c == L'/') c = L'\\';
        while (r.find(L"\\\\") != std::wstring::npos) r.replace(r.find(L"\\\\"), 2, L"\\");
        if (!r.empty() && r.back() != L'\\') r += L'\\';
        return p.rfind(r, 0) == 0;
        };

    static const std::vector<std::wstring> ALLOWED = {
        L"C:\\Windows\\Temp\\Logs", L"C:\\Windows\\SoftwareDistribution\\Download", L"C:\\Windows\\WinSxS\\Backup",
        L"C:\\ProgramData\\Logs\\Diagnostics", L"C:\\Windows\\Prefetch", L"C:\\ProgramData\\Microsoft\\Windows\\WER",
        L"C:\\Windows\\Logs\\CBS", L"C:\\Windows\\Logs\\DISM", L"C:\\Windows\\Logs\\WindowsUpdate",
        L"C:\\Windows\\SoftwareDistribution\\DeliveryOptimization", L"C:\\Windows\\SoftwareDistribution", L"C:\\Windows\\System32\\catroot2",
    };
    for (auto& a : ALLOWED) if (starts(a)) return true;

    wchar_t tmp[MAX_PATH] = { 0 }; if (GetTempPathW(MAX_PATH, tmp)) if (starts(tmp)) return true;
    wchar_t* local = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local))) {
        std::wstring b1 = std::wstring(local) + L"\\Temp", b2 = std::wstring(local) + L"\\D3DSCache", b3 = std::wstring(local) + L"\\Browser\\Cache",
            b4 = std::wstring(local) + L"\\Microsoft\\Windows\\WER", b5 = std::wstring(local) + L"\\Microsoft\\Windows\\Explorer",
            b6 = std::wstring(local) + L"\\Microsoft\\Windows\\INetCache";
        CoTaskMemFree(local);
        if (starts(b1)) return true; if (starts(b2)) return true; if (starts(b3)) return true;
        if (starts(b4)) return true; if (starts(b5)) return true; if (starts(b6)) return true;
    }
    return false;
}

static uint64_t dir_count_items(const std::wstring& dir) {
    uint64_t n = 0; std::error_code ec;
    for (auto& e : fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) break; n++;
    }
    return n;
}

static uint64_t dir_size_bytes(const std::wstring& dir) {
    uint64_t total = 0; std::error_code ec;
    for (auto& e : fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) break; std::error_code ec2;
        if (e.is_regular_file(ec2)) total += e.file_size(ec2);
    }
    return total;
}

static uint64_t delete_dir_contents(const std::wstring& dir) {
    std::error_code ec0;
    uint64_t before = dir_size_bytes(dir);
    fs::remove_all(dir, ec0);
    return before;
}

static std::map<std::string, std::vector<std::wstring>> module_paths() {
    std::map<std::string, std::vector<std::wstring>> m;
    m["temp_user"] = { L"%TEMP%" };
    m["temp_sys"] = { L"C:\\Windows\\Temp\\Logs" };
    m["browsers"] = { L"%LOCALAPPDATA%\\Browser\\Cache" };
    m["shaders"] = { L"%LOCALAPPDATA%\\D3DSCache" };
    m["logs"] = { L"C:\\ProgramData\\Logs\\Diagnostics" };
    m["wu"] = { L"C:\\Windows\\SoftwareDistribution\\Download" };
    m["winsxs"] = { L"C:\\Windows\\WinSxS\\Backup" };
    m["prefetch"] = { L"C:\\Windows\\Prefetch" };
    m["wer"] = { L"C:\\ProgramData\\Microsoft\\Windows\\WER", L"%LOCALAPPDATA%\\Microsoft\\Windows\\WER" };
    m["thumbcache"] = { L"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer" };
    m["inetcache"] = { L"%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache" };
    m["windows_logs"] = { L"C:\\Windows\\Logs\\CBS", L"C:\\Windows\\Logs\\DISM", L"C:\\Windows\\Logs\\WindowsUpdate" };
    m["delivery_opt"] = { L"C:\\Windows\\SoftwareDistribution\\DeliveryOptimization" };
    m["wu_deep"] = { L"C:\\Windows\\SoftwareDistribution", L"C:\\Windows\\System32\\catroot2" };
    m["hibernation"] = {};
    m["winsxs_dism"] = {};
    return m;
}

static std::string handle_clean(const Request& r) {
    bool dry = (r.query.find("dry=1") != std::string::npos);
    std::string module_id;
    {
        size_t p = r.body.find("\"module_id\"");
        if (p != std::string::npos) { p = r.body.find(':', p); if (p != std::string::npos) { p = r.body.find('"', p); if (p != std::string::npos) { size_t e = r.body.find('"', p + 1); if (e != std::string::npos) module_id = r.body.substr(p + 1, e - p - 1); } } }
    }
    if (module_id.empty()) return "{\"ok\":false,\"err\":\"module_id required\"}";
    auto all = module_paths(); auto it = all.find(module_id);
    if (it == all.end()) { add_audit("Clean rejected: unknown module " + module_id); return "{\"ok\":false,\"err\":\"unknown module\"}"; }

    if (module_id == "hibernation") { run_hidden(L"powercfg /hibernate off"); add_audit("Hibernation off"); return "{\"ok\":true,\"bytes\":0,\"count\":0,\"note\":\"hibernation off\"}"; }
    if (module_id == "wu_deep") {
        run_hidden(L"net stop wuauserv"); run_hidden(L"net stop bits");
        std::error_code ec; fs::remove_all(L"C:\\Windows\\SoftwareDistribution", ec); fs::remove_all(L"C:\\Windows\\System32\\catroot2", ec);
        run_hidden(L"net start wuauserv"); run_hidden(L"net start bits");
        add_audit("WU deep clean"); return "{\"ok\":true,\"bytes\":0,\"count\":0,\"note\":\"wu_deep done\"}";
    }
    if (module_id == "delivery_opt") { run_hidden(L"powershell -NoProfile -Command \"Delete-DeliveryOptimizationCache -Force\""); add_audit("DeliveryOptimization cache cleared"); return "{\"ok\":true,\"bytes\":0,\"count\":0,\"note\":\"delivery_opt done\"}"; }
    if (module_id == "winsxs_dism") { run_hidden(L"Dism.exe /Online /Cleanup-Image /StartComponentCleanup"); add_audit("DISM StartComponentCleanup"); return "{\"ok\":true,\"bytes\":0,\"count\":0,\"note\":\"dism done\"}"; }

    std::vector<std::wstring> paths;
    for (auto& raw : it->second) {
        std::wstring p = expand_env(raw); for (auto& c : p) if (c == L'/') c = L'\\';
        if (!path_in_allowlist(p)) { add_audit("Clean rejected: path not allowed: " + wide_to_utf8(p)); return "{\"ok\":false,\"err\":\"path not in allowlist\"}"; }
        paths.push_back(p);
    }

    if (dry) {
        uint64_t total = 0, totalCount = 0;
        std::ostringstream items; items << "["; bool first = true;
        for (auto& p : paths) {
            uint64_t sz = 0, cnt = 0; std::error_code ec;
            if (fs::exists(p, ec)) { sz = dir_size_bytes(p); cnt = dir_count_items(p); }
            total += sz; totalCount += cnt;
            if (!first) items << ","; first = false;
            items << "{\"path\":" << json_str(wide_to_utf8(p)) << ",\"bytes\":" << sz << ",\"count\":" << cnt << "}";
        }
        items << "]";
        std::ostringstream o;
        o << "{\"ok\":true,\"dry\":true,\"module_id\":" << json_str(module_id) << ",\"bytes\":" << total << ",\"count\":" << totalCount << ",\"items\":" << items.str() << "}";
        return o.str();
    }

    std::string rp = handle_restore_create("{\"desc\":\"Before WinClean " + module_id + "\"}");
    uint64_t freed = 0, removedCount = 0;
    for (auto& p : paths) { std::error_code ec; if (fs::exists(p, ec)) { removedCount += dir_count_items(p); freed += delete_dir_contents(p); } }
    add_audit("Clean " + module_id + ": freed " + std::to_string(freed) + " bytes, removed " + std::to_string(removedCount) + " items");
    std::ostringstream o;
    o << "{\"ok\":true,\"dry\":false,\"module_id\":" << json_str(module_id) << ",\"bytes\":" << freed << ",\"count\":" << removedCount << ",\"restore_point\":" << rp << "}";
    return o.str();
}

// === АВТООЧИСТКА ПО ТАЙМЕРУ ===
static void auto_clean_thread() {
    while (true) {
        std::this_thread::sleep_for(std::chrono::minutes(g_state.auto_clean.interval_minutes));
        if (g_state.auto_clean.enabled) {
            add_audit("AutoClean: started scheduled cleaning");
            std::vector<std::string> safe_modules = { "temp_user", "temp_sys", "browsers", "shaders", "logs", "prefetch", "wer", "thumbcache", "inetcache" };
            for (const auto& mod : safe_modules) {
                Request fake_req; fake_req.method = "POST"; fake_req.path = "/clean"; fake_req.body = "{\"module_id\":\"" + mod + "\"}";
                handle_clean(fake_req);
            }
            add_audit("AutoClean: finished scheduled cleaning");
        }
    }
}

static std::string handle_autoclean_config(const std::string& body) {
    size_t p_en = body.find("\"enabled\"");
    size_t p_int = body.find("\"interval_minutes\"");

    if (p_en != std::string::npos) {
        g_state.auto_clean.enabled = (body.find("true", p_en) != std::string::npos);
    }
    if (p_int != std::string::npos) {
        size_t colon = body.find(':', p_int);
        if (colon != std::string::npos) {
            g_state.auto_clean.interval_minutes = std::atoi(body.c_str() + colon + 1);
            if (g_state.auto_clean.interval_minutes < 15) g_state.auto_clean.interval_minutes = 15;
        }
    }

    std::ofstream out(config_path());
    out << "{\"enabled\":" << (g_state.auto_clean.enabled ? "true" : "false")
        << ",\"interval_minutes\":" << g_state.auto_clean.interval_minutes << "}";

    add_audit(std::string("AutoClean config updated: enabled=") + (g_state.auto_clean.enabled ? "true" : "false") + ", interval=" + std::to_string(g_state.auto_clean.interval_minutes) + "min");
    return "{\"ok\":true,\"enabled\":" + std::string(g_state.auto_clean.enabled ? "true" : "false") + ",\"interval_minutes\":" + std::to_string(g_state.auto_clean.interval_minutes) + "}";
}

static std::string handle_gaming(const std::string& body) {
    bool on = (body.find("\"on\":true") != std::string::npos) || (body.find("\"on\": true") != std::string::npos);
    if (on) {
        run_hidden(L"reg add HKLM\\SOFTWARE\\GameConfigStore /v GameDVR_Enabled /t REG_DWORD /d 0 /f");
        run_hidden(L"reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\GameDVR /v AppCaptureEnabled /t REG_DWORD /d 0 /f");
        run_hidden(L"reg add HKLM\\SOFTWARE\\Microsoft\\GameBar /v UseNexusForGameBarEnabled /t REG_DWORD /d 0 /f");
        run_hidden(L"powercfg /setacvalueindex scheme_current 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0");
        run_hidden(L"powercfg /setactive scheme_current");
        run_hidden(L"sc stop SysMain"); run_hidden(L"sc stop WSearch");
        add_audit("Gaming mode: on"); return "{\"ok\":true}";
    }
    else {
        run_hidden(L"reg add HKLM\\SOFTWARE\\GameConfigStore /v GameDVR_Enabled /t REG_DWORD /d 1 /f");
        run_hidden(L"reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\GameDVR /v AppCaptureEnabled /t REG_DWORD /d 1 /f");
        run_hidden(L"reg add HKLM\\SOFTWARE\\Microsoft\\GameBar /v UseNexusForGameBarEnabled /t REG_DWORD /d 1 /f");
        run_hidden(L"sc start SysMain"); run_hidden(L"sc start WSearch");
        add_audit("Gaming mode: off"); return "{\"ok\":true}";
    }
}

static std::string handle_audit_get() {
    std::lock_guard<std::mutex> lk(g_state.audit_mu);
    std::ostringstream o; o << "["; bool first = true;
    for (auto& e : g_state.audit) { if (!first) o << ","; first = false; o << "{\"ts\":" << e.ts << ",\"msg\":" << json_str(e.msg) << "}"; }
    o << "]"; return o.str();
}

static std::string extract_json_string(const std::string& body, const std::string& key) {
    std::string pat = "\"" + key + "\""; size_t p = body.find(pat); if (p == std::string::npos) return {};
    p = body.find(':', p); if (p == std::string::npos) return {};
    p = body.find('"', p); if (p == std::string::npos) return {};
    p++; std::string out;
    while (p < body.size()) {
        char c = body[p++];
    if (c == '\\' && p < body.size()) { char n = body[p++]; switch (n) { case 'n': out += '\n'; break; case 'r': out += '\r'; break; case 't': out += '\t'; break; case '"': out += '"'; break; case '\\': out += '\\'; break; default: out += n; } }
                                                                                 else if (c == '"') break; else out += c;
    }
    return out;
}

static std::string handle_audit_post(const std::string& body) {
    std::string msg = extract_json_string(body, "msg"); if (msg.empty()) return "{\"err\":\"empty msg\"}";
    AuditEntry e{ (uint64_t)std::time(nullptr), msg }; { std::lock_guard<std::mutex> lk(g_state.audit_mu); g_state.audit.push_back(e); }
    std::ostringstream o; o << "{\"ts\":" << e.ts << ",\"msg\":" << json_str(e.msg) << "}"; return o.str();
}

static std::string handle_token_set(const std::string& body) {
    std::string t = extract_json_string(body, "token"); if (t.size() < 16) return "{\"ok\":false,\"err\":\"token too short\"}";
    g_state.token = t; std::wstring p = token_path(); std::ofstream out(p); out << t; return "{\"ok\":true}";
}

static std::string route(const Request& r, int& code) {
    code = 200; if (r.method == "OPTIONS") { code = 204; return {}; }
    bool needs_auth = !(r.path == "/health" || r.path == "/token-set");
    if (needs_auth && !check_auth(r)) { code = 401; return "{\"err\":\"unauthorized\"}"; }

    if (r.method == "GET" && r.path == "/health") return handle_health();
    if (r.method == "GET" && r.path == "/disk") return handle_disk();
    if (r.method == "GET" && r.path == "/memory") return handle_memory();
    if (r.method == "GET" && r.path == "/cpu") return handle_cpu();
    if (r.method == "GET" && r.path == "/startup") return handle_startup();
    if (r.method == "GET" && r.path == "/software") return handle_software();
    if (r.method == "GET" && r.path == "/restore") return handle_restore_list();
    if (r.method == "POST" && r.path == "/restore") return handle_restore_create(r.body);
    if (r.method == "POST" && r.path == "/clean") return handle_clean(r);
    if (r.method == "POST" && r.path == "/gaming") return handle_gaming(r.body);
    if (r.method == "POST" && r.path == "/autoclean") return handle_autoclean_config(r.body);
    if (r.method == "GET" && r.path == "/audit") return handle_audit_get();
    if (r.method == "POST" && r.path == "/audit") return handle_audit_post(r.body);
    if (r.method == "POST" && r.path == "/token-set") return handle_token_set(r.body);

    code = 404; return "{\"err\":\"not found\"}";
}

static void handle_client(SOCKET s) {
    Request r; if (!read_request(s, r)) { closesocket(s); return; }
    int code = 200; std::string body = route(r, code);
    std::string resp = (code == 204) ? make_204() : make_response(code, body);
    send(s, resp.data(), (int)resp.size(), 0); closesocket(s);
}

static void run_server() {
    WSADATA wsa; if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { std::cerr << "WSAStartup failed\n"; return; }
    SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock == INVALID_SOCKET) { std::cerr << "socket failed\n"; WSACleanup(); return; }
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); addr.sin_port = htons(8765);
    if (bind(listenSock, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) { std::cerr << "bind failed: " << WSAGetLastError() << "\n"; closesocket(listenSock); WSACleanup(); return; }
    if (listen(listenSock, 16) == SOCKET_ERROR) { std::cerr << "listen failed\n"; closesocket(listenSock); WSACleanup(); return; }
    while (true) { SOCKET c = accept(listenSock, nullptr, nullptr); if (c == INVALID_SOCKET) continue; std::thread(handle_client, c).detach(); }
    closesocket(listenSock); WSACleanup();
}

// === SERVICE CONTROL ===
static SERVICE_STATUS g_svc_status{};
static SERVICE_STATUS_HANDLE g_svc_handle = nullptr;
static HANDLE g_stop_event = nullptr;

static void WINAPI svc_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_svc_status.dwCurrentState = SERVICE_STOP_PENDING; SetServiceStatus(g_svc_handle, &g_svc_status);
        if (g_stop_event) SetEvent(g_stop_event);
    }
}

static void WINAPI svc_main(DWORD argc, LPWSTR* argv) {
    (void)argc; (void)argv;
    g_svc_handle = RegisterServiceCtrlHandlerW(L"WinCleanAgent", svc_ctrl_handler); if (!g_svc_handle) return;
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svc_status.dwCurrentState = SERVICE_RUNNING; SetServiceStatus(g_svc_handle, &g_svc_status);
    g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    std::thread([]() {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        g_state.token = load_or_create_token();
        g_state.lang = get_system_lang();

        std::ifstream cfg(config_path());
        if (cfg) {
            std::string content((std::istreambuf_iterator<char>(cfg)), std::istreambuf_iterator<char>());
            size_t p_en = content.find("\"enabled\"");
            size_t p_int = content.find("\"interval_minutes\"");
            if (p_en != std::string::npos) g_state.auto_clean.enabled = (content.find("true", p_en) != std::string::npos);
            if (p_int != std::string::npos) {
                size_t colon = content.find(':', p_int);
                if (colon != std::string::npos) g_state.auto_clean.interval_minutes = std::atoi(content.c_str() + colon + 1);
            }
        }
        else {
            g_state.auto_clean.enabled = false;
            g_state.auto_clean.interval_minutes = 60;
        }

        secure_paths();
        run_server();
        }).detach();

    std::thread(auto_clean_thread).detach();

    WaitForSingleObject(g_stop_event, INFINITE);
    g_svc_status.dwCurrentState = SERVICE_STOPPED; SetServiceStatus(g_svc_handle, &g_svc_status);
}

// Прототипы для wmain
static void secure_paths();
static void auto_clean_thread();
static void check_for_updates();

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);

    if (argc >= 2 && std::wstring(argv[1]) == L"--service") {
        SERVICE_TABLE_ENTRYW table[] = { { (LPWSTR)L"WinCleanAgent", svc_main },{ nullptr, nullptr } };
        StartServiceCtrlDispatcherW(table);
        return 0;
    }

    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    g_state.token = load_or_create_token();
    g_state.lang = get_system_lang();

    // ИСПРАВЛЕННЫЙ БЛОК ЧТЕНИЯ КОНФИГА (Замените старый код на этот)
    {
        std::ifstream cfg(config_path());
        if (cfg.is_open()) {
            std::string content;
            std::string line;
            while (std::getline(cfg, line)) {
                content += line + "\n";
            }

            size_t p_en = content.find("\"enabled\"");
            size_t p_int = content.find("\"interval_minutes\"");

            if (p_en != std::string::npos)
                g_state.auto_clean.enabled = (content.find("true", p_en) != std::string::npos);

            if (p_int != std::string::npos) {
                size_t colon = content.find(':', p_int);
                if (colon != std::string::npos)
                    g_state.auto_clean.interval_minutes = std::atoi(content.c_str() + colon + 1);
            }
        }
        else {
            g_state.auto_clean.enabled = false;
            g_state.auto_clean.interval_minutes = 60;
        }
    }

    secure_paths();

    // Проверка обновлений в отдельном потоке
    std::thread(check_for_updates).detach();

    std::wcout << L"WinClean agent " << utf8_to_wide(APP_VERSION) << L" listening on http://127.0.0.1:8765\n";
    std::wcout << L"Token file: " << token_path() << L"\n";
    std::cout << "Token: " << g_state.token << "\n";
    std::cout << "Language: " << (g_state.lang == RU ? "ru" : (g_state.lang == UA ? "ua" : "en")) << "\n";

    std::thread(auto_clean_thread).detach();

    run_server();
    return 0;
}
