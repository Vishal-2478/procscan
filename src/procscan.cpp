// ProcScan - process injection & API hook detector (Windows, x64 build)
// Build (x64 Native Tools prompt):  build.bat   (or: cl /std:c++17 /EHsc /O2 src\procscan.cpp)
// Run as Administrator:               procscan.exe        (all processes)
//                                     procscan.exe 1234   (one PID)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "../third_party/json.hpp"

#pragma comment(lib, "wintrust.lib")

using json = nlohmann::json;

// ------------------------------------------------------------------ small helpers
struct Handle {                                  // RAII: CloseHandle always runs
    HANDLE h{nullptr};
    explicit Handle(HANDLE x = nullptr) : h(x) {}
    ~Handle() { if (ok()) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool ok() const { return h && h != INVALID_HANDLE_VALUE; }
    operator HANDLE() const { return h; }
};

static std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)towlower(c); });
    return s;
}
static std::string hex(ULONGLONG v) {
    char b[32];
    snprintf(b, sizeof(b), "0x%llx", v);
    return b;
}
static std::string bytesHex(const std::vector<BYTE>& v, size_t from, size_t to) {
    std::string s;
    char b[4];
    for (size_t i = from; i < to && i < v.size(); i++) { snprintf(b, sizeof(b), "%02X ", v[i]); s += b; }
    if (!s.empty()) s.pop_back();
    return s;
}

// ------------------------------------------------------------------ 1. privilege
bool EnableDebugPrivilege() {
    HANDLE t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return false;
    Handle token(t);
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) return false;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    return GetLastError() == ERROR_SUCCESS;        // ERROR_NOT_ALL_ASSIGNED = not admin
}

// ------------------------------------------------------------------ 2. memory scan
const DWORD EXEC_MASK = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
const std::set<std::wstring> JIT_HOSTS = {L"chrome.exe", L"msedge.exe", L"firefox.exe", L"java.exe",
                                          L"javaw.exe", L"node.exe", L"powershell.exe", L"code.exe"};

void ScanMemory(HANDLE proc, bool jitHost, json& findings) {
    MEMORY_BASIC_INFORMATION mbi{};
    BYTE* addr = nullptr;
    while (VirtualQueryEx(proc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        bool exec = (mbi.Protect & EXEC_MASK) != 0;
        if (mbi.State == MEM_COMMIT && exec && mbi.Type != MEM_IMAGE) {
            bool rwx = (mbi.Protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            BYTE hdr[2]{};
            SIZE_T got = 0;
            bool mz = ReadProcessMemory(proc, mbi.BaseAddress, hdr, 2, &got) && got == 2 &&
                      hdr[0] == 'M' && hdr[1] == 'Z';
            std::string severity = (rwx || mz) ? "high" : (jitHost ? "low" : "medium");
            findings.push_back({{"type", "unbacked_executable_memory"},
                                {"address", hex((ULONGLONG)mbi.BaseAddress)},
                                {"size", (ULONGLONG)mbi.RegionSize},
                                {"protect", hex(mbi.Protect)},
                                {"memory_type", mbi.Type == MEM_PRIVATE ? "MEM_PRIVATE" : "MEM_MAPPED"},
                                {"rwx", rwx},
                                {"mz_header", mz},
                                {"severity", severity}});
        }
        BYTE* next = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;                    // safety: never loop backwards
        addr = next;
    }
}

// ------------------------------------------------------------------ 3. modules + signatures
struct Module { ULONGLONG base; DWORD size; std::wstring name, path; };

std::vector<Module> ListModules(DWORD pid) {
    std::vector<Module> mods;
    HANDLE s;
    do {   // can fail with ERROR_BAD_LENGTH while the process is loading DLLs: retry
        s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    } while (s == INVALID_HANDLE_VALUE && GetLastError() == ERROR_BAD_LENGTH);
    Handle snap(s);
    if (!snap.ok()) return mods;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    for (BOOL ok = Module32FirstW(snap, &me); ok; ok = Module32NextW(snap, &me))
        mods.push_back({(ULONGLONG)me.modBaseAddr, me.modBaseSize, me.szModule, me.szExePath});
    return mods;
}

static LONG RunWinVerifyTrust(WINTRUST_DATA& wd) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(nullptr, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;       // free the state WinVerifyTrust allocated
    WinVerifyTrust(nullptr, &action, &wd);
    return r;
}

LONG VerifyEmbedded(const std::wstring& path) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{};
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    return RunWinVerifyTrust(wd);
}

// Most Windows DLLs are catalog-signed: the signature lives in a .cat file, not in the DLL.
LONG VerifyCatalog(const std::wstring& path) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, 0, nullptr));
    if (!file.ok()) return TRUST_E_NOSIGNATURE;
    const wchar_t* algorithms[] = {L"SHA256", nullptr};   // nullptr = SHA1 for older catalogs
    for (const wchar_t* alg : algorithms) {
        HCATADMIN admin = nullptr;
        GUID driverAction = DRIVER_ACTION_VERIFY;
        if (!CryptCATAdminAcquireContext2(&admin, &driverAction, alg, nullptr, 0)) continue;
        LONG result = TRUST_E_NOSIGNATURE;
        DWORD cb = 0;
        SetFilePointer(file, 0, nullptr, FILE_BEGIN);
        CryptCATAdminCalcHashFromFileHandle2(admin, file, &cb, nullptr, 0);   // get size
        std::vector<BYTE> hash(cb);
        if (cb && CryptCATAdminCalcHashFromFileHandle2(admin, file, &cb, hash.data(), 0)) {
            HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), cb, 0, nullptr);
            if (cat) {
                CATALOG_INFO ci{};
                ci.cbStruct = sizeof(ci);
                if (CryptCATCatalogInfoFromContext(cat, &ci, 0)) {
                    std::wstring tag;                  // member tag = hash as uppercase hex
                    wchar_t b[3];
                    for (BYTE x : hash) { swprintf(b, 3, L"%02X", x); tag += b; }
                    WINTRUST_CATALOG_INFO wci{};
                    wci.cbStruct = sizeof(wci);
                    wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                    wci.pcwszMemberFilePath = path.c_str();
                    wci.pcwszMemberTag = tag.c_str();
                    wci.pbCalculatedFileHash = hash.data();
                    wci.cbCalculatedFileHash = cb;
                    wci.hCatAdmin = admin;
                    WINTRUST_DATA wd{};
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.pCatalog = &wci;
                    result = RunWinVerifyTrust(wd);
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        if (result == ERROR_SUCCESS) return result;
    }
    return TRUST_E_NOSIGNATURE;
}

std::string SignatureStatus(const std::wstring& path) {
    LONG r = VerifyEmbedded(path);
    if (r == TRUST_E_NOSIGNATURE) r = VerifyCatalog(path);
    switch (r) {
        case ERROR_SUCCESS:          return "signed";
        case TRUST_E_NOSIGNATURE:    return "unsigned";
        case TRUST_E_BAD_DIGEST:     return "bad_digest (modified after signing)";
        case TRUST_E_EXPLICIT_DISTRUST: return "explicitly_distrusted";
        case CERT_E_UNTRUSTEDROOT:   return "untrusted_root";
        case TRUST_E_SUBJECT_NOT_TRUSTED: return "not_trusted";
        default:                     return "error_" + hex((ULONG)r);
    }
}

// ------------------------------------------------------------------ 4. PE parsing of the disk copy
struct PeFile {
    std::vector<BYTE> d;
    IMAGE_NT_HEADERS32* nt32{};
    IMAGE_NT_HEADERS64* nt64{};
    IMAGE_SECTION_HEADER* sec{};
    WORD nsec{};

    bool load(const std::wstring& path) {
        std::ifstream f(path.c_str(), std::ios::binary);
        if (!f) return false;
        d.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        if (d.size() < sizeof(IMAGE_DOS_HEADER)) return false;
        auto dos = (IMAGE_DOS_HEADER*)d.data();
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > d.size()) return false;
        auto nt = (IMAGE_NT_HEADERS32*)(d.data() + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) nt64 = (IMAGE_NT_HEADERS64*)nt;
        else nt32 = nt;
        sec = (IMAGE_SECTION_HEADER*)((BYTE*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
        nsec = nt->FileHeader.NumberOfSections;
        return (BYTE*)(sec + nsec) <= d.data() + d.size();
    }
    ULONGLONG imageBase() const { return nt64 ? nt64->OptionalHeader.ImageBase : nt32->OptionalHeader.ImageBase; }
    IMAGE_DATA_DIRECTORY dir(int i) const {
        return nt64 ? nt64->OptionalHeader.DataDirectory[i] : nt32->OptionalHeader.DataDirectory[i];
    }
    BYTE* at(DWORD rva) {                            // RVA -> pointer into the file bytes
        for (WORD i = 0; i < nsec; i++) {
            const auto& s = sec[i];
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + s.SizeOfRawData) {
                size_t off = (size_t)rva - s.VirtualAddress + s.PointerToRawData;
                return off < d.size() ? d.data() + off : nullptr;
            }
        }
        return nullptr;
    }
    IMAGE_SECTION_HEADER* find(const char* name) {
        for (WORD i = 0; i < nsec; i++)
            if (strncmp((const char*)sec[i].Name, name, IMAGE_SIZEOF_SHORT_NAME) == 0) return &sec[i];
        return nullptr;
    }
    std::vector<std::pair<DWORD, std::string>> exports() {   // (rva, name), sorted by rva
        std::vector<std::pair<DWORD, std::string>> out;
        auto dd = dir(IMAGE_DIRECTORY_ENTRY_EXPORT);
        auto ed = (IMAGE_EXPORT_DIRECTORY*)at(dd.VirtualAddress);
        if (!dd.VirtualAddress || !ed) return out;
        auto names = (DWORD*)at(ed->AddressOfNames);
        auto ords = (WORD*)at(ed->AddressOfNameOrdinals);
        auto funcs = (DWORD*)at(ed->AddressOfFunctions);
        if (!names || !ords || !funcs) return out;
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            const char* n = (const char*)at(names[i]);
            if (n && ords[i] < ed->NumberOfFunctions) out.push_back({funcs[ords[i]], n});
        }
        std::sort(out.begin(), out.end());
        return out;
    }
};

// ------------------------------------------------------------------ 5. inline hook detection
std::string ModuleForAddress(const std::vector<Module>& mods, ULONGLONG a) {
    for (const auto& m : mods)
        if (a >= m.base && a < m.base + m.size) return narrow(m.name);
    return "<no module: private memory>";
}

void CheckModuleText(HANDLE proc, const Module& mod, const std::vector<Module>& mods, json& findings) {
    PeFile pe;
    if (!pe.load(mod.path)) return;
    IMAGE_SECTION_HEADER* text = pe.find(".text");
    if (!text) return;
    DWORD size = std::min(text->Misc.VirtualSize, text->SizeOfRawData);
    if ((size_t)text->PointerToRawData + size > pe.d.size()) return;
    std::vector<BYTE> expected(pe.d.begin() + text->PointerToRawData,
                               pe.d.begin() + text->PointerToRawData + size);

    // Apply base relocations so the disk copy matches where the module is really loaded.
    LONGLONG delta = (LONGLONG)(mod.base - pe.imageBase());
    IMAGE_DATA_DIRECTORY rd = pe.dir(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if (delta != 0 && rd.VirtualAddress) {
        DWORD pos = 0;
        while (pos + sizeof(IMAGE_BASE_RELOCATION) <= rd.Size) {
            auto blk = (IMAGE_BASE_RELOCATION*)pe.at(rd.VirtualAddress + pos);
            if (!blk || blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
            DWORD count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto entries = (WORD*)(blk + 1);
            for (DWORD i = 0; i < count; i++) {
                WORD type = entries[i] >> 12;
                DWORD rva = blk->VirtualAddress + (entries[i] & 0xFFF);
                if (rva < text->VirtualAddress || rva >= text->VirtualAddress + size) continue;
                DWORD off = rva - text->VirtualAddress;
                if (type == IMAGE_REL_BASED_DIR64 && off + 8 <= size)
                    *(ULONGLONG*)&expected[off] += (ULONGLONG)delta;
                else if (type == IMAGE_REL_BASED_HIGHLOW && off + 4 <= size)
                    *(DWORD*)&expected[off] += (DWORD)delta;
            }
            pos += blk->SizeOfBlock;
        }
    }

    std::vector<BYTE> live(size);
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, (LPCVOID)(mod.base + text->VirtualAddress), live.data(), size, &got) || got != size)
        return;

    auto exports = pe.exports();
    for (DWORD i = 0; i < size;) {
        if (live[i] == expected[i]) { i++; continue; }
        DWORD start = i, last = i;                      // group differences less than 8 bytes apart
        while (i < size && i - last <= 8) { if (live[i] != expected[i]) last = i; i++; }
        DWORD end = last + 1;
        DWORD rva = text->VirtualAddress + start;

        std::string fn = "<unknown>";
        DWORD fnRva = 0;
        auto it = std::upper_bound(exports.begin(), exports.end(), rva,
                                   [](DWORD v, const std::pair<DWORD, std::string>& e) { return v < e.first; });
        if (it != exports.begin()) { --it; fn = it->second; fnRva = it->first; }

        json f = {{"type", "inline_hook"},
                  {"module", narrow(mod.name)},
                  {"function", fn},
                  {"offset_in_function", rva - fnRva},
                  {"address", hex(mod.base + rva)},
                  {"original_bytes", bytesHex(expected, start, end)},
                  {"current_bytes", bytesHex(live, start, end)},
                  {"severity", "high"}};
        ULONGLONG target = 0;
        if (live[start] == 0xE9 && start + 5 <= size)                                  // jmp rel32
            target = mod.base + rva + 5 + (LONGLONG)*(int32_t*)&live[start + 1];
        else if (start + 12 <= size && live[start] == 0x48 && live[start + 1] == 0xB8 &&
                 live[start + 10] == 0xFF && live[start + 11] == 0xE0)                  // mov rax, imm64; jmp rax
            target = *(ULONGLONG*)&live[start + 2];
        if (target) {
            f["jump_target"] = hex(target);
            f["jump_target_module"] = ModuleForAddress(mods, target);
        }
        findings.push_back(f);
    }
}

// ------------------------------------------------------------------ main
static void Usage() {
    std::wcerr << L"ProcScan - process injection & API hook detector\n"
               << L"usage: procscan.exe [pid] [-o report.json]\n"
               << L"  pid            scan only this process (default: all processes)\n"
               << L"  -o <file>      write the JSON report to a file (default: stdout)\n"
               << L"Run from an elevated (Administrator) prompt.\n";
}

int wmain(int argc, wchar_t** argv) {
    DWORD onlyPid = 0;
    std::wstring outPath;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"-h" || a == L"--help" || a == L"/?") { Usage(); return 0; }
        else if (a == L"-o" && i + 1 < argc) outPath = argv[++i];
        else if (iswdigit(a[0])) onlyPid = (DWORD)_wtoi(a.c_str());
        else { Usage(); return 1; }
    }

    json report = {{"tool", "ProcScan"}, {"debug_privilege", EnableDebugPrivilege()},
                   {"processes", json::array()}, {"skipped", json::array()}};
    std::map<std::wstring, std::string> sigCache;     // the same DLLs load everywhere: verify once
    std::map<std::string, int> counts;                // findings per type, for the summary

    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.ok()) { std::cerr << "snapshot failed: " << GetLastError() << "\n"; return 1; }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int scanned = 0;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        DWORD pid = pe.th32ProcessID;
        if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) continue;
        if (onlyPid && pid != onlyPid) continue;
        std::wstring exe = lower(pe.szExeFile);

        Handle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
        if (!proc.ok()) {
            report["skipped"].push_back({{"pid", pid}, {"name", narrow(pe.szExeFile)},
                                         {"error", GetLastError()}});   // 5 = access denied (often PPL)
            continue;
        }
        scanned++;
        json p = {{"pid", pid}, {"name", narrow(pe.szExeFile)}, {"findings", json::array()}};
        ScanMemory(proc, JIT_HOSTS.count(exe) > 0, p["findings"]);

        auto mods = ListModules(pid);
        for (const auto& m : mods) {
            std::wstring key = lower(m.path);
            if (!sigCache.count(key)) sigCache[key] = SignatureStatus(m.path);
            if (sigCache[key] != "signed")
                p["findings"].push_back({{"type", "unsigned_module"}, {"module", narrow(m.path)},
                                         {"status", sigCache[key]}, {"severity", "medium"}});
            if (lower(m.name) == L"ntdll.dll")          // both ntdlls in a WOW64 process
                CheckModuleText(proc, m, mods, p["findings"]);
        }
        for (const auto& f : p["findings"]) counts[f["type"].get<std::string>()]++;
        if (!p["findings"].empty()) report["processes"].push_back(p);
    }
    report["summary"] = {{"processes_scanned", scanned},
                         {"processes_skipped", report["skipped"].size()},
                         {"processes_with_findings", report["processes"].size()},
                         {"findings_by_type", counts}};

    std::string out = report.dump(2);
    if (outPath.empty()) {
        std::cout << out << std::endl;
    } else {
        std::ofstream f(outPath.c_str());
        if (!f) { std::cerr << "cannot write " << narrow(outPath) << "\n"; return 1; }
        f << out << std::endl;
    }
    // short human summary on stderr so stdout stays valid JSON
    std::cerr << "[ProcScan] scanned " << scanned << " processes, skipped "
              << report["skipped"].size() << ", with findings " << report["processes"].size() << "\n";
    for (const auto& kv : counts) std::cerr << "  " << kv.first << ": " << kv.second << "\n";
    return 0;
}
