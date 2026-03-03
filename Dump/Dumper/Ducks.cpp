#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <vector>
#include <string>
#include <thread>
#include <atomic>
#include <chrono>

struct PatternInfo {
    std::string name;
    std::string pattern;
};

struct ScanResult {
    std::string name;
    uintptr_t address;
    uintptr_t offset;
    bool found;
};

struct Chunk {
    uintptr_t base;
    SIZE_T size;
};

bool PatternToBytes(const std::string& pattern, std::vector<BYTE>& bytes, std::string& mask) {
    bytes.clear();
    mask.clear();
    size_t i = 0;
    while (i < pattern.size()) {
        if (pattern[i] == ' ') { i++; continue; }
        if (pattern[i] == '?') {
            bytes.push_back(0x00);
            mask += '?';
            i++;
            if (i < pattern.size() && pattern[i] == '?') i++;
        }
        else {
            if (i + 1 >= pattern.size()) return false;
            auto htoi = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int hi = htoi(pattern[i]), lo = htoi(pattern[i + 1]);
            if (hi == -1 || lo == -1) return false;
            bytes.push_back((BYTE)((hi << 4) | lo));
            mask += 'x';
            i += 2;
        }
    }
    return true;
}

uintptr_t ScanBuffer(const BYTE* buf, size_t bufSize,
    const BYTE* pat, const std::string& mask, size_t patSize) {
    if (bufSize < patSize) return 0;
    const size_t last = bufSize - patSize;
    for (size_t i = 0; i <= last; i++) {
        if (mask[0] == 'x' && buf[i] != pat[0]) continue;
        bool ok = true;
        for (size_t j = 1; j < patSize; j++) {
            if (mask[j] == 'x' && buf[i + j] != pat[j]) { ok = false; break; }
        }
        if (ok) return i;
    }
    return 0;
}

DWORD GetPidByName(const std::wstring& name) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W e{ sizeof(e) };
    if (Process32FirstW(snap, &e)) do {
        if (name == e.szExeFile) { pid = e.th32ProcessID; break; }
    } while (Process32NextW(snap, &e));
    CloseHandle(snap);
    return pid;
}

uintptr_t GetModBase(DWORD pid, const std::wstring& name) {
    uintptr_t base = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W e{ sizeof(e) };
    if (Module32FirstW(snap, &e)) do {
        if (name == e.szModule) { base = (uintptr_t)e.modBaseAddr; break; }
    } while (Module32NextW(snap, &e));
    CloseHandle(snap);
    return base;
}

SIZE_T GetModSize(DWORD pid, const std::wstring& name) {
    SIZE_T sz = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W e{ sizeof(e) };
    if (Module32FirstW(snap, &e)) do {
        if (name == e.szModule) { sz = e.modBaseSize; break; }
    } while (Module32NextW(snap, &e));
    CloseHandle(snap);
    return sz;
}

std::vector<Chunk> BuildChunks(HANDLE hProc, uintptr_t start, uintptr_t end) {
    std::vector<Chunk> chunks;
    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t cur = start;
    while (cur < end) {
        if (VirtualQueryEx(hProc, (LPCVOID)cur, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        if (mbi.State == MEM_COMMIT &&
            !(mbi.Protect & PAGE_GUARD) &&
            !(mbi.Protect & PAGE_NOACCESS) &&
            (uintptr_t)mbi.BaseAddress >= start &&
            (uintptr_t)mbi.BaseAddress < end)
        {
            uintptr_t rBase = (uintptr_t)mbi.BaseAddress;
            SIZE_T rSize = mbi.RegionSize;
            if (rBase + rSize > end) rSize = end - rBase;
            chunks.push_back({ rBase, rSize });
        }
        cur = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    }
    return chunks;
}

ScanResult ScanOne(HANDLE hProc, uintptr_t modBase,
    const std::vector<Chunk>& chunks,
    const PatternInfo& info) {
    ScanResult res{ info.name, 0, 0, false };
    std::vector<BYTE> pat;
    std::string mask;
    if (!PatternToBytes(info.pattern, pat, mask)) return res;
    for (const auto& c : chunks) {
        std::vector<BYTE> buf(c.size);
        SIZE_T read = 0;
        if (!ReadProcessMemory(hProc, (LPCVOID)c.base, buf.data(), c.size, &read) || read < pat.size())
            continue;
        uintptr_t hit = ScanBuffer(buf.data(), read, pat.data(), mask, pat.size());
        if (hit) {
            res.address = c.base + hit;
            res.offset = res.address - modBase;
            res.found = true;
            return res;
        }
    }
    return res;
}

int main() {
    std::wstring proc = L"RobloxPlayerBeta.exe";

    DWORD pid = GetPidByName(proc);
    if (!pid) {
        printf("Roblox not found\n");
        return 1;
    }

    uintptr_t base = GetModBase(pid, proc);
    if (!base) {
        printf("Failed to get module base\n");
        return 1;
    }

    SIZE_T sz = GetModSize(pid, proc);
    if (!sz) {
        printf("Failed to get module size\n");
        return 1;
    }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) {
        printf("Failed to open process\n");
        return 1;
    }

    std::vector<PatternInfo> patterns = {
        { "FireMouseClick", "48 89 5C 24 18 55 56 57 48 83 EC 70 49 8B F8 48 8B F1 33 ED 89 AC 24 98 00 00 00 F3 0F 10 81 ? ? ? ? 0F 2F C1 0F 86" },
        { "FireRightMouseClick", "48 89 5C 24 18 55 56 57 48 83 EC 70 49 8B F8 48 8B F1 33 ED 89 AC 24 98 00 00 00 F3 0F 10 81 ? ? ? ? 0F 2F C1 0F 86 5B" },
        { "FireMouseHoverEnter", "48 89 5C 24 08 48 89 6C 24 18 48 89 74 24 20 57 48 83 EC 70 48 8B FA 48 8B F1 33 ED 89 AC 24 88 00 00 00 48 85 D2" },
        { "FireMouseHoverLeave", "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 48 83 EC 70 48 8B FA 48 8B F1 33 ED 89 AC 24 80 00 00 00 48 8B 01" },
        { "FireTouchInterest", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 30 48 83 79 78 00 41 0F B6 F1 49 8B D8 4C 8B DA 48 8B F9 0F 84" },
        { "FireProximityPrompt", "40 55 53 56 57 41 54 41 56 41 57 48 8D 6C 24 D9 48 81 EC D0 00 00 00 4C 8B F1 E8 ? ? ? ? 48 8B F8 48 85 C0 0F 84" },
        { "IsLegalSendEvent", "48 83 EC 28 48 8B 89 10 2D 00 00 48 85 C9 74 11 E8 ? ? ? ? 83 F8 01 75 07 32 C0 48 83 C4 28 C3 B0 01" },
        { "Print", "48 89 54 24 10 4C 89 44 24 18 4C 89 4C 24 20 55 53 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 E1" },
        { "LuaVMLoad", "44 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 53 56 57 41 54 41 55 41 56 41 57 48 81 EC 50 01 00 00" },
        { "Luau_Execute", "48 89 5C 24 08 48 89 7C 24 10 48 8B 79 10 4C 8B CA 4C 8B 59 18 4C 8B D1 44 8B 47 20 48 8D 5F D8" },
        { "LuaA_toobject", "48 83 EC 28 4C 8D 15 ? ? ? ? 85 D2 7E 2B 4C 8B 41 20 49 8B C2 49 83 C0 F0 48 63 D2 48 C1 E2 04 4C 03 C2" },
        { "LuaD_throw", "48 83 EC 58 44 8B C2 48 8B D1 48 8D 4C 24 20 E8 ? ? ? ? 48 8D 15 ? ? ? ? 48 8D 4C 24 20 E8 ? ? ? ? CC" },
        { "LuaD_rawrunprotected", "48 89 4C 24 08 48 83 EC 38 48 8B C2 49 8B D0 FF 15 ? ? ? ? 33 C0 EB 04 8B 44 24 48 48 83 C4 38 C3" },
        { "LuaL_checklstring", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 63 FA 49 8B F0 48 8B D9 85 D2 7E 23 4C 8B 51 20 4C 8B CF 49 C1 E1 04 49 83 C2 F0 4D 03 D1" },
        { "luaF_freeproto", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 30 44 0F B6 4A 01 49 8B F0 4C 63 82 A0 00 00 00 48 8B DA 48 8B 52 28" },
        { "luaF_newproto", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 30 0F BE 15 ? ? ? ? 48 8B F9 0F B6 69 04 48 8B 71 28 85 D2" },
        { "luaG_runerrorL", "48 8B C4 48 89 50 10 4C 89 40 18 4C 89 48 20 53 48 81 EC 20 02 00 00 48 8B D9 4C 8D 48 18 4C 8B C2" },
        { "luaO_pushvfstring", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 4C 8B 49 28 49 8B F8 48 8B F2 48 8B D9 49 8B 41 38 49 39 41 40 72 07" },
        { "luaL_argerrorL", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 30 49 8B F8 8B F2 48 8B D9 E8 ? ? ? ? 44 8B C6 48 85 C0 74 29" },
        { "luaL_typeerrorL", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 30 49 8B E8 8B F2 48 8B D9 E8 ? ? ? ? 8B D6 48 8B CB" },
        { "luaL_findtable", "44 89 4C 24 20 4C 89 44 24 18 53 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 88 00 00 00 0F B6 41 02 49 8B E8 48 8B D9 A8 04 74 15 4C 8B 51 28" },
        { "luaL_where", "55 56 57 41 54 41 55 41 56 41 57 48 81 EC 88 01 00 00 45 33 FF 4C 63 CA 4C 8D 15 ? ? ? ? 48 8B D9 41 8B EF 85 D2" },
        { "luaL_register", "48 89 5C 24 08 4C 89 44 24 18 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 50 4D 8B E8 4C 8B E2 48 8B D9 49 BE AB AA AA AA" },
        { "luaT_objtypename", "48 83 EC 28 E8 ? ? ? ? 48 83 C0 18 48 83 C4 28 C3" },
        { "luaD_growstack", "40 53 56 48 83 EC 78 48 8B D9 8B 0A 8D 43 48 2B 43 48 3B C8 7F 0A 8D 43 48 2B 43 48 03 C0 EB 09" },
        { "lua_rawcheckstack", "89 54 24 10 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 48 4C 8B 41 30 8B C2 4C 2B 41 18 48 8B D9" },
        { "Lua_xmove", "48 83 EC 08 4C 8B D1 48 3B CA 74 67 0F B6 42 02 48 89 1C 24 A8 04 74 15 4C 8B 4A 28 24 FB 88 42 02" },
        { "luaM_free", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 30 48 8B 79 28 49 8D 40 FF 41 0F B6 F1 49 8B D8 4C 8B D2 48 3D 00 04 00 00" },
        { "luaM_freegco", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 30 48 8B 59 28 49 8B F8 41 0F B6 F1 4C 8B C2 4C 8B D9 48 8D 47 FF 48 3D 00 04" },
        { "luaM_visitgco", "40 56 41 54 41 55 48 83 EC 30 48 8B 41 28 4D 8B E0 4C 8B EA 48 8B B0 C0 01 00 00 48 85 F6 0F 84" },
        { "luaM_toobig", "48 83 EC 28 48 8D 05 ? ? ? ? 48 89 44 24 38 48 8B 54 24 38 48 81 EA 3C 16 47 00 E8 ? ? ? ? CC" },
        { "pseudo2addr", "41 B9 EE D8 FF FF 4C 8B C1 41 3B D1 0F 84 88 00 00 00 81 FA EF D8 FF FF 74 45 81 FA F0 D8 FF FF 74 32" },
        { "LuaC_Step", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC 30 48 8B 59 28 B8 1F 85 EB 51 0F B6 F2" },
        { "auxopen", "48 89 5C 24 18 48 89 74 24 20 57 41 54 41 55 41 56 41 57 48 83 EC 50 4C 8B 51 28 4D 8B F9 4D 8B E8 4C 8B E2 48 8B D9" },
        { "freeclasspage", "48 83 EC 38 4D 8B D1 4C 8B D9 4D 8B 49 08 4D 85 C9 74 06 49 8B 02 49 89 01 4D 8B 0A 4D 85 C9 74 0A 49 8B 42 08 49 89 41 08 EB 16" },
        { "newgcoblock", "40 53 48 83 EC 30 4C 63 CA 48 8B 51 28 4A 8D 1C CA 4C 8B 83 D0 01 00 00 4D 85 C0 75 14 48 81 C2 D0 01 00 00 C6 44 24 20 01" },
        { "newpage", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 30 48 8B F1 49 63 E8 48 8B 49 28 41 8B F9 48 8B DA 4C 8B CD" },
        { "newclasspage", "48 89 5C 24 08 57 48 83 EC 30 48 8B FA 41 0F B6 D9 4D 8B D8 48 8D 05 ? ? ? ? 41 B8 E8 3F 00 00 BA E8 7F 00 00" },
        { "freeblock", "48 83 EC 38 4C 8B 51 28 49 83 E8 08 44 8B CA 4C 8B D9 49 8B 10 48 83 7A 28 00 75 27 83 7A 30 00 7D 21" },
        { "currfuncname", "48 89 5C 24 08 57 48 83 EC 20 48 8B 41 10 48 8B F9 48 3B 41 78 76 4E 48 8B 40 18 48 8B 00 48 85 C0 74 42 80 78 03 00" },
        { "GetGlobalState", "48 89 5C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 E0 48 81 EC 20 01 00 00 48 8B FA 48 8B D9 49 83 38 00 75" },
        { "GetLuaState", "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 49 8B F8 48 8B F2 48 8B D9 8B 81 F0 12 00 00 90 83 F8 03" },
        { "GetVMState", "55 48 8D 6C 24 A9 48 81 EC B0 00 00 00 48 8B FA 48 8B D9 48 8B 05 ? ? ? ? 48 85 C0 74 0E FF 15 ? ? ? ? 84 C0 0F 84" },
        { "GetCurrentThreadId", "55 56 48 83 EC 28 48 8D 6C 24 20 48 C7 45 00 FE FF FF FF E8 ? ? ? ? 48 8B 30 E8 ? ? ? ? 48 39 C6" },
        { "GetFFlag", "48 89 5C 24 08 44 89 4C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 40 FF FF FF 48 81 EC C0 01 00 00 4D 8B F0" },
        { "SetFastFlag", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40 41 0F B6 F1 49 8B E8 48 8B F9 48 8B 5A 10 4C 8B DA 48 83 7A 18 10 72 03 4C 8B 1A 49" },
        { "GetIdentityStruct", "55 56 57 53 48 83 EC 28 48 8D 6C 24 20 48 89 CF E8 ? ? ? ? 48 8B 18 0F B7 77 1A 48 01 DE 0F B7 47 18" },
        { "GetModuleFromVMStateMap", "48 89 5C 24 20 48 89 54 24 10 57 48 83 EC 40 48 8B F9 48 8B 89 80 01 00 00 48 8B C1 48 83 E0 F8 48 3B D0 75 12 48 8D 87 88 01 00 00" },
        { "GetProperty", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 54 41 55 41 56 41 57 44 8B 61 1C 4C 8B D9 49 8B 28" },
        { "GetValues", "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 56 41 57 48 8D 6C 24 C1 48 81 EC C0 00 00 00 45 0F B6 D1 4D 8B F0" },
        { "get_capabilities", "48 63 01 83 F8 0C 77 71 48 8D 15 ? ? ? ? 8B 8C 82 2C F0 DA 03 48 03 CA FF E1 48 B8 00 00 00 00 00 00 00 10 C3" },
        { "Impersonator", "48 89 5C 24 18 48 89 6C 24 20 56 57 41 56 48 83 EC 30 48 8B 01 49 8B F9 49 8B E8 48 89 54 24 58 48 8B F2 4C 8B F1" },
        { "ScriptContextResume", "48 8B C4 44 89 48 20 4C 89 40 18 48 89 50 10 48 89 48 08 53 56 57 41 54 41 55 41 56 41 57 48 81 EC B0 02 00 00" },
        { "TaskDefer", "48 89 5C 24 08 55 56 57 41 56 41 57 48 8D AC 24 70 FF FF FF 48 81 EC 90 01 00 00 48 8B F9 0F B6 05 ? ? ? ? 45 33 FF" },
        { "TaskSynchronize", "48 89 5C 24 08 48 89 74 24 20 57 48 81 EC B0 00 00 00 48 8B D9 0F B6 05 ? ? ? ? 33 FF 84 C0 74 28 48 85 C9 74 12 48" },
        { "TaskDesynchronize", "48 89 5C 24 08 48 89 74 24 20 57 48 81 EC B0 00 00 00 48 8B D9 0F B6 05 ? ? ? ? 33 FF 84 C0 74 28 48 85 C9 74 12 48" },
        { "PushInstance", "48 89 5C 24 08 57 48 83 EC 20 48 8B FA 48 8B D9 E8 ? ? ? ? 84 C0 74 15 48 8B D7 48 8B CB 48 8B 5C 24 30 48 83 C4 20 5F E9" },
        { "PushInstance2", "40 55 57 41 56 41 57 48 8D AC 24 A8 FE FF FF 48 81 EC 58 02 00 00 48 83 3A 00 4C 8B F2 48 8B F9 75 1E" },
        { "KTable", "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 48 83 EC 20 48 8B 59 50 49 8B E8 48 8B F2 48 8B F9 48 85 DB" },
        { "ReplicateSignal_Register", "48 89 5C 24 08 4C 89 44 24 18 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 50 4D 8B E8 4C 8B FA 49 83 38 00 75 26" },
        { "ReplicateSignal_CastArgs", "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 56 41 57 48 8D 6C 24 C1 48 81 EC C0 00 00 00 45 0F B6 D1 4D 8B F0" },
        { "Encrypt_State", "48 89 5C 24 08 48 89 74 24 10 57 48 81 EC 90 00 00 00 F3 41 0F 10 40 04 48 8B F9 44 0F 29 4C 24 50 48 8B F2 F3 44 0F 10" },
        { "newblock", "48 83 EC 48 B9 A8 00 00 00 E8 ?? ?? ?? ?? 4C 8B C0 48 85 C0 0F 84 EA 00 00 00 45 33 C9 48 8D 05" },
    };

    auto t0 = std::chrono::high_resolution_clock::now();
    auto chunks = BuildChunks(hProc, base, base + sz);

    unsigned int nThreads = std::max(1u, std::thread::hardware_concurrency());
    std::vector<ScanResult> results(patterns.size());
    std::atomic<size_t> idx{ 0 };
    std::vector<std::thread> threads;

    for (unsigned int t = 0; t < nThreads; t++) {
        threads.emplace_back([&]() {
            size_t i;
            while ((i = idx.fetch_add(1)) < patterns.size())
                results[i] = ScanOne(hProc, base, chunks, patterns[i]);
        });
    }
    for (auto& t : threads) t.join();

    auto t1 = std::chrono::high_resolution_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    size_t nFound = 0, nMissed = 0;
    for (const auto& r : results) {
        if (r.found) {
            nFound++;
            printf("%s 0x%llX\n", r.name.c_str(), (unsigned long long)r.offset);
        }
        else {
            nMissed++;
        }
    }

    printf("\nFound: %zu, Missed: %zu, Time: %.2fms\n", nFound, nMissed, ms);


  
    system("pause");
    CloseHandle(hProc);
    return 0;
}
