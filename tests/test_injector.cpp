// test_injector.cpp - BENIGN test for ProcScan. Run only in your lab VM.
// Allocates an RWX region inside a target process and writes NOPs + RET into it.
// It never creates a thread, so nothing is executed. ProcScan should flag the region.
// Usage: start notepad, then:  test_injector.exe <notepad PID>
#include <windows.h>
#include <cstdio>
#include <cstdlib>

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { wprintf(L"usage: test_injector <pid>\n"); return 1; }
    DWORD pid = (DWORD)_wtoi(argv[1]);
    HANDLE h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, FALSE, pid);
    if (!h) { wprintf(L"OpenProcess failed: %lu\n", GetLastError()); return 1; }
    BYTE code[64];
    memset(code, 0x90, sizeof(code) - 1);            // NOP sled
    code[sizeof(code) - 1] = 0xC3;                   // RET
    void* p = VirtualAllocEx(h, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) { wprintf(L"VirtualAllocEx failed: %lu\n", GetLastError()); return 1; }
    WriteProcessMemory(h, p, code, sizeof(code), nullptr);
    wprintf(L"RWX region at %p in pid %lu (never executed). Now run ProcScan.\n", p, pid);
    CloseHandle(h);
    return 0;
}
