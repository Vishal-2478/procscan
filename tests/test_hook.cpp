// test_hook.cpp - BENIGN test for ProcScan's hook detection (x64 build only).
// Patches the first 12 bytes of ntdll!NtSetLdtEntries IN ITS OWN PROCESS ONLY with
// "mov rax, <Fake>; jmp rax", then waits. Nothing calls this function, so it is harmless.
// Usage: run test_hook.exe, then run ProcScan with the PID it prints.
#include <windows.h>
#include <cstdio>
#include <cstring>

static LONG NTAPI Fake() { return (LONG)0xC0000002; }   // STATUS_NOT_IMPLEMENTED

int main() {
    BYTE* f = (BYTE*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetLdtEntries");
    if (!f) { printf("export not found\n"); return 1; }
    BYTE patch[12] = {0x48, 0xB8};                    // mov rax, imm64
    void* target = (void*)&Fake;
    memcpy(&patch[2], &target, sizeof(target));
    patch[10] = 0xFF; patch[11] = 0xE0;                // jmp rax
    DWORD old;
    VirtualProtect(f, sizeof(patch), PAGE_EXECUTE_READWRITE, &old);
    memcpy(f, patch, sizeof(patch));
    VirtualProtect(f, sizeof(patch), old, &old);
    printf("Hooked ntdll!NtSetLdtEntries at %p in PID %lu. Press Enter to exit.\n", f, GetCurrentProcessId());
    getchar();
    return 0;
}
