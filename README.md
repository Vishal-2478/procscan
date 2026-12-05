# ProcScan — Process Injection & API Hook Detector

ProcScan is a Windows live-memory scanner written in C++ on the Win32 API. File scanners only see what is
on disk; injected and file-less malware lives **only in memory**. ProcScan walks every running process and
reports three things that point to injection or tampering:

| Detection | How | Why it matters |
| --- | --- | --- |
| **Unbacked executable memory** | `VirtualQueryEx` over each address space: committed memory with an EXECUTE protection whose type is `MEM_PRIVATE` or `MEM_MAPPED` (not `MEM_IMAGE`). RWX regions and regions starting with `MZ` are high severity | Legitimate code comes from image files. Shellcode, reflectively loaded DLLs and hollowed images live in private memory (MITRE ATT&CK T1055, T1055.012) |
| **Inline hooks in ntdll** | read `ntdll.dll` from disk, apply its base relocations for the address it is loaded at, compare its `.text` with the live copy via `ReadProcessMemory`; name the hooked export and decode the jump target | ntdll holds the syscall stubs; EDRs hook it to watch APIs and malware hooks or unhooks it |
| **Unsigned / tampered modules** | `WinVerifyTrust` on every loaded DLL — embedded Authenticode first, then **catalog signatures** (`CryptCATAdmin*`) | unsigned DLLs loaded from odd paths are a classic DLL-injection / sideloading sign |

Output is a JSON report plus a short summary on stderr.

## Build

Requirements: Windows 10/11 x64, Visual Studio 2022 with *Desktop development with C++*.

```bat
REM from "x64 Native Tools Command Prompt for VS 2022"
build.bat
```

or with CMake:

```bat
cmake -S . -B build -A x64
cmake --build build --config Release
```

`third_party/json.hpp` is nlohmann/json (MIT, header-only) — nothing else to install.

## Run

Run from an **elevated (Administrator)** prompt so `SeDebugPrivilege` can be enabled.

```bat
bin\procscan.exe                    REM scan all processes, JSON to stdout
bin\procscan.exe -o report.json     REM write the report to a file
bin\procscan.exe 1234               REM scan one PID
bin\procscan.exe --help
```

Output format (abbreviated):

```json
{
  "tool": "ProcScan",
  "debug_privilege": true,
  "processes": [
    { "pid": 4321, "name": "notepad.exe", "findings": [
      { "type": "unbacked_executable_memory", "address": "0x...", "size": 4096,
        "protect": "0x40", "memory_type": "MEM_PRIVATE", "rwx": true, "mz_header": false, "severity": "high" } ] },
    { "pid": 5678, "name": "test_hook.exe", "findings": [
      { "type": "inline_hook", "module": "ntdll.dll", "function": "NtSetLdtEntries", "offset_in_function": 0,
        "original_bytes": "...", "current_bytes": "48 B8 ...", "jump_target": "0x...",
        "jump_target_module": "test_hook.exe", "severity": "high" } ] }
  ],
  "skipped": [ { "pid": 712, "name": "lsass.exe", "error": 5 } ],
  "summary": { "processes_scanned": 0, "processes_skipped": 0, "processes_with_findings": 0,
               "findings_by_type": { } }
}
```

`error: 5` (access denied) for processes such as LSASS, csrss or antimalware services is expected: they run
as **Protected Process Light** and cannot be opened for memory reads even by administrators.

## Testing (benign test programs included)

Run these **in a VM**. Neither program executes any injected code.

| Test | Steps | Expected result |
| --- | --- | --- |
| Clean baseline | `procscan.exe -o clean.json` on a fresh VM | no `inline_hook`; few or no unsigned modules; some PPL processes skipped; maybe low-severity regions in JIT hosts (browsers, PowerShell) |
| Injection | start notepad → `test_injector.exe <notepad PID>` → `procscan.exe <notepad PID>` | one `unbacked_executable_memory`, `MEM_PRIVATE`, `rwx: true`, severity high |
| Hook | `test_hook.exe` (prints its PID, waits) → `procscan.exe <that PID>` | `inline_hook` on `NtSetLdtEntries`, offset 0, current bytes starting `48 B8`, jump target in `test_hook.exe` |
| Tampered DLL | copy a signed third-party DLL, change one byte, load it from a small program | `unsigned_module` with status `bad_digest` |

- `tests/test_injector.cpp` allocates an RWX page in a target process with `VirtualAllocEx` and writes NOPs + `RET`.
  It never creates a thread, so nothing runs — it only creates the memory pattern ProcScan should catch.
- `tests/test_hook.cpp` patches the first 12 bytes of `ntdll!NtSetLdtEntries` **in its own process only** with
  `mov rax, imm64; jmp rax`. Nothing calls that function, so it is harmless.

Windows Defender may flag the test programs heuristically because of the APIs they use; add an exclusion in
the lab VM or rebuild them from source.

## Design notes

- **Relocations before diffing.** The loader patches absolute addresses when an image is not loaded at its
  preferred base, so raw disk bytes differ from memory even without a hook. ProcScan applies `DIR64`
  (x64) and `HIGHLOW` (x86) relocations to the disk copy first; without this the 32-bit WOW64 ntdll shows
  false hooks.
- **Catalog signatures.** Most Windows system DLLs are *catalog-signed* (the signature lives in a `.cat` file),
  so checking only the embedded signature marks System32 as unsigned. ProcScan falls back to the catalog.
- **WOW64.** 32-bit processes have two ntdlls (System32 and SysWOW64); both are compared with their own file.
- **JIT false positives.** Browsers, .NET, Java and PowerShell generate code in private memory. RX regions in
  known JIT hosts are lowered to *low* severity instead of hidden; RWX or `MZ` regions stay *high*.
- **RAII handles** and a per-path signature cache keep a full scan fast and leak-free.

## Limitations (what it does not catch yet)

- **Module stomping** (overwriting a legitimate DLL's `.text`) — needs the whole-image comparison extended from
  ntdll to every module.
- **Sleep-obfuscated implants** that flip their memory to RW while sleeping — a scan is a snapshot.
- **Direct / indirect syscalls** — nothing is modified; needs kernel telemetry (ETW Threat-Intelligence) or
  call-stack analysis.
- **Unlinked modules** hidden from the PEB loader lists — next step: cross-check `MEM_IMAGE` regions with the
  module list.
- PPL processes cannot be opened; kernel rootkits can lie to any user-mode tool.

Related work that inspired the approach: hasherezade's **pe-sieve / hollows_hunter**, Forrest Orr's
**Moneta**, and Volatility's **malfind** (the offline equivalent for memory dumps).

## Layout

```text
src/procscan.cpp       the scanner
tests/test_injector.cpp benign RWX-allocation test
tests/test_hook.cpp     benign self-hook test
third_party/json.hpp    nlohmann/json (MIT)
build.bat, CMakeLists.txt
examples/               put your own scan outputs here (clean baseline, injection test, hook test)
```

## License

MIT
