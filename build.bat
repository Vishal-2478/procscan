@echo off
REM Build ProcScan and its test programs.
REM Run from "x64 Native Tools Command Prompt for VS 2022".
if not exist bin mkdir bin
cl /nologo /std:c++17 /EHsc /O2 /W4 src\procscan.cpp /Fo:bin\ /Fe:bin\procscan.exe || exit /b 1
cl /nologo /EHsc /O2 tests\test_injector.cpp /Fo:bin\ /Fe:bin\test_injector.exe || exit /b 1
cl /nologo /EHsc /O2 tests\test_hook.cpp /Fo:bin\ /Fe:bin\test_hook.exe || exit /b 1
echo.
echo Built: bin\procscan.exe  bin\test_injector.exe  bin\test_hook.exe
echo Run ProcScan from an Administrator prompt:  bin\procscan.exe -o report.json
