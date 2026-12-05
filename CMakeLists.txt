cmake_minimum_required(VERSION 3.16)
project(ProcScan CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT WIN32)
  message(FATAL_ERROR "ProcScan is a Windows-only tool (Win32 API).")
endif()

add_executable(procscan src/procscan.cpp)
target_link_libraries(procscan PRIVATE wintrust)
if(MSVC)
  target_compile_options(procscan PRIVATE /W4)
endif()

add_executable(test_injector tests/test_injector.cpp)
add_executable(test_hook tests/test_hook.cpp)
