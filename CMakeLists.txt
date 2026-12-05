cmake_minimum_required(VERSION 3.18)
project(practical_cryptography_engineering LANGUAGES C)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

# Keep both executables in the build root with single- and multi-config generators.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<0:>")
add_executable(pce c/main.c c/files.c c/keys.c c/signature.c c/exchange.c c/aead.c)
if(MSVC)
    # Request UTF-8 paths and AAD in argv on Windows 10 (1903) and newer.
    target_sources(pce PRIVATE c/utf8.manifest)
endif()
add_executable(password_kdf c/password_kdf.c)
foreach(target IN ITEMS pce password_kdf)
    target_compile_features(${target} PRIVATE c_std_11)
    target_link_libraries(${target} PRIVATE OpenSSL::Crypto)
    if(TARGET OpenSSL::applink)
        target_link_libraries(${target} PRIVATE OpenSSL::applink)
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endforeach()
