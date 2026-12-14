cmake_minimum_required(VERSION 3.25)
project(ProjectVI VERSION 0.2.0 LANGUAGES C CXX)

include(CTest)
find_program(CARGO_EXECUTABLE NAMES cargo REQUIRED)
find_package(Threads REQUIRED)

if(WIN32)
    if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CROSSCOMPILING)
        message(FATAL_ERROR "Use the native Windows x64 MSVC toolchain.")
    endif()
    # Use the same DLL CRT family as the Rust MSVC static library in all configs.
    set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
    set(PVI_TARGET x86_64-pc-windows-msvc)
    set(PVI_RUST_FILE projectvi_core.lib)
    set(PVI_PLATFORM_LIBS kernel32 ntdll userenv ws2_32 dbghelp synchronization advapi32 bcrypt)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$" AND NOT CMAKE_CROSSCOMPILING)
    set(PVI_TARGET x86_64-unknown-linux-gnu)
    set(PVI_RUST_FILE libprojectvi_core.a)
    set(PVI_PLATFORM_LIBS Threads::Threads "${CMAKE_DL_LIBS}" m rt util)
else()
    message(FATAL_ERROR "Phase 0 supports native Linux x64 and Windows x64 (MSVC).")
endif()

set(PVI_RUST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/rust")
set(PVI_CARGO_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo")
set(PVI_RUST_LIB "${PVI_CARGO_DIR}/${PVI_TARGET}/release/${PVI_RUST_FILE}")
file(GLOB_RECURSE PVI_RUST_SOURCES CONFIGURE_DEPENDS "${PVI_RUST_DIR}/src/*.rs")
add_custom_command(
    OUTPUT "${PVI_RUST_LIB}"
    COMMAND "${CARGO_EXECUTABLE}" build --locked --release --target "${PVI_TARGET}"
        --manifest-path "${PVI_RUST_DIR}/Cargo.toml" --target-dir "${PVI_CARGO_DIR}"
    DEPENDS ${PVI_RUST_SOURCES} "${PVI_RUST_DIR}/Cargo.toml" "${PVI_RUST_DIR}/Cargo.lock"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    VERBATIM)
add_custom_target(pvi_rust_build DEPENDS "${PVI_RUST_LIB}")
add_library(pvi_rust STATIC IMPORTED)
set_target_properties(pvi_rust PROPERTIES IMPORTED_LOCATION "${PVI_RUST_LIB}")
add_dependencies(pvi_rust pvi_rust_build)

add_executable(ProjectVI src/main.cpp)
target_compile_features(ProjectVI PRIVATE cxx_std_23)
set_target_properties(ProjectVI PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(ProjectVI PRIVATE include)
target_link_libraries(ProjectVI PRIVATE pvi_rust ${PVI_PLATFORM_LIBS})
if(MSVC)
    target_compile_options(ProjectVI PRIVATE /W4 /utf-8 /permissive-)
else()
    target_compile_options(ProjectVI PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_library(pvi_runtime STATIC src/pvi_runtime.cpp)
target_compile_features(pvi_runtime PUBLIC cxx_std_23)
set_target_properties(pvi_runtime PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(pvi_runtime PUBLIC include)
target_link_libraries(pvi_runtime PUBLIC Threads::Threads)

if(BUILD_TESTING)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    add_executable(pvi_c_abi_test tests/c_abi.c)
    target_compile_features(pvi_c_abi_test PRIVATE c_std_17)
    set_target_properties(pvi_c_abi_test PROPERTIES C_EXTENSIONS OFF)
    target_include_directories(pvi_c_abi_test PRIVATE include)
    target_link_libraries(pvi_c_abi_test PRIVATE pvi_rust ${PVI_PLATFORM_LIBS})
    add_test(NAME c_abi COMMAND pvi_c_abi_test)
    add_test(NAME rust_unit COMMAND "${CARGO_EXECUTABLE}" test --locked
        --target "${PVI_TARGET}" --manifest-path "${PVI_RUST_DIR}/Cargo.toml"
        --target-dir "${PVI_CARGO_DIR}")
    add_test(NAME fixtures COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.py" --self-test)
    add_test(NAME cli_integration COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.py" "$<TARGET_FILE:ProjectVI>")
    add_executable(pvi_runtime_test tests/phase1_runtime.cpp)
    target_link_libraries(pvi_runtime_test PRIVATE pvi_runtime)
    set_target_properties(pvi_runtime_test PROPERTIES CXX_EXTENSIONS OFF)
    add_test(NAME phase1_runtime COMMAND pvi_runtime_test)

    add_executable(pvi_abi_fixture tests/abi/main.cpp tests/abi/calls.c)
    target_compile_features(pvi_abi_fixture PRIVATE c_std_17 cxx_std_23)
    set_target_properties(pvi_abi_fixture PROPERTIES C_EXTENSIONS OFF CXX_EXTENSIONS OFF)
    target_link_libraries(pvi_abi_fixture PRIVATE Threads::Threads)
    add_test(NAME phase1_abi COMMAND pvi_abi_fixture)
    add_test(NAME phase1_supervisor_selftest COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/run_fixtures.py" --self-test)
    add_test(NAME phase1_supervised_comparison COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/run_fixtures.py" "$<TARGET_FILE_DIR:pvi_abi_fixture>")
    add_test(NAME phase1_cli COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/phase1_cli.py" "$<TARGET_FILE:ProjectVI>")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_program(PVI_OBJCOPY NAMES objcopy llvm-objcopy)
        find_program(PVI_RUSTC NAMES rustc)
        if(PVI_OBJCOPY AND PVI_RUSTC)
            add_test(NAME phase1_cfg_compilers COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/cfg/verify.py" "$<TARGET_FILE:ProjectVI>"
                --cc "${CMAKE_C_COMPILER}" --cxx "${CMAKE_CXX_COMPILER}"
                --rustc "${PVI_RUSTC}" --objcopy "${PVI_OBJCOPY}")
        endif()
    endif()
    find_program(PVI_DXC NAMES dxc)
    if(PVI_DXC)
        add_test(NAME phase1_dxc COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/shader/check_compiled.py"
            "$<TARGET_FILE:ProjectVI>" dxc "${PVI_DXC}")
    endif()
    if(WIN32)
        find_program(PVI_FXC NAMES fxc)
        if(PVI_FXC)
            add_test(NAME phase1_fxc COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/shader/check_compiled.py"
                "$<TARGET_FILE:ProjectVI>" fxc "${PVI_FXC}")
        endif()
    endif()
    set_tests_properties(rust_unit cli_integration PROPERTIES TIMEOUT 300)
    set_tests_properties(phase1_runtime phase1_abi phase1_supervisor_selftest phase1_supervised_comparison PROPERTIES TIMEOUT 30)
endif()
