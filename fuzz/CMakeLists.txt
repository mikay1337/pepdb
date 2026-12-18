# libFuzzer targets. Supported with Clang on Linux and macOS; the Windows
# Clang libFuzzer runtime is not compatible with the rest of this build.
if(WIN32)
    message(FATAL_ERROR
        "PEPDB_BUILD_FUZZERS is supported with Clang on Linux and macOS only.")
endif()
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR
        "PEPDB_BUILD_FUZZERS requires Clang with libFuzzer support (set CC/CXX to clang/clang++).")
endif()

set(PEPDB_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)

add_executable(fuzz_pe fuzz_pe.cpp)
target_link_libraries(fuzz_pe PRIVATE peview)
target_compile_features(fuzz_pe PRIVATE cxx_std_23)
target_compile_options(fuzz_pe PRIVATE ${PEPDB_FUZZ_FLAGS})
target_link_options(fuzz_pe PRIVATE -fsanitize=fuzzer,address,undefined)

add_executable(fuzz_pdb fuzz_pdb.cpp)
target_link_libraries(fuzz_pdb PRIVATE pdbview)
target_compile_features(fuzz_pdb PRIVATE cxx_std_23)
target_compile_options(fuzz_pdb PRIVATE ${PEPDB_FUZZ_FLAGS})
target_link_options(fuzz_pdb PRIVATE -fsanitize=fuzzer,address,undefined)
