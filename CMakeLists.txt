cmake_minimum_required(VERSION 3.28)

project(pepdb VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(PEPDB_BUILD_TESTS "Build unit tests" ON)
option(PEPDB_BUILD_FUZZERS "Build libFuzzer targets" OFF)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

# ---------------------------------------------------------------------------
# peview
# ---------------------------------------------------------------------------
add_library(peview
    src/peview/peview.cpp
)
add_library(peview::peview ALIAS peview)
target_compile_features(peview PUBLIC cxx_std_23)
target_include_directories(peview
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
if(BUILD_SHARED_LIBS)
    target_compile_definitions(peview PRIVATE PEVIEW_BUILDING PUBLIC PEVIEW_SHARED)
endif()

# ---------------------------------------------------------------------------
# raw_pdb (vendored, private dependency of pdbview)
# ---------------------------------------------------------------------------
set(RAW_PDB_SRC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/raw_pdb/src")
set(RAW_PDB_SOURCES
    "${RAW_PDB_SRC}/PDB.cpp"
    "${RAW_PDB_SRC}/PDB_CoalescedMSFStream.cpp"
    "${RAW_PDB_SRC}/PDB_DBIStream.cpp"
    "${RAW_PDB_SRC}/PDB_DBITypes.cpp"
    "${RAW_PDB_SRC}/PDB_DirectMSFStream.cpp"
    "${RAW_PDB_SRC}/PDB_GlobalSymbolStream.cpp"
    "${RAW_PDB_SRC}/PDB_ImageSectionStream.cpp"
    "${RAW_PDB_SRC}/PDB_InfoStream.cpp"
    "${RAW_PDB_SRC}/PDB_IPIStream.cpp"
    "${RAW_PDB_SRC}/PDB_ModuleInfoStream.cpp"
    "${RAW_PDB_SRC}/PDB_ModuleLineStream.cpp"
    "${RAW_PDB_SRC}/PDB_ModuleSymbolStream.cpp"
    "${RAW_PDB_SRC}/PDB_NamesStream.cpp"
    "${RAW_PDB_SRC}/PDB_PCH.cpp"
    "${RAW_PDB_SRC}/PDB_PublicSymbolStream.cpp"
    "${RAW_PDB_SRC}/PDB_RawFile.cpp"
    "${RAW_PDB_SRC}/PDB_SectionContributionStream.cpp"
    "${RAW_PDB_SRC}/PDB_SourceFileStream.cpp"
    "${RAW_PDB_SRC}/PDB_TPIStream.cpp"
    "${RAW_PDB_SRC}/PDB_Types.cpp"
)
if(MSVC)
    set(RAW_PDB_WARNING_FLAGS /w)
else()
    set(RAW_PDB_WARNING_FLAGS -w)
endif()
set_source_files_properties(${RAW_PDB_SOURCES} PROPERTIES
    COMPILE_OPTIONS "${RAW_PDB_WARNING_FLAGS}"
)

# ---------------------------------------------------------------------------
# pdbview
# ---------------------------------------------------------------------------
add_library(pdbview
    src/pdbview/pdbview.cpp
    src/common/file_io.cpp
    ${RAW_PDB_SOURCES}
)
add_library(pdbview::pdbview ALIAS pdbview)
target_compile_features(pdbview PUBLIC cxx_std_23)
target_include_directories(pdbview
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${RAW_PDB_SRC}"
)
if(BUILD_SHARED_LIBS)
    target_compile_definitions(pdbview PRIVATE PDBVIEW_BUILDING PUBLIC PDBVIEW_SHARED)
endif()

# ---------------------------------------------------------------------------
# Warning flags for our own targets
# ---------------------------------------------------------------------------
function(pepdb_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /utf-8 /permissive-)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

pepdb_enable_warnings(peview)
# raw_pdb sources carry their own warning suppression; apply ours only to pdbview.cpp
if(MSVC)
    set_source_files_properties(src/pdbview/pdbview.cpp PROPERTIES COMPILE_OPTIONS "/W4;/utf-8;/permissive-")
else()
    set_source_files_properties(src/pdbview/pdbview.cpp PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra;-Wpedantic")
endif()

# ---------------------------------------------------------------------------
# Install & package config
# ---------------------------------------------------------------------------
install(TARGETS peview
    EXPORT peviewTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(TARGETS pdbview
    EXPORT pdbviewTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(DIRECTORY include/peview DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(DIRECTORY include/pdbview DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")

configure_package_config_file(
    cmake/peviewConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/peviewConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/peview"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/peviewConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/peviewConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/peviewConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/peview"
)
install(EXPORT peviewTargets
    FILE peviewTargets.cmake
    NAMESPACE peview::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/peview"
)

configure_package_config_file(
    cmake/pdbviewConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/pdbviewConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/pdbview"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/pdbviewConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/pdbviewConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/pdbviewConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/pdbview"
)
install(EXPORT pdbviewTargets
    FILE pdbviewTargets.cmake
    NAMESPACE pdbview::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/pdbview"
)

# ---------------------------------------------------------------------------
# Tests & fuzzers
# ---------------------------------------------------------------------------
if(PEPDB_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(PEPDB_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()
