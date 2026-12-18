add_executable(pepdb_tests
    test_main.cpp
    test_peview.cpp
    test_pdbview.cpp
)
target_link_libraries(pepdb_tests PRIVATE peview pdbview)
target_compile_features(pepdb_tests PRIVATE cxx_std_23)
if(MSVC)
    target_compile_options(pepdb_tests PRIVATE /W4 /utf-8 /permissive-)
else()
    target_compile_options(pepdb_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME pepdb_tests COMMAND pepdb_tests)
