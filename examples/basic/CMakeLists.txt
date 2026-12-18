cmake_minimum_required(VERSION 3.28)
project(pepdb_consumer_example LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(peview CONFIG REQUIRED)
find_package(pdbview CONFIG REQUIRED)

add_executable(pepdb_example main.cpp)
target_link_libraries(pepdb_example PRIVATE peview::peview pdbview::pdbview)
