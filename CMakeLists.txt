cmake_minimum_required(VERSION 3.14)

project(loganalyzer
        VERSION 1.0.0
        DESCRIPTION "Streaming log analyzer for parsing, filtering, and summarizing large logs"
        LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Core library shared between the CLI and the test target.
add_library(loga_core STATIC
    src/parser.cpp
    src/analyzer.cpp
    src/report.cpp
    src/timeutil.cpp)
target_include_directories(loga_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

find_package(Threads REQUIRED)
target_link_libraries(loga_core PUBLIC Threads::Threads)

# Main executable.
add_executable(loganalyzer src/main.cpp)
target_link_libraries(loganalyzer PRIVATE loga_core)

# Test target.
enable_testing()

add_executable(test_analyzer tests/test_analyzer.cpp)
target_link_libraries(test_analyzer PRIVATE loga_core)
target_compile_definitions(test_analyzer PRIVATE
    SAMPLE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/examples")

add_test(NAME analyzer_tests COMMAND test_analyzer)
