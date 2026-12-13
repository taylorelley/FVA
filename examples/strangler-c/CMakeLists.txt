# The same library built with CMake. Select the tokenizer implementation
# with -DFVA_TOKENIZER_RUST=ON (Rust) or OFF (legacy C, the default).
cmake_minimum_required(VERSION 3.18)
project(strangler_c C)

set(TOKENIZER_C_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/src/tokenizer.c)
set(TOKENIZER_C_INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/include)
include(tokenizer-shim/fva-shim.cmake)

add_library(checksum STATIC src/checksum.c)
target_include_directories(checksum PUBLIC include)

add_executable(test_lib tests/test_lib.c)
target_link_libraries(test_lib PRIVATE checksum fva_tokenizer)

enable_testing()
add_test(NAME test_lib COMMAND test_lib)
