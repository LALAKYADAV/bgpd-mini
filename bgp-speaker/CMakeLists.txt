cmake_minimum_required(VERSION 3.16)
project(bgpd_mini CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wshadow)

option(SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# Everything except main() goes in a library shared by the daemon, the tests,
# the benchmarks and the fuzzer.
add_library(bgpcore STATIC
  src/message.cpp
  src/framer.cpp
  src/attr_pool.cpp
  src/rib.cpp
  src/event_loop.cpp
  src/session.cpp
  src/fib.cpp
  src/routes_file.cpp)
target_include_directories(bgpcore PUBLIC src)

add_executable(bgpd-mini src/main.cpp)
target_link_libraries(bgpd-mini bgpcore)

add_executable(unit_tests tests/test_main.cpp)
target_link_libraries(unit_tests bgpcore)
enable_testing()
add_test(NAME unit_tests COMMAND unit_tests)

add_executable(rib_bench bench/rib_bench.cpp)
target_link_libraries(rib_bench bgpcore)

add_executable(feeder bench/feeder.cpp)
target_link_libraries(feeder bgpcore pthread)

# libFuzzer target: only with clang. Build it with fuzz/build_fuzzer.sh.
option(FUZZ "Build the libFuzzer target (requires clang)" OFF)
if(FUZZ)
  add_executable(fuzz_update fuzz/fuzz_update.cpp)
  target_compile_options(fuzz_update PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_update PRIVATE -fsanitize=fuzzer)
  target_link_libraries(fuzz_update bgpcore)
endif()
