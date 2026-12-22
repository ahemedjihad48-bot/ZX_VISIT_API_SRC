cmake_minimum_required(VERSION 3.22.1)
project("zxcore")

add_library(zxcore SHARED zx_shield.cpp)

target_link_options(zxcore PRIVATE "-Wl,--strip-all" "-Wl,--gc-sections")

find_library(log-lib log)
target_link_libraries(zxcore ${log-lib})
