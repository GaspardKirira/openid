cmake_minimum_required(VERSION 3.20)
project(openid LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(openid INTERFACE)
add_library(openid::openid ALIAS openid)

target_include_directories(openid INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)

if (MSVC)
  target_compile_options(openid INTERFACE /W4 /permissive-)
else()
  target_compile_options(openid INTERFACE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
enable_testing()

add_executable(openid_basic_test tests/test_basic.cpp)
target_link_libraries(openid_basic_test PRIVATE openid::openid)
add_test(NAME openid.basic COMMAND openid_basic_test)
