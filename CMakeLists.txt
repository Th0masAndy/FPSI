cmake_minimum_required(VERSION 3.24)
project(FPSI LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(FPSI_DEPENDENCY_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/thirdparty/sep02/install"
    CACHE PATH "Prefix containing matching September 2 libOTe, secureJoin and volePSI builds")
list(PREPEND CMAKE_PREFIX_PATH "${FPSI_DEPENDENCY_PREFIX}")

find_package(libOTe CONFIG REQUIRED COMPONENTS silentot silent_vole circuits boost)
find_package(secureJoin CONFIG REQUIRED)
find_package(volePSI CONFIG REQUIRED)
find_package(blake3 CONFIG REQUIRED)
find_package(fmt REQUIRED)

file(GLOB SOURCES CONFIGURE_DEPENDS src/*.cpp)
add_executable(fpsi ${SOURCES})
target_include_directories(fpsi PRIVATE include)
target_link_libraries(fpsi PRIVATE
    oc::libOTe visa::secureJoin visa::volePSI BLAKE3::blake3 fmt::fmt)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i.86")
    target_compile_options(fpsi PRIVATE -mpclmul -maes -msse2 -msse4.1)
endif()
