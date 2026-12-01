cmake_minimum_required(VERSION 3.24)
project(secureJoin VERSION 1.1.0 LANGUAGES CXX)

# Keep the adaptation in FPSI: use the upstream library's source list and
# config template without invoking its frontend, tests, or broken install rules.
if(NOT EXISTS "${FPSI_SECUREJOIN_SOURCE}/secure-join/CMakeLists.txt")
    message(FATAL_ERROR "Set FPSI_SECUREJOIN_SOURCE to the secure-join checkout")
endif()
# Upstream secure-join pins a different libOTe revision. Select the revision
# used by FPSI here; libOTe's FETCH_AUTO handles its own dependencies.
include(FetchContent)
set(LIBOTE_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/libOTe")
file(MAKE_DIRECTORY "${LIBOTE_BUILD_DIR}" "${OC_THIRDPARTY_CLONE_DIR}")
FetchContent_Declare(fpsi_libote
    GIT_REPOSITORY https://github.com/osu-crypto/libOTe.git
    GIT_TAG 1acd63e345d638aaebfabff0885dc269c8733873
    GIT_SUBMODULES cryptoTools
    BINARY_DIR "${LIBOTE_BUILD_DIR}")
FetchContent_MakeAvailable(fpsi_libote)
set(SECUREJOIN_CPP_VER 20)
set(SEC_JOIN_ROOT_DIRECTORY "${FPSI_SECUREJOIN_SOURCE}")
add_subdirectory("${FPSI_SECUREJOIN_SOURCE}/secure-join"
                 "${CMAKE_CURRENT_BINARY_DIR}/secure-join")

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
install(TARGETS secureJoin EXPORT secureJoinTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY "${FPSI_SECUREJOIN_SOURCE}/secure-join/"
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/secure-join
        FILES_MATCHING PATTERN "*.h")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/secure-join/config.h"
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/secure-join)
install(EXPORT secureJoinTargets NAMESPACE visa::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secureJoin)
configure_package_config_file("${CMAKE_CURRENT_LIST_DIR}/Config.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/secureJoinConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secureJoin)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/secureJoinConfigVersion.cmake"
    VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/secureJoinConfig.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/secureJoinConfigVersion.cmake"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secureJoin)
