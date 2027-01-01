cmake_minimum_required(VERSION 3.16)
project(veiled_cpp VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VEILED_BUILD_EXAMPLES "Build veiled.cpp reference bot example" ON)
option(VEILED_BUILD_TESTS "Build veiled.cpp CTest unit & loopback tests" ON)
option(VEILED_STRICT_WARNINGS "Enable -Wall -Wextra -Werror" ON)

find_package(CURL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_library(veiled STATIC
    src/rest.cpp
    src/gateway.cpp
    src/ed25519.cpp
)
add_library(veiled::veiled ALIAS veiled)

target_compile_features(veiled PUBLIC cxx_std_20)

target_include_directories(veiled
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_link_libraries(veiled
    PUBLIC
        CURL::libcurl
        ZLIB::ZLIB
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

function(veiled_apply_warnings target_name)
    if(VEILED_STRICT_WARNINGS)
        if(MSVC)
            target_compile_options(${target_name} PRIVATE /W4 /WX)
        else()
            target_compile_options(${target_name} PRIVATE -Wall -Wextra -Werror)
        endif()
    endif()
endfunction()

veiled_apply_warnings(veiled)

if(VEILED_BUILD_EXAMPLES)
    add_executable(veiled_reference_bot examples/reference-bot/main.cpp)
    target_link_libraries(veiled_reference_bot PRIVATE veiled::veiled)
    veiled_apply_warnings(veiled_reference_bot)
endif()

if(VEILED_BUILD_TESTS)
    enable_testing()
    add_executable(veiled_tests tests/veiled_tests.cpp)
    target_link_libraries(veiled_tests PRIVATE veiled::veiled)
    veiled_apply_warnings(veiled_tests)
    add_test(NAME veiled_tests COMMAND veiled_tests)
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS veiled
    EXPORT veiledTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(DIRECTORY include/veiled DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT veiledTargets
    FILE veiledTargets.cmake
    NAMESPACE veiled::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/veiled
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/veiledConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/veiled
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/veiled
)
install(FILES LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/veiled
)
