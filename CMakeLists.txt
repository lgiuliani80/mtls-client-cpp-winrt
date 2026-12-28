cmake_minimum_required(VERSION 3.20)
project(mtls_transport LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "Windows and the Windows SDK with C++/WinRT are required.")
endif()

add_library(mtls_transport SHARED
    src/tls_client.cpp
    src/handle_bridge.cpp
    include/mtls/tls_client.h
    include/mtls/handle_bridge.h
    include/mtls/mtls.h)
target_compile_features(mtls_transport PUBLIC cxx_std_20)
target_compile_definitions(mtls_transport
    PRIVATE MTLS_TRANSPORT_EXPORTS
    PUBLIC UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
target_include_directories(mtls_transport PUBLIC include)
target_link_libraries(mtls_transport PRIVATE windowsapp ws2_32 crypt32 runtimeobject)

add_executable(mtls_client example/main.cpp)
target_compile_features(mtls_client PRIVATE cxx_std_20)
target_link_libraries(mtls_client PRIVATE mtls_transport windowsapp)

set(MTLS_SERVER_PROJECT "${CMAKE_CURRENT_SOURCE_DIR}/example/MtlsNamedPipeServer/MtlsNamedPipeServer.csproj")
if(CMAKE_GENERATOR MATCHES "^Visual Studio")
    include_external_msproject(MtlsNamedPipeServer "${MTLS_SERVER_PROJECT}"
        TYPE "{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}"
        PLATFORM "Any CPU")
    set_target_properties(MtlsNamedPipeServer PROPERTIES
        MAP_IMPORTED_CONFIG_MINSIZEREL Release
        MAP_IMPORTED_CONFIG_RELWITHDEBINFO Release)
else()
    add_custom_target(MtlsNamedPipeServer ALL
        COMMAND dotnet build "${MTLS_SERVER_PROJECT}"
            --configuration "$<IF:$<CONFIG:Debug>,Debug,Release>"
        VERBATIM)
endif()

set(MTLS_TEST_PROJECT "${CMAKE_CURRENT_SOURCE_DIR}/tests/MtlsEndToEndTests/MtlsEndToEndTests.csproj")
if(CMAKE_GENERATOR MATCHES "^Visual Studio")
    include_external_msproject(MtlsEndToEndTests "${MTLS_TEST_PROJECT}"
        TYPE "{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}"
        PLATFORM "Any CPU")
    set_target_properties(MtlsEndToEndTests PROPERTIES
        MAP_IMPORTED_CONFIG_MINSIZEREL Release
        MAP_IMPORTED_CONFIG_RELWITHDEBINFO Release)
    # External MSBuild projects do not implicitly restore packages when built by CMake.
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${MTLS_SERVER_PROJECT}" "${MTLS_TEST_PROJECT}")
    execute_process(
        COMMAND dotnet restore "${MTLS_TEST_PROJECT}"
        RESULT_VARIABLE MTLS_RESTORE_RESULT)
    if(NOT MTLS_RESTORE_RESULT STREQUAL "0")
        message(FATAL_ERROR "NuGet restore failed: ${MTLS_RESTORE_RESULT}. Check the configured NuGet sources.")
    endif()
    add_dependencies(MtlsEndToEndTests mtls_client MtlsNamedPipeServer)
else()
    add_custom_target(MtlsEndToEndTests
        COMMAND dotnet build "${MTLS_TEST_PROJECT}"
            --configuration "$<IF:$<CONFIG:Debug>,Debug,Release>"
        DEPENDS mtls_client MtlsNamedPipeServer
        VERBATIM)
endif()

add_custom_target(mtls_tests_build DEPENDS mtls_client MtlsEndToEndTests)

if(MSVC)
    target_compile_options(mtls_transport PRIVATE /W4 /WX /permissive- /utf-8 /EHsc)
    target_compile_options(mtls_client PRIVATE /W4 /WX /permissive- /utf-8 /EHsc)
endif()
