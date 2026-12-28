cmake_minimum_required(VERSION 3.17)

project(test LANGUAGES C CXX)

message(STATUS "Project: test")

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "Release")
  message(STATUS "Build type not specified: Use Release by default")
endif(NOT CMAKE_BUILD_TYPE)

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS_DEBUG_INIT "-Wall")
set(CMAKE_CXX_FLAGS_RELEASE_INIT "-Wall")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
#set(CMAKE_EXE_LINKER_FLAGS "-static-libgcc -static-libstdc++")

if (NOT WIN32)
    set(CMAKE_SKIP_BUILD_RPATH OFF)
    set(CMAKE_BUILD_WITH_INSTALL_RPATH ON)
    set(CMAKE_INSTALL_RPATH_USE_LINK_PATH ON)

    if(APPLE)
        set(CMAKE_INSTALL_RPATH "@loader_path")
    else()
        set(CMAKE_INSTALL_RPATH "\${ORIGIN}")
    endif()
endif ()

set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/out)

set(PATH_PRJ ${CMAKE_CURRENT_SOURCE_DIR})
set(PATH_COMMON_LOADERS ${PATH_PRJ}/../common/loaders)
set(PATH_COMMON_JSON ${PATH_PRJ}/../common/json)

include_directories(
    ${PATH_COMMON_LOADERS}
    ${PATH_COMMON_JSON}
)

link_directories(${CMAKE_CURRENT_SOURCE_DIR}/../out)

add_executable (test
    test.cpp
    ${PATH_COMMON_LOADERS}/uapki-loader.cpp
    ${PATH_COMMON_JSON}/parson.c
    ${PATH_COMMON_JSON}/parson-helper.cpp
    ${PATH_COMMON_JSON}/strtod-no-locale.c
)

if(UNIX)
    target_link_libraries(${PROJECT_NAME} PRIVATE dl)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Android")
        target_link_libraries(${PROJECT_NAME} PRIVATE pthread)
    endif()
endif()


if(NOT UAPKI_DISABLE_COPY)
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:test> ../out/
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:test> ${CMAKE_SOURCE_DIR}/${OUT_DIR}/
    )
endif()


add_executable (test-sessions
    test-sessions.cpp
    ${PATH_COMMON_LOADERS}/uapki-loader.cpp
    ${PATH_COMMON_LOADERS}/uapki-session-loader.cpp
    ${PATH_COMMON_JSON}/parson.c
    ${PATH_COMMON_JSON}/parson-helper.cpp
    ${PATH_COMMON_JSON}/strtod-no-locale.c
)

if(UNIX)
    target_link_libraries(test-sessions PRIVATE dl)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Android")
        target_link_libraries(test-sessions PRIVATE pthread)
    endif()
endif()

if(NOT UAPKI_DISABLE_COPY)
    add_custom_command(TARGET test-sessions POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:test-sessions> ../out/
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:test-sessions> ${CMAKE_SOURCE_DIR}/${OUT_DIR}/
    )
endif()

add_subdirectory(net)
