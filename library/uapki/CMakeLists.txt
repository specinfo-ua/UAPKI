cmake_minimum_required(VERSION 3.17)

project(uapki VERSION 3.0.0 LANGUAGES C CXX)

message(STATUS "Project: ${PROJECT_NAME} (version: ${PROJECT_VERSION})")

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/../rc-version.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/rc-version.h"
    @ONLY
)

option(UAPKI_DISABLE_COPY "Disable copying into out dir" OFF)
option(UAPKI_PUBLIC_INTERNAL_INCLUDES "Exposes uapki library internal include files" OFF)
#  The providers cm-pkcs12 (files) and cm-pkcs11 (tokens) are parts of the library uapki; their own libraries are
#  not built. Other providers are still loaded by the name of their library. OFF: both are separate libraries
option(UAPKI_BUILTIN_PROVIDERS "Build the providers cm-pkcs12 and cm-pkcs11 into the library uapki" ON)
#  The libraries uapkic and uapkif are parts of the shared library uapki, which then needs no other library of the
#  project. OFF: uapki is linked to the libraries uapkic and uapkif
option(UAPKI_BUILTIN_LIBS "Build uapkic and uapkif into the library uapki" ON)

if (DEFINED UAPKI_LIBS_TYPE)
    if (NOT UAPKI_LIBS_TYPE STREQUAL SHARED AND NOT UAPKI_LIBS_TYPE STREQUAL STATIC)
        message(FATAL_ERROR "Bad UAPKI_LIBS_TYPE")
    endif ()
else ()
    set(UAPKI_LIBS_TYPE SHARED)
endif ()

if(UAPKI_BUILTIN_LIBS AND (UAPKI_LIBS_TYPE STREQUAL SHARED))
    set(UAPKI_BASE_LIBS uapkic-objects uapkif-objects)
else()
    set(UAPKI_BASE_LIBS uapkic uapkif)
endif()

set(UAPKI_INTERNAL_INCLUDES_MODE PRIVATE)
if (UAPKI_PUBLIC_INTERNAL_INCLUDES)
    set(UAPKI_INTERNAL_INCLUDES_MODE PUBLIC)
endif ()

if (NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release")
    message(STATUS "Build type not specified: Use Release by default")
endif (NOT CMAKE_BUILD_TYPE)

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS_DEBUG_INIT "-Wall")
set(CMAKE_CXX_FLAGS_RELEASE_INIT "-Wall")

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
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

if (WIN32)
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
endif ()

set(PATH_PRJ ${CMAKE_CURRENT_SOURCE_DIR})
set(PATH_COMMON_CMAPI ${PATH_PRJ}/../common/cm-api)
set(PATH_COMMON_JSON ${PATH_PRJ}/../common/json)
set(PATH_COMMON_LOADERS ${PATH_PRJ}/../common/loaders)
set(PATH_COMMON_MACROS ${PATH_PRJ}/../common/macros)
set(PATH_COMMON_NET ${PATH_PRJ}/../common/net)
set(PATH_COMMON_PKIX ${PATH_PRJ}/../common/pkix)
set(PATH_COMMON_XML ${PATH_PRJ}/../common/xml)

link_directories(${CMAKE_CURRENT_SOURCE_DIR}/../out)

aux_source_directory(${PATH_PRJ}/src/api UAPKI_API_SOURCES)
aux_source_directory(${PATH_PRJ}/src UAPKI_SOURCES)
aux_source_directory(${PATH_COMMON_PKIX} COMMON_SOURCES)
aux_source_directory(${PATH_COMMON_JSON} JSON_SOURCES)
aux_source_directory(${PATH_COMMON_XML} XML_SOURCES)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Emscripten")
    #  A browser makes HTTP requests itself
    aux_source_directory(${PATH_COMMON_NET} NET_SOURCES)
endif()
if(WIN32)
    set(RESOURCE_RC resource.rc)
else()
    set(RESOURCE_RC "")
endif()


add_library(${PROJECT_NAME} ${UAPKI_LIBS_TYPE}
    ${UAPKI_API_SOURCES}
    ${UAPKI_SOURCES}
    ${COMMON_SOURCES}
    ${PATH_COMMON_LOADERS}/cm-loader.cpp
    ${JSON_SOURCES}
    ${NET_SOURCES}
    ${XML_SOURCES}
    ${RESOURCE_RC}
)

if(WIN32)
    target_link_libraries(${PROJECT_NAME} PRIVATE ws2_32)
endif()

target_include_directories(uapki ${UAPKI_INTERNAL_INCLUDES_MODE}
    ${PATH_COMMON_CMAPI}
    ${PATH_COMMON_JSON}
    ${PATH_COMMON_MACROS}
    ${PATH_COMMON_NET}
    ${PATH_COMMON_PKIX}
    ${PATH_COMMON_XML}
    ${PATH_PRJ}
    ${PATH_PRJ}/src
    ${PATH_PRJ}/src/api
    PUBLIC
    ${PATH_COMMON_LOADERS}
    ${PATH_PRJ}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)

set_target_properties(${PROJECT_NAME} PROPERTIES C_VISIBILITY_PRESET hidden)
set_target_properties(${PROJECT_NAME} PROPERTIES CXX_VISIBILITY_PRESET hidden)

if(UAPKI_BUILTIN_PROVIDERS)
    #  A provider is compiled apart (its own include directories and CM_BUILTIN: the functions of the provider are
    #  reached through its entry only) and its object files become a part of the library. The common sources
    #  (pkix, json) are the ones of the library - they are not compiled the second time
    function(uapki_builtin_provider NAME DEFINITION)
        add_library(uapki-${NAME} OBJECT ${ARGN})
        target_compile_definitions(uapki-${NAME} PRIVATE CM_BUILTIN)
        target_include_directories(uapki-${NAME} PRIVATE
            ${PATH_COMMON_CMAPI}
            ${PATH_COMMON_JSON}
            ${PATH_COMMON_LOADERS}
            ${PATH_COMMON_MACROS}
            ${PATH_COMMON_PKIX}
            ${PATH_PRJ}/../common/cryptoki
            ${PATH_PRJ}/../${NAME}/src
            ${PATH_PRJ}/../${NAME}/src/storage
            ${PATH_PRJ}/include
            ${CMAKE_CURRENT_BINARY_DIR}
        )
        target_link_libraries(uapki-${NAME} PRIVATE ${UAPKI_BASE_LIBS})
        set_target_properties(uapki-${NAME} PROPERTIES
            POSITION_INDEPENDENT_CODE ON
            C_VISIBILITY_PRESET hidden
            CXX_VISIBILITY_PRESET hidden
        )
        if(WIN32)
            target_compile_definitions(uapki-${NAME} PRIVATE NOCRYPT)
        endif()
        target_sources(uapki PRIVATE $<TARGET_OBJECTS:uapki-${NAME}>)
        target_compile_definitions(uapki PRIVATE ${DEFINITION})
    endfunction()

    aux_source_directory(${PATH_PRJ}/../cm-pkcs12/src CMP12_SRC_SOURCES)
    aux_source_directory(${PATH_PRJ}/../cm-pkcs12/src/storage CMP12_STORAGE_SOURCES)
    uapki_builtin_provider(cm-pkcs12 UAPKI_BUILTIN_CM_PKCS12
        ${CMP12_SRC_SOURCES} ${CMP12_STORAGE_SOURCES})

    #  No PKCS #11 libraries in a browser
    if((NOT CMAKE_SYSTEM_NAME STREQUAL "Emscripten") AND (IS_DIRECTORY ${PATH_PRJ}/../cm-pkcs11))
        aux_source_directory(${PATH_PRJ}/../cm-pkcs11/src CMP11_SRC_SOURCES)
        aux_source_directory(${PATH_PRJ}/../cm-pkcs11/src/storage CMP11_STORAGE_SOURCES)
        aux_source_directory(${PATH_PRJ}/../common/cryptoki CMP11_CRYPTOKI_SOURCES)
        uapki_builtin_provider(cm-pkcs11 UAPKI_BUILTIN_CM_PKCS11
            ${CMP11_SRC_SOURCES} ${CMP11_STORAGE_SOURCES} ${CMP11_CRYPTOKI_SOURCES})
    endif()
endif()

if(NOT WIN32)
    if(APPLE)
        target_link_options(${PROJECT_NAME} PRIVATE "$<$<CONFIG:Release>:-Wl,-S>")
    elseif(NOT CMAKE_SYSTEM_NAME STREQUAL "Emscripten")
        set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS_RELEASE -s)
    endif()
else()
    target_compile_definitions(${PROJECT_NAME} PRIVATE HAVE_RC_VERSION_H)
    #  NOMINMAX: windows.h must not define the macros min and max, std::min and std::max are used
    target_compile_definitions(${PROJECT_NAME} PRIVATE NOCRYPT NOMINMAX)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Android")
    #  Only the functions of the library are exported, not the static C++ runtime of the NDK; the segments are
    #  aligned for memory pages of 16 KB (NDK r28 and later do it by default)
    target_link_options(${PROJECT_NAME} PRIVATE
        "-Wl,--version-script=${PATH_PRJ}/uapki-android.ver"
        "-Wl,-z,max-page-size=16384"
        "-Wl,-z,common-page-size=16384"
    )
endif()

set_target_properties(${PROJECT_NAME} PROPERTIES
    VERSION   "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}"
    SOVERSION "${PROJECT_VERSION_MAJOR}"
)

target_compile_definitions(${PROJECT_NAME} PRIVATE UAPKI_LIBRARY)
target_compile_definitions(${PROJECT_NAME} PRIVATE UAPKI_VERSION_STRING="${PROJECT_VERSION}${UAPKI_VERSION_SUFFIX}")
target_link_libraries(${PROJECT_NAME} ${UAPKI_INTERNAL_INCLUDES_MODE} ${UAPKI_BASE_LIBS})
if(UAPKI_BASE_LIBS STREQUAL "uapkic-objects;uapkif-objects")
    #  what the library uapkic is linked to
    if(UNIX AND (NOT CMAKE_SYSTEM_NAME STREQUAL "Android") AND (NOT CMAKE_SYSTEM_NAME STREQUAL "Emscripten"))
        target_link_libraries(${PROJECT_NAME} PRIVATE pthread)
    endif()
    if(WIN32)
        target_link_libraries(${PROJECT_NAME} PRIVATE bcrypt)
    endif()
endif()

if(UNIX AND (NOT CMAKE_SYSTEM_NAME STREQUAL "Emscripten"))
    target_link_libraries(${PROJECT_NAME} PRIVATE dl)
endif()

if(NOT UAPKI_DISABLE_COPY)
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:uapki> ../out/
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:uapki> ${CMAKE_SOURCE_DIR}/${OUT_DIR}/
    )
endif()
