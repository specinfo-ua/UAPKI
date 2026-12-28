#  Tests of the HTTP client (common/net, common/pkix/http-helper): the sources are built into the programs, because the
#  library uapki does not export them
set(PATH_COMMON ${CMAKE_CURRENT_SOURCE_DIR}/../../common)
aux_source_directory(${PATH_COMMON}/net NET_SOURCES)

add_library(net-objects OBJECT
    ${NET_SOURCES}
    ${PATH_COMMON}/pkix/ba-utils.c
    ${PATH_COMMON}/pkix/hkdf.c
    ${PATH_COMMON}/pkix/http-helper.cpp
)
target_include_directories(net-objects PUBLIC ${PATH_COMMON}/net ${PATH_COMMON}/pkix ${PATH_COMMON}/../uapki/include PRIVATE ${PATH_COMMON}/cm-api ${PATH_COMMON}/macros)
target_compile_definitions(net-objects PRIVATE UAPKI_VERSION_STRING="3.0.0-test")
target_link_libraries(net-objects PUBLIC uapkic-objects)
if(NOT WIN32)
    #  Names that are resolved slowly, see test-resolver.cpp
    target_compile_definitions(net-objects PRIVATE getaddrinfo=test_getaddrinfo)
else()
    target_compile_definitions(net-objects PRIVATE NOCRYPT NOMINMAX)
    target_compile_options(net-objects PRIVATE /FI${CMAKE_CURRENT_SOURCE_DIR}/test-resolver-win.h)
    target_link_libraries(net-objects PUBLIC ws2_32 bcrypt)
endif()

foreach(NAME test-net net-tool)
    add_executable(${NAME} ${NAME}.cpp test-resolver.cpp $<TARGET_OBJECTS:net-objects> $<TARGET_OBJECTS:uapkic-objects>)
    target_link_libraries(${NAME} PRIVATE net-objects)
    if(UNIX)
        target_link_libraries(${NAME} PRIVATE dl)
        if(NOT CMAKE_SYSTEM_NAME STREQUAL "Android")
            target_link_libraries(${NAME} PRIVATE pthread)
        endif()
    endif()
endforeach()

if(UNIX)
    add_library(slow-resolver SHARED slow-resolver.cpp)
    target_link_libraries(slow-resolver PRIVATE dl)
    set_target_properties(slow-resolver PROPERTIES LIBRARY_OUTPUT_DIRECTORY ${CMAKE_RUNTIME_OUTPUT_DIRECTORY} PREFIX "" SUFFIX ".so" CXX_VISIBILITY_PRESET default)
endif()
