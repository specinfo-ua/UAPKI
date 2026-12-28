#  Спільний код tsp-checker і ocsp-checker: опції, звіт, HTTP, перевірка підпису відповіді

set(PATH_COMMON_PKIX ${UAPKI_LIBRARY_DIR}/common/pkix)
aux_source_directory(${UAPKI_LIBRARY_DIR}/common/net HTTP_CLIENT_SOURCES)

add_library(uapki-apps-common STATIC
    app-common.cpp
    getopt-helper.cpp
    pem-helper.cpp
    response-signature.cpp
    ${PATH_COMMON_PKIX}/aid.c
    ${PATH_COMMON_PKIX}/attribute-helper.cpp
    ${PATH_COMMON_PKIX}/ba-utils.c
    ${PATH_COMMON_PKIX}/der-helper.cpp
    ${PATH_COMMON_PKIX}/dstu4145-params.c
    ${PATH_COMMON_PKIX}/ecdsa-params.c
    ${PATH_COMMON_PKIX}/extension-helper.cpp
    ${PATH_COMMON_PKIX}/hkdf.c
    ${PATH_COMMON_PKIX}/http-helper.cpp
    ${PATH_COMMON_PKIX}/iconv-utils.c
    ${PATH_COMMON_PKIX}/key-trans.c
    ${PATH_COMMON_PKIX}/oids.c
    ${PATH_COMMON_PKIX}/oid-utils.c
    ${PATH_COMMON_PKIX}/private-key.c
    ${PATH_COMMON_PKIX}/signeddata-helper.cpp
    ${PATH_COMMON_PKIX}/time-util.cpp
    ${PATH_COMMON_PKIX}/uapki-errors.c
    ${PATH_COMMON_PKIX}/uapki-ns-util.cpp
    ${PATH_COMMON_PKIX}/uapki-ns-verify.cpp
    ${HTTP_CLIENT_SOURCES}
)

set_target_properties(uapki-apps-common PROPERTIES
    C_STANDARD 99
    CXX_STANDARD 11
    CXX_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(uapki-apps-common PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${UAPKI_LIBRARY_DIR}/uapkic/include
    ${UAPKI_LIBRARY_DIR}/uapkif/include
    ${UAPKI_LIBRARY_DIR}/common/macros
    ${UAPKI_LIBRARY_DIR}/common/cm-api
    ${UAPKI_LIBRARY_DIR}/common/net
    ${PATH_COMMON_PKIX}
)

target_link_libraries(uapki-apps-common PUBLIC uapkic uapkif)
#  User-Agent запитів HTTP
target_compile_definitions(uapki-apps-common PRIVATE UAPKI_VERSION_STRING="${PROJECT_VERSION}")

if(WIN32)
    target_link_libraries(uapki-apps-common PUBLIC Ws2_32 Bcrypt)
    target_compile_definitions(uapki-apps-common PUBLIC _CRT_SECURE_NO_WARNINGS NOMINMAX NOCRYPT)
endif()
