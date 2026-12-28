project(uapki-hostapp LANGUAGES CXX)

#  Бібліотеку uapki завантажує під час роботи з каталогу, де лежить сам

include(${CMAKE_CURRENT_SOURCE_DIR}/../app-install.cmake)

set(PATH_LOADERS ${CMAKE_CURRENT_SOURCE_DIR}/../../library/common/loaders)

add_executable(uapki-hostapp
    uapki-hostapp.cpp
    ${PATH_LOADERS}/uapki-loader.cpp
)
target_include_directories(uapki-hostapp PRIVATE ${PATH_LOADERS})
set_target_properties(uapki-hostapp PROPERTIES
    CXX_STANDARD 11
    CXX_STANDARD_REQUIRED ON
    CXX_VISIBILITY_PRESET hidden
)
target_link_libraries(uapki-hostapp PRIVATE ${CMAKE_DL_LIBS})

uapki_app_install(uapki-hostapp)
