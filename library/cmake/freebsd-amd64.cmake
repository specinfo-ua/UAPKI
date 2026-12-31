#  Cross-build for FreeBSD x86-64 on FreeBSD of another architecture (clang of the base system):
#    fetch https://download.freebsd.org/releases/amd64/<release>/base.txz
#    tar -xf base.txz -C <sysroot> ./lib ./usr/lib ./usr/include ./libexec
#    cmake -S library -B build -DCMAKE_TOOLCHAIN_FILE=library/cmake/freebsd-amd64.cmake -DFREEBSD_SYSROOT=<sysroot>
set(CMAKE_SYSTEM_NAME FreeBSD)
set(CMAKE_SYSTEM_PROCESSOR amd64)
set(FREEBSD_SYSROOT "" CACHE PATH "Directory with base.txz of FreeBSD amd64")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES FREEBSD_SYSROOT)
set(CMAKE_SYSROOT "${FREEBSD_SYSROOT}")
set(CMAKE_C_COMPILER cc)
set(CMAKE_CXX_COMPILER c++)
set(CMAKE_C_COMPILER_TARGET x86_64-unknown-freebsd)
set(CMAKE_CXX_COMPILER_TARGET x86_64-unknown-freebsd)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
