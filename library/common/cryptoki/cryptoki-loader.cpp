/*
 * Copyright (c) 2026, The UAPKI Project Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "cryptoki-loader.h"
#include <stdio.h>
#include <string>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


namespace Cryptoki {


//  The directory of the library this code is a part of, with the separator at the end; empty if it is not known
static string get_own_dir (void)
{
    static const char own_address = 0;
    string path;

#if defined(_WIN32)
    HMODULE module = nullptr;
    wstring wpath(32768, L'\0');   //  the longest path of Windows
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)&own_address, &module)
        && (GetModuleFileNameW(module, &wpath[0], (DWORD)wpath.size()) > 0)) {
        path.resize(3 * wpath.size());
        const int len = WideCharToMultiByte(CP_UTF8, 0, wpath.c_str(), -1, &path[0], (int)path.size(), nullptr, nullptr);
        path.resize((len > 0) ? len - 1 : 0);
    }
#else
    Dl_info info;
    if (dladdr(&own_address, &info) && info.dli_fname) {
        path = info.dli_fname;
    }
#endif

    return path.substr(0, path.find_last_of("/\\") + 1);
}


Version::Version (void)
{
    //  Note: initialize members (major and minor) here - this is restriction of compiler GCC version 4.8.5
    major = minor = 0;
}

string Version::toString (void) const
{
    return to_string(major) + string(".") + to_string(minor);
}


Loader::Loader (void)
    : m_HandleDLib(nullptr)
    , m_FunctionList(nullptr)
    , m_FunctionList32(nullptr)
    , m_FunctionListSis(nullptr)
{
    DEBUG_OUTCON(puts("Cryptoki::Loader::Loader"));
}

Loader::~Loader (void)
{
    DEBUG_OUTCON(puts("Cryptoki::Loader::~Loader"));
    unload();
}

bool Loader::load (
        const string& libName
)
{
    unload();

    bool ok = false;
    const string lib_name = getLibName(libName);
    DEBUG_OUTCON(printf("Loader.load('%s'), lib_name: '%s'\n", libName.c_str(), lib_name.c_str()));

    m_HandleDLib = DL_LOAD_LIBRARY(lib_name.c_str());
    if (!m_HandleDLib) {
        //  Windows and Linux with musl do not look for it next to the library that loads it
        const string own_dir = get_own_dir();
        if (!own_dir.empty()) {
            m_HandleDLib = DL_LOAD_LIBRARY((own_dir + lib_name).c_str());
        }
    }
    DEBUG_OUTCON(printf("Loader.load(), m_HandleDLib: %p\n", m_HandleDLib));

    if (m_HandleDLib) {
        CK_C_GetFunctionList get_function_list = (CK_C_GetFunctionList)DL_GET_PROC_ADDRESS(m_HandleDLib, "C_GetFunctionList");
        if (get_function_list) {
            const CK_RV rv = get_function_list(&m_FunctionList);
            ok = (rv == CKR_OK);
        }

        //  A library of PKCS #11 3.x gives the list of the functions of the version 3.2 by C_GetInterface
        CK_C_GetInterface get_interface = (CK_C_GetInterface)DL_GET_PROC_ADDRESS(m_HandleDLib, "C_GetInterface");
        if (ok && get_interface) {
            CK_VERSION version = { 3, 2 };
            CK_INTERFACE_PTR iface = nullptr;
            if ((get_interface((CK_UTF8CHAR_PTR)"PKCS 11", &version, &iface, 0) == CKR_OK) && iface) {
                m_FunctionList32 = (CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList;
            }

            iface = nullptr;
            if ((get_interface((CK_UTF8CHAR_PTR)CK_SIS_INTERFACE_NAME, nullptr, &iface, 0) == CKR_OK) && iface) {
                m_FunctionListSis = (CK_SIS_FUNCTION_LIST_PTR)iface->pFunctionList;
            }
        }

        if (!ok) {
            unload();
        }
    }

    DEBUG_OUTCON(printf("Loader.load(), ok: %d\n", ok));
    return ok;
}

void Loader::unload (void)
{
    if (m_HandleDLib) {
        DL_FREE_LIBRARY(m_HandleDLib);
        m_HandleDLib = nullptr;
        m_FunctionList = nullptr;
        m_FunctionList32 = nullptr;
        m_FunctionListSis = nullptr;
    }
}

Version Loader::getApiVersion (void) const
{
    Version rv_ver;
    if (m_FunctionList) {
        rv_ver.major = m_FunctionList->version.major;
        rv_ver.minor = m_FunctionList->version.minor;
    }
    return rv_ver;
}

string Loader::getLibName (
        const string& libName
)
{
    return string(LIBNAME_PREFIX) + libName + string(".") + string(LIBNAME_EXT);
}


}   //  end namespace Cryptoki
