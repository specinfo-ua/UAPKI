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

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <dlfcn.h>
#include <netdb.h>
#include <sys/socket.h>
#endif

#include "name-resolver.h"
#include <condition_variable>
#include <exception>
#include <memory>
#include <mutex>
#include <string.h>
#include <thread>


using namespace std;


namespace UapkiNS {

namespace Net {


//  A lookup that works in its own thread. Whoever leaves last, the request or the thread, frees it
struct Lookup {
    mutex               mtx;
    condition_variable  finished;
    bool                isFinished;
    vector<Address>     addresses;

    Lookup (void) : isFinished(false) {}
};


static vector<Address> lookUp (
        const string& host,
        const uint16_t port,
        const int flags
)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = flags;

    vector<Address> rv;
    struct addrinfo* list = nullptr;
    if (getaddrinfo(host.c_str(), to_string(port).c_str(), &hints, &list) != 0) return rv;

    for (const struct addrinfo* it = list; it; it = it->ai_next) {
        const uint8_t* octets = (const uint8_t*)it->ai_addr;
        rv.push_back(Address{ it->ai_family, Bytes(octets, octets + it->ai_addrlen) });
    }
    freeaddrinfo(list);
    return rv;
}   //  lookUp

//  An application may unload the library while a lookup still works: the library refers to itself and stays in the memory
static bool keep_library_loaded (void)
{
#ifdef _WIN32
    HMODULE module = nullptr;
    return (GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCWSTR)(void*)&keep_library_loaded,
        &module
    ) != 0);
#else
    Dl_info info;
    return (dladdr((void*)&keep_library_loaded, &info) != 0) && (dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD) != nullptr);
#endif
}   //  keep_library_loaded

//  getaddrinfo() cannot be interrupted, so it has a thread of its own. The thread uses only its Lookup and the system:
//  a request that is stopped leaves it alone, and it does not matter what happens to the library meanwhile
static void start_lookup (
        const shared_ptr<Lookup>& lookup,
        const string& host,
        const uint16_t port
)
{
    static const bool is_kept = keep_library_loaded();
    (void)is_kept;

    thread([lookup, host, port]() {
        vector<Address> addresses;
        try {
            addresses = lookUp(host, port, 0);
        }
        catch (const exception&) {
            //  No memory: the same as a name that is not resolved
        }
        lock_guard<mutex> lock(lookup->mtx);
        lookup->addresses.swap(addresses);
        lookup->isFinished = true;
        lookup->finished.notify_one();
    }).detach();
}   //  start_lookup


vector<Address> resolveName (
        const string& host,
        const uint16_t port,
        const Waiting& waiting
)
{
    //  An address in digits is not looked up, so it needs no thread
    vector<Address> rv = lookUp(host, port, AI_NUMERICHOST);
    if (!rv.empty()) return rv;

    const shared_ptr<Lookup> lookup = make_shared<Lookup>();
    start_lookup(lookup, host, port);

    unique_lock<mutex> lock(lookup->mtx);
    while (!lookup->isFinished) {
        lookup->finished.wait_for(lock, chrono::milliseconds(waiting.partMs()));
    }
    rv.swap(lookup->addresses);
    if (rv.empty()) throw Failure(Error::RESOLVE);
    return rv;
}   //  resolveName


}   //  end namespace Net

}   //  end namespace UapkiNS
