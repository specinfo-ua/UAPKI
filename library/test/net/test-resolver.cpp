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

//  Stands in for getaddrinfo() in the tests: "slow-<ms>.test" is resolved to 127.0.0.1 after the time, "none.test" does not
//  exist, "many.test" has an address that refuses, one that is silent and 127.0.0.1; other names are resolved by the system

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include <chrono>
#include <stdlib.h>
#include <string>
#include <thread>


using namespace std;


extern "C" int test_getaddrinfo (
        const char* host,
        const char* port,
        const struct addrinfo* hints,
        struct addrinfo** list
)
{
    const string name = host;
    const bool is_digits_only = ((hints->ai_flags & AI_NUMERICHOST) != 0);
    if (!is_digits_only && (name == "none.test")) return EAI_NONAME;

    if (!is_digits_only && (name.compare(0, 5, "slow-") == 0)) {
        this_thread::sleep_for(chrono::milliseconds(atoi(name.c_str() + 5)));
        return getaddrinfo("127.0.0.1", port, hints, list);
    }
    if (!is_digits_only && (name == "many.test")) {
        //  The list is freed by freeaddrinfo() by parts of the lists it is made from
        struct addrinfo *second = nullptr, *third = nullptr;
        const int ret = getaddrinfo("127.0.0.2", port, hints, list);
        if ((ret != 0) || (getaddrinfo("192.0.2.1", port, hints, &second) != 0) || (getaddrinfo("127.0.0.1", port, hints, &third) != 0)) return EAI_NONAME;
        second->ai_next = third;
        (*list)->ai_next = second;
        return 0;
    }
    return getaddrinfo(host, port, hints, list);
}
