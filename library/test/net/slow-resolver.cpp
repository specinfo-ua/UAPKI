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

//  For test-net.py --lib: is loaded before other libraries (LD_PRELOAD, DYLD_INSERT_LIBRARIES) and makes getaddrinfo() of the
//  system slow for the names "slow-<ms>.test", they are resolved to 127.0.0.1

#include <dlfcn.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>


typedef int (*ResolverFunction)(const char*, const char*, const struct addrinfo*, struct addrinfo**);

static int resolve_slowly (
        ResolverFunction original,
        const char* host,
        const char* port,
        const struct addrinfo* hints,
        struct addrinfo** list
)
{
    const bool is_digits_only = hints && ((hints->ai_flags & AI_NUMERICHOST) != 0);
    if (!host || is_digits_only || (strncmp(host, "slow-", 5) != 0)) return original(host, port, hints, list);

    usleep((useconds_t)(1000 * atoi(host + 5)));
    return original("127.0.0.1", port, hints, list);
}

#ifdef __APPLE__

static int slow_getaddrinfo (const char* host, const char* port, const struct addrinfo* hints, struct addrinfo** list)
{
    return resolve_slowly(getaddrinfo, host, port, hints, list);
}

__attribute__((used, section("__DATA,__interpose"))) static struct {
    const void* replacement;
    const void* original;
} interpose = { (const void*)&slow_getaddrinfo, (const void*)&getaddrinfo };

#else

extern "C" int getaddrinfo (const char* host, const char* port, const struct addrinfo* hints, struct addrinfo** list)
{
    return resolve_slowly((ResolverFunction)dlsym(RTLD_NEXT, "getaddrinfo"), host, port, hints, list);
}

#endif
