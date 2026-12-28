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

//  The library as an add-on of Node.js: the package for Node.js loads this very file (process.dlopen), no other native module
//  is needed. The functions of Node-API are taken from the process at run time, other applications do not need them.
//  The ABI of Node-API is stable: https://nodejs.org/api/n-api.html

#if !defined(__ANDROID__) && !defined(__EMSCRIPTEN__) && !defined(UAPKI_STATIC)

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <new>
#include <string>
#include "uapki-sessions-export.h"
#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif


namespace {


typedef struct napi_env__* napi_env;
typedef struct napi_value__* napi_value;
typedef struct napi_ref__* napi_ref;
typedef struct napi_callback_info__* napi_callback_info;
typedef struct napi_deferred__* napi_deferred;
typedef struct napi_async_work__* napi_async_work;
typedef int napi_status;                    //  0 - napi_ok

typedef napi_value (*napi_callback)(napi_env env, napi_callback_info info);
typedef void (*napi_finalize)(napi_env env, void* data, void* hint);
typedef void (*napi_async_execute)(napi_env env, void* data);
typedef void (*napi_async_complete)(napi_env env, napi_status status, void* data);

struct NodeApi {
    napi_status (*create_async_work)(napi_env, napi_value, napi_value, napi_async_execute, napi_async_complete, void*, napi_async_work*);
    napi_status (*create_external)(napi_env, void*, napi_finalize, void*, napi_value*);
    napi_status (*create_function)(napi_env, const char*, size_t, napi_callback, void*, napi_value*);
    napi_status (*create_promise)(napi_env, napi_deferred*, napi_value*);
    napi_status (*create_reference)(napi_env, napi_value, uint32_t, napi_ref*);
    napi_status (*create_string_utf8)(napi_env, const char*, size_t, napi_value*);
    napi_status (*delete_async_work)(napi_env, napi_async_work);
    napi_status (*delete_reference)(napi_env, napi_ref);
    napi_status (*get_cb_info)(napi_env, napi_callback_info, size_t*, napi_value*, napi_value*, void**);
    napi_status (*get_typedarray_info)(napi_env, napi_value, int*, size_t*, void**, napi_value*, size_t*);
    napi_status (*get_undefined)(napi_env, napi_value*);
    napi_status (*get_value_external)(napi_env, napi_value, void**);
    napi_status (*get_value_string_utf8)(napi_env, napi_value, char*, size_t, size_t*);
    napi_status (*queue_async_work)(napi_env, napi_async_work);
    napi_status (*resolve_deferred)(napi_env, napi_deferred, napi_value);
    napi_status (*set_named_property)(napi_env, napi_value, const char*, napi_value);
    napi_status (*throw_error)(napi_env, const char*, const char*);

    template <typename T>
    static bool find (T& function, const char* name) {
#if defined(_WIN32)
        function = (T)(void*)GetProcAddress(GetModuleHandleW(nullptr), name);
#else
        function = (T)dlsym(RTLD_DEFAULT, name);
#endif
        return (function != nullptr);
    }
    bool load (void) {
        return find(create_async_work, "napi_create_async_work") && find(create_external, "napi_create_external") &&
            find(create_function, "napi_create_function") && find(create_promise, "napi_create_promise") &&
            find(create_reference, "napi_create_reference") && find(create_string_utf8, "napi_create_string_utf8") &&
            find(delete_async_work, "napi_delete_async_work") && find(delete_reference, "napi_delete_reference") &&
            find(get_cb_info, "napi_get_cb_info") && find(get_typedarray_info, "napi_get_typedarray_info") &&
            find(get_undefined, "napi_get_undefined") && find(get_value_external, "napi_get_value_external") &&
            find(get_value_string_utf8, "napi_get_value_string_utf8") && find(queue_async_work, "napi_queue_async_work") &&
            find(resolve_deferred, "napi_resolve_deferred") && find(set_named_property, "napi_set_named_property") &&
            find(throw_error, "napi_throw_error");
    }
};  //  end struct NodeApi

const NodeApi* node_api (void)
{
    static NodeApi api;
    static const bool is_loaded = api.load();
    return is_loaded ? &api : nullptr;
}

//  A session or a shared memory. It is used in the thread of JavaScript only
struct Handle {
    UAPKI_SESSION* session;
    UAPKI_SESSION_SHARED_MEMORY* memory;
    size_t calls;                           //  the calls that are not completed
    bool closed;                            //  released, or to be released after the last call

    void release (void) {
        uapki_session_free(session);
        uapki_session_shared_memory_free(memory);
        session = nullptr;
        memory = nullptr;
    }
    void close (void) {
        if (!closed && (calls == 0)) release();
        closed = true;
    }
    void completed (void) {
        calls--;
        if (closed && (calls == 0)) release();
    }
};  //  end struct Handle

struct Call {
    Handle* session;                        //  nullptr - the shared memory, without both - the global context
    Handle* memory;
    std::string request;
    char* answer;
    napi_deferred deferred;
    napi_async_work work;
    napi_ref keep;                          //  what must not be collected until the call is completed
};  //  end struct Call

napi_value fail (napi_env env, const char* message)
{
    node_api()->throw_error(env, nullptr, message);
    return nullptr;
}

Handle* handle_of (napi_env env, napi_value value)
{
    void* data = nullptr;
    return (value && (node_api()->get_value_external(env, value, &data) == 0)) ? (Handle*)data : nullptr;
}

//  The library has no more calls with the object: a call keeps it (Call::keep)
void collected (napi_env, void* data, void*)
{
    Handle* handle = (Handle*)data;
    handle->close();
    delete handle;
}

napi_value new_handle (napi_env env, UAPKI_SESSION* session, UAPKI_SESSION_SHARED_MEMORY* memory)
{
    napi_value rv_value = nullptr;
    Handle* handle = (session || memory) ? new (std::nothrow) Handle{ session, memory, 0, false } : nullptr;
    if (!handle) {
        uapki_session_free(session);
        uapki_session_shared_memory_free(memory);
        return fail(env, "MEMORY_ALLOC_ERROR");
    }
    if (node_api()->create_external(env, handle, collected, nullptr, &rv_value) != 0) {
        collected(env, handle, nullptr);
        return fail(env, "MEMORY_ALLOC_ERROR");
    }
    return rv_value;
}

//  createSession(): external
napi_value create_session (napi_env env, napi_callback_info)
{
    return new_handle(env, uapki_session_create(), nullptr);
}

//  createSharedMemory(): external
napi_value create_shared_memory (napi_env env, napi_callback_info)
{
    return new_handle(env, nullptr, uapki_session_shared_memory_create());
}

//  close(handle): the calls that are not completed are completed, the next ones are refused
napi_value close_handle (napi_env env, napi_callback_info info)
{
    size_t count = 1;
    napi_value arg = nullptr;
    node_api()->get_cb_info(env, info, &count, &arg, nullptr, nullptr);
    Handle* handle = handle_of(env, arg);
    if (!handle) return fail(env, "A session or a shared memory is expected");
    handle->close();
    return nullptr;
}

//  address(Uint8Array): string - the address of its memory for the parameter "ptr"
napi_value address (napi_env env, napi_callback_info info)
{
    size_t count = 1;
    napi_value arg = nullptr, rv_value = nullptr;
    void* data = nullptr;
    node_api()->get_cb_info(env, info, &count, &arg, nullptr, nullptr);
    if (!arg || (node_api()->get_typedarray_info(env, arg, nullptr, nullptr, &data, nullptr, nullptr) != 0)) {
        return fail(env, "Uint8Array is expected");
    }
    char hex[2 * sizeof(void*) + 1];
    for (size_t i = 0; i < 2 * sizeof(void*); i++) {
        hex[i] = "0123456789ABCDEF"[((uintptr_t)data >> (8 * sizeof(void*) - 4 - 4 * i)) & 15];
    }
    node_api()->create_string_utf8(env, hex, 2 * sizeof(void*), &rv_value);
    return rv_value;
}

void execute (napi_env, void* data)
{
    Call* call = (Call*)data;
    if (call->session) {
        call->answer = uapki_session_process(call->session->session, call->memory ? call->memory->memory : nullptr, call->request.c_str());
    }
    else if (call->memory) {
        call->answer = uapki_session_shared_memory_process(call->memory->memory, call->request.c_str());
    }
    else {
        call->answer = process(call->request.c_str());
    }
}

void complete (napi_env env, napi_status, void* data)
{
    Call* call = (Call*)data;
    napi_value answer = nullptr;
    if (!call->answer || (node_api()->create_string_utf8(env, call->answer, SIZE_MAX, &answer) != 0)) {
        node_api()->get_undefined(env, &answer);
    }
    json_free(call->answer);
    if (call->session) call->session->completed();
    if (call->memory) call->memory->completed();
    node_api()->resolve_deferred(env, call->deferred, answer);
    node_api()->delete_reference(env, call->keep);
    node_api()->delete_async_work(env, call->work);
    delete call;
}

//  call(request: string, session: external | undefined, memory: external | undefined, keep: object): Promise<string | undefined>
//  The library works in a thread of the pool of Node.js. undefined - there is no memory for the answer
napi_value call_library (napi_env env, napi_callback_info info)
{
    const NodeApi& api = *node_api();
    size_t count = 4, length = 0;
    napi_value args[4] = { nullptr, nullptr, nullptr, nullptr }, name = nullptr, promise = nullptr;
    api.get_cb_info(env, info, &count, args, nullptr, nullptr);
    if (!args[0] || (api.get_value_string_utf8(env, args[0], nullptr, 0, &length) != 0)) return fail(env, "A request is expected");

    Call* call = new (std::nothrow) Call();
    if (!call) return fail(env, "MEMORY_ALLOC_ERROR");
    try {
        call->request.resize(length + 1);
    }
    catch (const std::exception&) {
        delete call;
        return fail(env, "MEMORY_ALLOC_ERROR");
    }
    call->session = handle_of(env, args[1]);
    call->memory = handle_of(env, args[2]);
    if ((call->session && call->session->closed) || (call->memory && call->memory->closed)) {
        delete call;
        return fail(env, "The session or the shared memory is closed");
    }
    if (
        (api.get_value_string_utf8(env, args[0], &call->request[0], length + 1, &length) != 0) ||
        (api.create_string_utf8(env, "uapki", SIZE_MAX, &name) != 0) ||
        (api.create_async_work(env, nullptr, name, execute, complete, call, &call->work) != 0)
    ) {
        delete call;
        return fail(env, "MEMORY_ALLOC_ERROR");
    }
    if ((api.create_reference(env, args[3], 1, &call->keep) != 0) || (api.create_promise(env, &call->deferred, &promise) != 0)) {
        if (call->keep) api.delete_reference(env, call->keep);
        api.delete_async_work(env, call->work);
        delete call;
        return fail(env, "MEMORY_ALLOC_ERROR");
    }
    if (call->session) call->session->calls++;
    if (call->memory) call->memory->calls++;
    if (api.queue_async_work(env, call->work) != 0) {
        complete(env, 0, call);
    }
    return promise;
}


}   //  end namespace


extern "C" UAPKI_EXPORT napi_value napi_register_module_v1 (napi_env env, napi_value exports)
{
    static const struct { const char* name; napi_callback function; } FUNCTIONS[] = {
        { "createSession", create_session },
        { "createSharedMemory", create_shared_memory },
        { "close", close_handle },
        { "address", address },
        { "call", call_library }
    };
    const NodeApi* api = node_api();
    if (!api) return nullptr;

    for (const auto& it : FUNCTIONS) {
        napi_value function = nullptr;
        if (
            (api->create_function(env, it.name, SIZE_MAX, it.function, nullptr, &function) != 0) ||
            (api->set_named_property(env, exports, it.name, function) != 0)
        ) return nullptr;
    }
    return exports;
}

#endif
