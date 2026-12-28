//go:build unix && cgo

package uapki

/*
#cgo linux LDFLAGS: -ldl

#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

typedef void* (*create_function)(void);
typedef void (*free_function)(void*);
typedef char* (*process_function)(const char*);
typedef char* (*process1_function)(void*, const char*);
typedef char* (*process2_function)(void*, void*, const char*);

// The objects of the library are numbers for Go: they are not addresses
static uintptr_t call_create(uintptr_t f) { return (uintptr_t)((create_function)f)(); }
static void call_free(uintptr_t f, uintptr_t object) { ((free_function)f)((void*)object); }
static char* call_process(uintptr_t f, const char* request) { return ((process_function)f)(request); }
static char* call_process1(uintptr_t f, uintptr_t object, const char* request) { return ((process1_function)f)((void*)object, request); }
static char* call_process2(uintptr_t f, uintptr_t session, uintptr_t memory, const char* request) { return ((process2_function)f)((void*)session, (void*)memory, request); }
*/
import "C"

import (
	"errors"
	"unsafe"
)

type symbol uintptr

// object is a session or a shared memory of the library
type object uintptr

func open(path string) (func(name string) symbol, error) {
	text := C.CString(path)
	defer C.free(unsafe.Pointer(text))
	handle := C.dlopen(text, C.RTLD_NOW|C.RTLD_LOCAL)
	if handle == nil {
		return nil, errors.New(C.GoString(C.dlerror()))
	}
	return func(name string) symbol {
		text := C.CString(name)
		defer C.free(unsafe.Pointer(text))
		return symbol(C.dlsym(handle, text))
	}, nil
}

func (f symbol) create() object { return object(C.call_create(C.uintptr_t(f))) }

func (f symbol) free(o object) { C.call_free(C.uintptr_t(f), C.uintptr_t(o)) }

// request calls a function that takes objects (from none to two) and the text of a request
func (l *library) request(f symbol, text []byte, objects ...object) ([]byte, error) {
	request := C.CString(string(text))
	defer C.free(unsafe.Pointer(request))
	var answer *C.char
	switch len(objects) {
	case 0:
		answer = C.call_process(C.uintptr_t(f), request)
	case 1:
		answer = C.call_process1(C.uintptr_t(f), C.uintptr_t(objects[0]), request)
	default:
		answer = C.call_process2(C.uintptr_t(f), C.uintptr_t(objects[0]), C.uintptr_t(objects[1]), request)
	}
	if answer == nil {
		return nil, errMemory()
	}
	defer C.call_free(C.uintptr_t(l.jsonFree), C.uintptr_t(uintptr(unsafe.Pointer(answer))))
	return []byte(C.GoString(answer)), nil
}
