package uapki

import (
	"syscall"
	"unsafe"
)

type symbol uintptr

// object is a session or a shared memory of the library
type object uintptr

func open(path string) (func(name string) symbol, error) {
	handle, err := syscall.LoadLibrary(path)
	if err != nil {
		return nil, err
	}
	return func(name string) symbol {
		address, _ := syscall.GetProcAddress(handle, name)
		return symbol(address)
	}, nil
}

func (f symbol) create() object {
	address, _, _ := syscall.SyscallN(uintptr(f))
	return object(address)
}

func (f symbol) free(o object) { syscall.SyscallN(uintptr(f), uintptr(o)) }

// request calls a function that takes objects (from none to two) and the text of a request
func (l *library) request(f symbol, text []byte, objects ...object) ([]byte, error) {
	request := append(append(make([]byte, 0, len(text)+1), text...), 0)
	var answer uintptr
	switch len(objects) {
	case 0:
		answer, _, _ = syscall.SyscallN(uintptr(f), uintptr(unsafe.Pointer(&request[0])))
	case 1:
		answer, _, _ = syscall.SyscallN(uintptr(f), uintptr(objects[0]), uintptr(unsafe.Pointer(&request[0])))
	default:
		answer, _, _ = syscall.SyscallN(uintptr(f), uintptr(objects[0]), uintptr(objects[1]), uintptr(unsafe.Pointer(&request[0])))
	}
	if answer == 0 {
		return nil, errMemory()
	}
	defer syscall.SyscallN(uintptr(l.jsonFree), answer)
	// The memory of the library does not move: the address may be used as a pointer
	begin := *(*unsafe.Pointer)(unsafe.Pointer(&answer))
	size := 0
	for *(*byte)(unsafe.Add(begin, size)) != 0 {
		size++
	}
	return append([]byte(nil), unsafe.Slice((*byte)(begin), size)...), nil
}
