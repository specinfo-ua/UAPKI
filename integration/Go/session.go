// Package uapki makes and validates electronic signatures (CAdES, XAdES, CMS), encrypts data and works with certificates by
// Ukrainian and international algorithms. It is a typed wrapper of the native library UAPKI 3.0.
//
// A [Session] is an independent context of the library, [Init] of it is the first method to call. The methods are the methods
// of the JSON API, their names are in the descriptions. An error of the library is an [*Error].
//
// [Init]: https://pkg.go.dev/github.com/specinfo-ua/UAPKI/integration/Go/v3#MemoryMethods.Init
package uapki

import "sync"

// handle is a native object: it is freed after the calls that use it are done
type handle struct {
	calls  sync.RWMutex
	object object
	isOpen bool
	free   symbol
	closed *Error
}

func newHandle(o object, free symbol, closed *Error) (*handle, error) {
	if o == 0 {
		return nil, errMemory()
	}
	return &handle{object: o, isOpen: true, free: free, closed: closed}, nil
}

// use returns the function that ends the use
func (h *handle) use() (func(), error) {
	h.calls.RLock()
	if !h.isOpen {
		h.calls.RUnlock()
		return nil, h.closed
	}
	return h.calls.RUnlock, nil
}

func (h *handle) close() {
	h.calls.Lock()
	defer h.calls.Unlock()
	if h.isOpen {
		h.isOpen = false
		h.free.free(h.object)
	}
}

func errMemory() *Error { return &Error{Code: 0x0001, Name: "MEMORY_ALLOC_ERROR"} }

// SharedMemory has certificates, CRLs and trusted lists that several sessions use together. Close it after the sessions
type SharedMemory struct {
	MemoryMethods
	memory *handle
}

// NewSharedMemory makes an empty shared memory
func NewSharedMemory() (*SharedMemory, error) {
	l, err := native()
	if err != nil {
		return nil, err
	}
	memory, err := newHandle(l.memoryCreate.create(), l.memoryFree, &Error{Code: 0x101E, Name: "INVALID_SHARED_MEMORY"})
	if err != nil {
		return nil, err
	}
	m := &SharedMemory{memory: memory}
	m.caller = m
	return m, nil
}

// Process sends a request as it is in the JSON API: {"method": ..., "parameters": ...} - and returns the whole answer
func (m *SharedMemory) Process(request []byte) ([]byte, error) {
	done, err := m.memory.use()
	if err != nil {
		return nil, err
	}
	defer done()
	l, _ := native()
	return l.request(l.memoryProcess, request, m.memory.object)
}

// Close waits for the calls that are running and frees the memory
func (m *SharedMemory) Close() { m.memory.close() }

// Session is an independent context of the library: its own settings, caches, opened storage and selected key.
//
// A session may be used from several goroutines, but its storage and its selected key are the same for all of them:
// signatures of different users are made in different sessions, which do not wait for each other
type Session struct {
	SessionMethods
	session *handle
	memory  *SharedMemory
}

// NewSession makes a session; memory is nil if it has no shared memory
func NewSession(memory *SharedMemory) (*Session, error) {
	l, err := native()
	if err != nil {
		return nil, err
	}
	session, err := newHandle(l.sessionCreate.create(), l.sessionFree, &Error{Code: 0x101D, Name: "INVALID_SESSION"})
	if err != nil {
		return nil, err
	}
	s := &Session{session: session, memory: memory}
	s.caller = s
	return s, nil
}

// Process sends a request as it is in the JSON API: {"method": ..., "parameters": ...} - and returns the whole answer
func (s *Session) Process(request []byte) ([]byte, error) {
	done, err := s.session.use()
	if err != nil {
		return nil, err
	}
	defer done()
	var memory object
	if s.memory != nil {
		done, err := s.memory.memory.use()
		if err != nil {
			return nil, err
		}
		defer done()
		memory = s.memory.memory.object
	}
	l, _ := native()
	return l.request(l.sessionProcess, request, s.session.object, memory)
}

// Close waits for the calls that are running and frees the session
func (s *Session) Close() { s.session.close() }

// Global is the global context of the library, one for the process, as in the versions 2.x
type Global struct {
	SessionMethods
}

// NewGlobal returns the global context
func NewGlobal() (*Global, error) {
	if _, err := native(); err != nil {
		return nil, err
	}
	g := new(Global)
	g.caller = g
	return g, nil
}

// Process sends a request as it is in the JSON API: {"method": ..., "parameters": ...} - and returns the whole answer
func (g *Global) Process(request []byte) ([]byte, error) {
	l, err := native()
	if err != nil {
		return nil, err
	}
	return l.request(l.process, request)
}
