package uapki

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// library is the native library: the addresses of its functions
type library struct {
	process, jsonFree                       symbol
	sessionCreate, sessionFree              symbol
	sessionProcess                          symbol
	memoryCreate, memoryFree, memoryProcess symbol
}

// native loads the library once, by the first call; it stays loaded till the end of the process
var native = sync.OnceValues(func() (*library, error) {
	lookup, err := open(libraryPath())
	if err != nil {
		return nil, fmt.Errorf("uapki: %w", err)
	}
	l := new(library)
	for name, function := range map[string]*symbol{
		"process":                             &l.process,
		"json_free":                           &l.jsonFree,
		"uapki_session_create":                &l.sessionCreate,
		"uapki_session_free":                  &l.sessionFree,
		"uapki_session_process":               &l.sessionProcess,
		"uapki_session_shared_memory_create":  &l.memoryCreate,
		"uapki_session_shared_memory_free":    &l.memoryFree,
		"uapki_session_shared_memory_process": &l.memoryProcess,
	} {
		if *function = lookup(name); *function == 0 {
			return nil, &Error{Code: 0x1016, Name: "NOT_SUPPORTED"} // a library before version 3.0
		}
	}
	return l, nil
})

// libraryPath: UAPKI_LIBRARY, then the file next to the program, then the search of the system
func libraryPath() string {
	if path := os.Getenv("UAPKI_LIBRARY"); path != "" {
		return path
	}
	name := "libuapki.so"
	switch runtime.GOOS {
	case "windows":
		name = "uapki.dll"
	case "darwin":
		name = "libuapki.dylib"
	}
	if program, err := os.Executable(); err == nil {
		if path := filepath.Join(filepath.Dir(program), name); fileExists(path) {
			return path
		}
	}
	return name
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
