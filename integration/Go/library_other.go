//go:build !windows && !(unix && cgo)

package uapki

import "errors"

type symbol uintptr

type object uintptr

func open(string) (func(name string) symbol, error) {
	return nil, errors.New("the package needs cgo on this system: CGO_ENABLED=1 and a C compiler")
}

func (symbol) create() object { return 0 }

func (symbol) free(object) {}

func (*library) request(symbol, []byte, ...object) ([]byte, error) { return nil, errMemory() }
