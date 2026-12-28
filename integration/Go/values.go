package uapki

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unsafe"
)

const (
	timeFormat      = "2006-01-02 15:04:05"
	timeFormatShort = "2006-01-02 15:04"
)

// Time is a time with the accuracy of a second. The library gives it in UTC, a zero one is absent
type Time struct {
	time.Time
}

// TimeOf makes a parameter of a time
func TimeOf(value time.Time) Time {
	return Time{value.UTC().Truncate(time.Second)}
}

// MarshalJSON makes the text the library reads
func (t Time) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.UTC().Format(timeFormat))
}

// UnmarshalJSON reads a time of the library
func (t *Time) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil || text == "" {
		return err
	}
	format := timeFormat
	if len(text) == len(timeFormatShort) {
		format = timeFormatShort
	}
	value, err := time.Parse(format, text)
	t.Time = value
	return err
}

// Address is an address of data that the library reads or writes in place, without copying: a mapped file, for example. The
// data must not move until the call returns: memory of Go is to be pinned (runtime.Pinner)
type Address uintptr

// AddressOf returns the address of the data, their number of octets is the parameter Size
func AddressOf(data []byte) Address {
	return Address(unsafe.Pointer(unsafe.SliceData(data)))
}

// MarshalJSON makes the text the library reads: hexadecimal, the most significant octet is the first
func (a Address) MarshalJSON() ([]byte, error) {
	octets := binary.BigEndian.AppendUint64(nil, uint64(a))
	return json.Marshal(hex.EncodeToString(octets[8-unsafe.Sizeof(a):]))
}

// Responder tells who has signed an OCSP response: by the identifier of the key or by the name
type Responder struct {
	// Identifier of the key; empty if the name is given
	KeyID string
	// The name: its attributes; nil if the key is given
	Name map[string]string
}

// MarshalJSON makes the value as it is in the JSON API
func (r Responder) MarshalJSON() ([]byte, error) {
	if r.Name != nil {
		return json.Marshal(r.Name)
	}
	return json.Marshal(r.KeyID)
}

// UnmarshalJSON reads a text or an object
func (r *Responder) UnmarshalJSON(data []byte) error {
	if strings.HasPrefix(string(data), "{") {
		return json.Unmarshal(data, &r.Name)
	}
	return json.Unmarshal(data, &r.KeyID)
}

// StringList is a list; the library may return it as one text with semicolons
type StringList []string

// UnmarshalJSON reads a list or a text
func (l *StringList) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) != nil {
		return json.Unmarshal(data, (*[]string)(l))
	}
	*l = nil
	if text != "" {
		*l = strings.Split(text, ";")
	}
	return nil
}

// Error is an error of the library. A text for the user is the work of the application: it has the code, the name and the
// details
type Error struct {
	// Code of the error
	Code int
	// Name of the error, for example "CERT_NOT_FOUND"
	Name string
	// What the library says about the error besides the code, for example the certificates that are missing
	Details *ErrorDetails
}

func (e *Error) Error() string {
	name := e.Name
	if name == "" {
		name = "UAPKI_ERROR"
	}
	return fmt.Sprintf("%s (0x%04X)", name, e.Code)
}
