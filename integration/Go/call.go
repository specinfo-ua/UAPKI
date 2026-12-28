package uapki

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// caller sends a request to a context of the library and returns the answer, both are JSON
type caller interface {
	Process(request []byte) ([]byte, error)
}

// inspect is for the tests: it sees the result of each method
var inspect func(method string, result json.RawMessage)

func callNone(c caller, method string, parameters any) error {
	_, err := call[json.RawMessage](c, method, "", parameters)
	return err
}

func callObject[T any](c caller, method, field string, parameters any) (*T, error) {
	value, err := call[T](c, method, field, parameters)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

// call returns the result of the method or its field. "BUILD_CMS_2PASS.step1": the parameters and the result are in "step1";
// "LIST_TRUST_LISTS/updates": one more method of the wrapper for LIST_TRUST_LISTS
func call[T any](c caller, method, field string, parameters any) (T, error) {
	var value T
	name, _, _ := strings.Cut(method, "/")
	name, step, _ := strings.Cut(name, ".")
	if step != "" {
		parameters = map[string]any{step: parameters}
	}
	request, err := json.Marshal(struct {
		Method     string `json:"method"`
		Parameters any    `json:"parameters,omitzero"`
	}{name, parameters})
	if err != nil {
		return value, err
	}
	text, err := c.Process(request)
	if err != nil {
		return value, err
	}
	var answer struct {
		ErrorCode int             `json:"errorCode"`
		Error     string          `json:"error"`
		Result    json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(text, &answer); err != nil {
		return value, fmt.Errorf("uapki: the answer to %s: %w", name, err)
	}

	result := answer.Result
	// With a report on the signatures the error only tells that they are not valid
	if answer.ErrorCode != 0 && !(hasReport[name] && member(result, "signatureInfos") != nil) {
		failure := &Error{Code: answer.ErrorCode, Name: answer.Error}
		if len(result) > len("{}") && json.Unmarshal(result, &failure.Details) != nil {
			failure.Details = nil
		}
		return value, failure
	}
	for _, key := range []string{step, field} {
		if key != "" {
			result = member(result, key)
		}
	}
	if inspect != nil {
		inspect(method, result)
	}
	if len(result) > 0 {
		if err := json.Unmarshal(result, &value); err != nil {
			return value, fmt.Errorf("uapki: the result of %s: %w", name, err)
		}
	}
	if augmented, ok := any(&value).(*AugmentResult); ok {
		augmented.ErrorCode = &answer.ErrorCode
	}
	return value, nil
}

var hasReport = map[string]bool{"VERIFY": true, "AUGMENT_CMS": true, "AUGMENT_XADES": true}

func member(object json.RawMessage, name string) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(object, &fields) != nil {
		return nil
	}
	return fields[name]
}

// optional is the only parameter of a method, if it has a value
func optional(name string, value any) any {
	if reflect.ValueOf(value).IsZero() {
		return nil
	}
	return map[string]any{name: value}
}
