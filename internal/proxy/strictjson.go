package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// Upstream JSON is read strictly, so that prexy and the client can't
// understand one message in two ways. encoding/json alone takes the last of
// several equal keys and matches field names without regard to case; a client
// that reads the first key, or reads names exactly, would act on a value prexy
// never checked.
//
// decodeMessage is for a whole message and decode for a part of one that
// decodeMessage, or uniqueKeys, has already accepted.

// maxJSONDepth bounds nesting, as encoding/json does when it unmarshals.
const maxJSONDepth = 10000

// decodeMessage reads a whole upstream message into v. It fails if any object
// in the message, at any depth, has the same key twice, and where decode fails.
func decodeMessage(data []byte, v any) error {
	if err := uniqueKeys(data); err != nil {
		return err
	}
	return decode(data, v)
}

// decode reads upstream JSON into v, a pointer to a struct whose fields all
// have json tags. It fails if an object has a key that differs only in case
// from a field it is read into, at any depth that v describes, and where
// json.Unmarshal fails.
func decode(data []byte, v any) error {
	if err := exactNames(data, reflect.TypeOf(v).Elem()); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// uniqueKeys checks that data is one JSON value in which no object, at any
// depth, has the same key twice.
func uniqueKeys(data []byte) error {
	if !json.Valid(data) {
		return errors.New("not valid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// Numbers are not prexy's to judge here: as float64 one such as 1e1000,
	// which is valid JSON, would fail the scan.
	dec.UseNumber()
	return scanKeys(dec, 0)
}

// scanKeys reads one value from dec, which holds valid JSON.
func scanKeys(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := key.(string)
			if seen[name] {
				return fmt.Errorf("duplicate key %s", safeName(name))
			}
			seen[name] = true
			if err := scanKeys(dec, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := scanKeys(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// exactNames checks the keys of data against the fields of t, as decode
// describes. It leaves values of the wrong type for json.Unmarshal to report.
func exactNames(data []byte, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		var obj map[string]json.RawMessage
		if json.Unmarshal(data, &obj) != nil {
			return nil
		}
		for key, value := range obj {
			for i := range t.NumField() {
				f := t.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if key == name {
					if err := exactNames(value, f.Type); err != nil {
						return err
					}
				} else if strings.EqualFold(key, name) {
					return fmt.Errorf("key %s is not spelled %q", safeName(key), name)
				}
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil // json.RawMessage: read by a later decode
		}
		var elems []json.RawMessage
		if json.Unmarshal(data, &elems) != nil {
			return nil
		}
		for _, e := range elems {
			if err := exactNames(e, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}
