package proxy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUniqueKeys(t *testing.T) {
	for in, ok := range map[string]bool{
		`{}`:                                true,
		`null`:                              true,
		`[1,"a",{"a":1},{"a":2}]`:           true,
		`{"a":{"a":{"a":1}},"b":[{"a":1}]}`: true,
		`{"a":1,"A":2}`:                     true, // case is decode's business
		`{"a":1e1000,"b":-1E-1000}`:         true, // so are numbers
		`{"a":1,"a":2}`:                     false,
		`{"a":1,"b":2,"a":1}`:               false,
		`{"a":1,"\u0061":2}`:                false, // the same key, escaped
		`{"":1,"":2}`:                       false,
		`{"x":{"a":1,"a":2}}`:               false,
		`{"x":[0,{"y":{"a":1,"a":2}}]}`:     false,
		`[[[{"a":null,"a":null}]]]`:         false,
		`{"a":1} {"a":2}`:                   false,
		`{"a":1,}`:                          false,
		`{"a" 1}`:                           false,
		`{"a":1`:                            false,
		``:                                  false,
		strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2): false,
	} {
		if err := uniqueKeys([]byte(in)); (err == nil) != ok {
			t.Errorf("%.60s: err = %v, want ok = %v", in, err, ok)
		}
	}
}

func TestDecode(t *testing.T) {
	type inner struct {
		ID   string          `json:"id"`
		Args json.RawMessage `json:"args,omitempty"`
	}
	type outer struct {
		Type  string  `json:"type"`
		One   inner   `json:"one"`
		Ptr   *inner  `json:"ptr"`
		Many  []inner `json:"many"`
		Count int     `json:"count"`
	}
	for in, ok := range map[string]bool{
		`{"type":"x","one":{"id":"a"},"ptr":{"id":"b"},"many":[{"id":"c"}],"count":1}`: true,
		`{"other":1,"one":{"Other":2}}`:      true, // unknown names are not prexy's to judge
		`{"one":{"args":{"ID":1,"Type":2}}}`: true, // raw parts are read by a later decode
		`{"one":null,"many":null}`:           true,
		`{"Type":"x"}`:                       false,
		`{"type":"x","TYPE":"y"}`:            false,
		`{"one":{"Id":"a"}}`:                 false,
		`{"one":{"id":"a","ID":"b"}}`:        false,
		`{"one":{"ARGS":{}}}`:                false,
		`{"ptr":{"iD":"a"}}`:                 false,
		`{"many":[{"id":"a"},{"Id":"b"}]}`:   false,
		`{"Many":[]}`:                        false,
		`{"\u0054ype":"x"}`:                  false, // "Type", escaped
		`{"count":"1"}`:                      false,
		`{"one":"a"}`:                        false,
		`{"many":{}}`:                        false,
		`[]`:                                 false,
		`{"type":"x"`:                        false,
	} {
		var v outer
		if err := decode([]byte(in), &v); (err == nil) != ok {
			t.Errorf("%s: err = %v, want ok = %v", in, err, ok)
		}
	}
	// A message is also refused for a repeated key that decode alone would not see.
	var v outer
	in := []byte(`{"type":"x","one":{"args":{"a":1,"a":2}}}`)
	if err := decode(in, &v); err != nil {
		t.Errorf("decode: %v", err)
	}
	if err := decodeMessage(in, &v); err == nil {
		t.Error("decodeMessage accepted a repeated key")
	}
}
