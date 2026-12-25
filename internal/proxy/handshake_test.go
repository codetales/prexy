package proxy

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestRewriteHello(t *testing.T) {
	tests := []struct {
		in, wantRev string
		err         bool
	}{
		{`{"type":"hello","api_revision":31}`, "31", false},
		{`{"type":"hello","api_revision":20}`, "20", false},
		{`{"type":"hello"}`, "", false},
		{`{"type":"hello","api_revision":41,"api_min_revision":10,"client":{"kind":"app"}}`, "31", false},
		{`{"type":"hello","api_revision":41,"api_min_revision":35}`, "", true},
		{`{"type":"hello","api_revision":"x"}`, "", true},
	}
	for _, tt := range tests {
		out, err := rewriteHello([]byte(tt.in))
		if tt.err {
			var ce *closeError
			if !errors.As(err, &ce) {
				t.Errorf("%s: err = %v, want closeError", tt.in, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tt.in, err)
		}
		var m map[string]json.RawMessage
		json.Unmarshal(out, &m)
		if string(m["api_revision"]) != tt.wantRev {
			t.Errorf("%s: api_revision = %s, want %s", tt.in, m["api_revision"], tt.wantRev)
		}
		var in map[string]json.RawMessage
		json.Unmarshal([]byte(tt.in), &in)
		if string(in["client"]) != string(m["client"]) {
			t.Errorf("%s: client field changed to %s", tt.in, m["client"])
		}
	}
}
