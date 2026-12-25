package proxy

import (
	"encoding/json"
	"testing"
)

func TestClassifyEvent(t *testing.T) {
	se := func(typ, payload string) string {
		return `{"type":"session_event","payload":{"session_id":"s","event":{"type":"` + typ + `","payload":` + payload + `}}}`
	}
	be := func(creator, name string) string {
		return se("block_event", `{"block_id":"b","creator_name":"`+creator+`","name":"`+name+`"}`)
	}
	tests := []struct {
		ev   string
		want eventClass
	}{
		{`{"type":"client_perform_requested","payload":{}}`, eventPerform},
		{`{"type":"client_call_requested","payload":{}}`, eventCallReq},
		{`{"type":"keymap_changed"}`, eventForward},
		{`{"type":"client_prompt_requested","payload":{}}`, eventForward},
		{`{"type":"hosts_changed"}`, eventForward},
		{`{"type":"some_new_event"}`, eventDrop},
		{`{"type":""}`, eventDrop},
		{`[]`, eventDrop},
		{se("window_created", `{}`), eventForward},
		{se("mystery", `{}`), eventDrop},
		{be("com.superlogical.terminal", "bell"), eventForward},
		{be("com.superlogical.terminal", "url_clicked"), eventForward},
		{be("com.superlogical.tunnel", "connection_requested"), eventTunnel},
		{be("", "connection_requested"), eventTunnel},
		{be("com.example.x", "launch_missiles"), eventDrop},
		{se("block_owner_changed", `{}`), eventOwner},
		// A name that differs only in case from one prexy reads is not trusted, at any level.
		{`{"Type":"keymap_changed"}`, eventDrop},
		{`{"type":"keymap_changed","Payload":{}}`, eventDrop},
		{`{"type":"session_event","payload":{"session_id":"s","Event":{"type":"window_created","payload":{}}}}`, eventDrop},
		{`{"type":"session_event","payload":{"session_id":"s","event":{"TYPE":"window_created","payload":{}}}}`, eventDrop},
		{se("block_event", `{"block_id":"b","creator_name":"c","name":"bell","Name":"connection_requested"}`), eventDrop},
		{se("block_event", `{"block_id":"b","Creator_Name":"c","name":"bell"}`), eventDrop},
		{se("block_event", `"bell"`), eventDrop},
	}
	for _, tt := range tests {
		if got, name := classifyEvent(json.RawMessage(tt.ev)); got != tt.want {
			t.Errorf("%s: got %v (%s), want %v", tt.ev, got, name, tt.want)
		}
	}
}
