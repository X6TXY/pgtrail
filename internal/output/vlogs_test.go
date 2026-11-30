package output

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/X6TXY/pgtrail/internal/record"
)

func TestVictoriaLogsKeepsRecordsWhileDown(t *testing.T) {
	down := true
	var bodies []string
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		query = r.URL.Path + "?" + r.URL.RawQuery
	}))
	defer server.Close()

	v := NewVictoriaLogs(server.URL + "/")
	v.BufferSize = 3
	v.Add(record.Record{"_msg": "1", "sql": "a < b"})
	v.Add(record.Record{"_msg": "2"})
	if err := v.Flush(); err == nil {
		t.Fatal("no error while the backend is down")
	}
	v.Add(record.Record{"_msg": "3"})
	v.Add(record.Record{"_msg": "4"})
	if lost := v.Lost(); lost != 1 {
		t.Fatalf("lost %d, want 1", lost)
	}
	down = false
	if err := v.Flush(); err != nil {
		t.Fatal(err)
	}
	want := `{"_msg":"1","sql":"a < b"}` + "\n" + `{"_msg":"2"}` + "\n" + `{"_msg":"3"}` + "\n"
	if len(bodies) != 1 || bodies[0] != want {
		t.Fatalf("sent %q, want %q", bodies, want)
	}
	if !strings.HasPrefix(query, "/insert/jsonline?_stream_fields=source,service.name") {
		t.Fatalf("request to %s", query)
	}
	if err := v.Flush(); err != nil || len(bodies) != 1 {
		t.Fatal("sent an empty batch")
	}
}
