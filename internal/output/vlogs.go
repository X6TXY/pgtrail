// Package output delivers records to log backends.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/X6TXY/pgtrail/internal/record"
)

// DefaultBufferSize is how many records are kept while the backend is unreachable.
const DefaultBufferSize = 50_000

const vlogsQuery = "_stream_fields=source,service.name&_msg_field=_msg&_time_field=_time"

// VictoriaLogs sends records in batches to /insert/jsonline. While the backend is unreachable it keeps up to
// BufferSize records in memory and counts the ones that did not fit.
type VictoriaLogs struct {
	URL        string
	BufferSize int
	Client     *http.Client

	mu     sync.Mutex
	buffer []record.Record
	lost   int
}

func NewVictoriaLogs(url string) *VictoriaLogs {
	return &VictoriaLogs{
		URL:        strings.TrimRight(url, "/"),
		BufferSize: DefaultBufferSize,
		Client:     &http.Client{Timeout: 10 * time.Second},
	}
}

func (v *VictoriaLogs) Add(r record.Record) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.buffer) >= v.BufferSize {
		v.lost++
		return
	}
	v.buffer = append(v.buffer, r)
}

// Lost returns the number of records dropped since the last call because the buffer was full.
func (v *VictoriaLogs) Lost() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	lost := v.lost
	v.lost = 0
	return lost
}

// Flush sends everything buffered. On failure the records stay buffered for the next call.
func (v *VictoriaLogs) Flush() error {
	v.mu.Lock()
	batch := v.buffer
	v.buffer = nil
	v.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	err := v.post(batch)
	if err == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.buffer = append(batch, v.buffer...)
	if over := len(v.buffer) - v.BufferSize; over > 0 {
		v.lost += over
		v.buffer = v.buffer[:v.BufferSize]
	}
	return fmt.Errorf("victorialogs push failed: %w, %d records kept", err, len(batch))
}

func (v *VictoriaLogs) post(batch []record.Record) error {
	var body bytes.Buffer
	if err := Encode(&body, batch); err != nil {
		return err
	}
	response, err := v.Client.Post(v.URL+"/insert/jsonline?"+vlogsQuery, "application/stream+json", &body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	if response.StatusCode >= 300 {
		return fmt.Errorf("HTTP %s", response.Status)
	}
	return nil
}

// Encode writes records as JSON lines.
func Encode(w io.Writer, records []record.Record) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	for _, r := range records {
		if err := encoder.Encode(r); err != nil {
			return err
		}
	}
	return nil
}
