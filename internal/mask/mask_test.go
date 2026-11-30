package mask

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func goldenDir() string {
	if dir := os.Getenv("PGTRAIL_GOLDEN"); dir != "" {
		return dir
	}
	return filepath.Join("..", "..", "testdata", "golden")
}

func TestGolden(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(goldenDir(), "mask.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Messages []struct{ PID, Msg string }
		Out      []string
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	failed := 0
	for _, c := range cases {
		masker := NewMasker()
		for i, m := range c.Messages {
			if got := masker.Message(m.PID, m.Msg); got != c.Out[i] {
				if failed++; failed <= 20 {
					t.Errorf("message %d of %q\n got %q\nwant %q", i, c.Messages, got, c.Out[i])
				}
				break
			}
		}
	}
	t.Logf("%d cases, %d failed", len(cases), failed)
}

func TestNoTextSurvives(t *testing.T) {
	masker := NewMasker()
	secret := "Иван Петров, +7 701 000 00 00"
	messages := []string{
		"DETAIL:  parameters: $1 = '" + secret + "', $2 = '42', $3 = 'line one " + secret,
		secret + " line two",
		secret + "', $4 = '{\"phone\": \"" + secret + "\"}'",
	}
	for _, msg := range messages {
		if got := masker.Message("1", msg); strings.Contains(got, "Иван") || strings.Contains(got, "701") {
			t.Errorf("data left in %q", got)
		}
	}
	if got := masker.Message("1", "plain 'text' after the value closed"); got != "plain 'text' after the value closed" {
		t.Errorf("masked a message outside parameters: %q", got)
	}
}
