package fingerprint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func goldenDir() string {
	if dir := os.Getenv("PGTRAIL_GOLDEN"); dir != "" {
		return dir
	}
	return filepath.Join("..", "..", "testdata", "golden")
}

func TestGolden(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(goldenDir(), "fingerprint.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ SQL, Normalized, Fingerprint string }
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	failed := 0
	for _, c := range cases {
		if got := Normalize(c.SQL); got != c.Normalized {
			if failed++; failed <= 20 {
				t.Errorf("Normalize(%q)\n got %q\nwant %q", c.SQL, got, c.Normalized)
			}
			continue
		}
		if got := Of(c.SQL); got != c.Fingerprint {
			t.Errorf("Of(%q) = %s, want %s", c.SQL, got, c.Fingerprint)
		}
	}
	t.Logf("%d cases, %d failed", len(cases), failed)
}

func TestSameQueryDifferentValues(t *testing.T) {
	same := []string{
		`SELECT * FROM "Order" WHERE "id" IN ($1, $2, $3) AND status = 'NEW'`,
		`select * from "Order"  where "id" in ($1) and status = 'DONE';`,
		"SELECT *#012#011FROM \"Order\" WHERE \"id\" IN (1,2) AND status = $5 -- comment",
	}
	for _, sql := range same[1:] {
		if Of(sql) != Of(same[0]) {
			t.Errorf("%q → %q, want %q", sql, Normalize(sql), Normalize(same[0]))
		}
	}
	if Of(`select * from "Order" where "id" = $1`) == Of(same[0]) {
		t.Error("different queries share a fingerprint")
	}
}
