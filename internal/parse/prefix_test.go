package parse

import "testing"

func TestPrefix(t *testing.T) {
	cases := []struct {
		prefix, line string
		want         Head
		ok           bool
	}{
		{DefaultPrefix, "2026-11-30 10:00:00.123 UTC [42] [user=app,db=shop,app=api] LOG:  duration: 1 ms",
			Head{User: "app", DB: "shop", App: "api", Level: "LOG", Text: "duration: 1 ms"}, true},
		{DefaultPrefix, "2026-11-30 10:00:00.123 UTC [42] LOG:  checkpoint starting: time",
			Head{User: "", DB: "", App: "", Level: "LOG", Text: "checkpoint starting: time"}, true},
		{DefaultPrefix, "2026-11-30 10:00:00.123 +05 [42] [user=a,db=b,app=[unknown]] ERROR:  x",
			Head{User: "a", DB: "b", App: "[unknown]", Level: "ERROR", Text: "x"}, true},
		{DefaultPrefix, "\tSELECT 1", Head{}, false},
		{DefaultPrefix, "2026-11-30 10:00:00.123 UTC [42] not a level", Head{}, false},
		// The prefix pgBadger recommends
		{"%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
			"2026-11-30 10:00:00 UTC [42]: [3-1] user=app,db=shop,app=psql,client=10.0.0.1 LOG:  statement: select 1",
			Head{User: "app", DB: "shop", App: "psql", Level: "LOG", Text: "statement: select 1"}, true},
		// RDS default
		{"%t:%r:%u@%d:[%p]:", "2026-11-30 10:00:00 UTC:10.0.0.1(5000):app@shop:[42]:LOG:  connection authorized",
			Head{User: "app", DB: "shop", App: "", Level: "LOG", Text: "connection authorized"}, true},
		{"%m [%p] %5l %% ", "2026-11-30 10:00:00.1 UTC [42]     7 % WARNING:  w", Head{User: "", DB: "", App: "", Level: "WARNING", Text: "w"}, true},
	}
	for _, c := range cases {
		prefix, err := CompilePrefix(c.prefix)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := prefix.Match(c.line)
		got.Time, got.PID = "", ""
		if ok != c.ok || got != c.want {
			t.Errorf("%q on %q = %+v, %v; want %+v, %v", c.prefix, c.line, got, ok, c.want, c.ok)
		}
	}
	for _, bad := range []string{"%m %", "%m %Z "} {
		if _, err := CompilePrefix(bad); err == nil {
			t.Errorf("CompilePrefix(%q) did not fail", bad)
		}
	}
}

func TestPrefixTimeAndPID(t *testing.T) {
	prefix, _ := CompilePrefix(DefaultPrefix)
	head, _ := prefix.Match("2026-11-30 10:00:00.123 UTC [42] LOG:  x")
	if head.PID != "42" || head.Time != "2026-11-30 10:00:00.123 UTC" {
		t.Fatalf("got %+v", head)
	}
	for in, want := range map[string]string{
		"2026-11-30 10:00:00.123 UTC":   "2026-11-30T10:00:00.123Z",
		"2026-11-30 10:00:00 GMT":       "2026-11-30T10:00:00Z",
		"2026-11-30 15:00:00.5 +05":     "2026-11-30T10:00:00.5Z",
		"2026-11-30 15:30:00 +05:30":    "2026-11-30T10:00:00Z",
		"2026-11-30 04:15:00.000 -0545": "2026-11-30T10:00:00Z",
		"2026-11-30 10:00:00 MSK":       "",
		"":                              "",
	} {
		if got, _ := LogTime(in); got != want {
			t.Errorf("LogTime(%q) = %q, want %q", in, got, want)
		}
	}
}
