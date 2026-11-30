package parse

import "testing"

func TestPrefix(t *testing.T) {
	cases := []struct {
		prefix, line string
		want         Head
		ok           bool
	}{
		{DefaultPrefix, "2026-11-30 10:00:00.123 UTC [42] [user=app,db=shop,app=api] LOG:  duration: 1 ms",
			Head{"app", "shop", "api", "LOG", "duration: 1 ms"}, true},
		{DefaultPrefix, "2026-11-30 10:00:00.123 UTC [42] LOG:  checkpoint starting: time",
			Head{"", "", "", "LOG", "checkpoint starting: time"}, true},
		{DefaultPrefix, "2026-11-30 10:00:00.123 +05 [42] [user=a,db=b,app=[unknown]] ERROR:  x",
			Head{"a", "b", "[unknown]", "ERROR", "x"}, true},
		{DefaultPrefix, "\tSELECT 1", Head{}, false},
		{DefaultPrefix, "2026-11-30 10:00:00.123 UTC [42] not a level", Head{}, false},
		// The prefix pgBadger recommends
		{"%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
			"2026-11-30 10:00:00 UTC [42]: [3-1] user=app,db=shop,app=psql,client=10.0.0.1 LOG:  statement: select 1",
			Head{"app", "shop", "psql", "LOG", "statement: select 1"}, true},
		// RDS default
		{"%t:%r:%u@%d:[%p]:", "2026-11-30 10:00:00 UTC:10.0.0.1(5000):app@shop:[42]:LOG:  connection authorized",
			Head{"app", "shop", "", "LOG", "connection authorized"}, true},
		{"%m [%p] %5l %% ", "2026-11-30 10:00:00.1 UTC [42]     7 % WARNING:  w", Head{"", "", "", "WARNING", "w"}, true},
	}
	for _, c := range cases {
		prefix, err := CompilePrefix(c.prefix)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := prefix.Match(c.line)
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
