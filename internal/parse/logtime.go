package parse

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

var offset = regexp.MustCompile(`^([+-])(\d\d)(?::?(\d\d))?$`)

// LogTime converts a timestamp written by %m or %t ("2026-11-30 10:00:00.123 UTC") to RFC 3339 in UTC.
// It reports false for time zone abbreviations other than UTC and GMT: they do not say what the offset is.
// Set log_timezone to UTC or to a zone that Postgres prints as an offset.
func LogTime(s string) (string, bool) {
	cut := strings.LastIndexByte(s, ' ')
	if cut < 0 {
		return "", false
	}
	at, err := time.Parse("2006-01-02 15:04:05", s[:cut])
	if err != nil {
		return "", false
	}
	switch zone := s[cut+1:]; zone {
	case "UTC", "GMT":
	default:
		m := offset.FindStringSubmatch(zone)
		if m == nil {
			return "", false
		}
		hours, _ := strconv.Atoi(m[2])
		minutes, _ := strconv.Atoi(m[3])
		shift := time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute
		if m[1] == "+" {
			shift = -shift
		}
		at = at.Add(shift)
	}
	return at.Format(time.RFC3339Nano), true
}
