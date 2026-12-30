package schedule

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestNext(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct{ text, zone, after, want string }{
		{"10m", "", "2026-12-30T04:18:00Z", "2026-12-30T04:28:00Z"},
		{"0 6 * * *", "", "2026-12-30T04:18:00Z", "2026-12-30T06:00:00Z"},
		{"0 6 * * *", "", "2026-12-30T06:00:00Z", "2026-12-31T06:00:00Z"},   // not the same run twice
		{"0 6 * * 1-5", "", "2027-01-01T06:00:00Z", "2027-01-04T06:00:00Z"}, // Friday to Monday
		{"@daily", "", "2026-12-30T04:18:00Z", "2026-12-31T00:00:00Z"},      //
		{"0 6 * * *", "Asia/Kolkata", "2026-12-30T04:18:00Z", "2026-12-31T00:30:00Z"},
		{"0 6 * * *", "Europe/Berlin", "2027-03-27T12:00:00Z", "2027-03-28T04:00:00Z"}, // summer time began at 02:00
	} {
		s, err := Parse(tc.text, tc.zone, 10*time.Second)
		if err != nil {
			t.Errorf("%s: %v", tc.text, err)
			continue
		}
		if got := s.Next(at(tc.after)); !got.Equal(at(tc.want)) {
			t.Errorf("%s %s after %s: %s, want %s", tc.text, tc.zone, tc.after, got.UTC(), tc.want)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, tc := range []struct{ text, zone, says string }{
		{"", "", "neither"},
		{"daily", "", "neither"},
		{"30", "", "neither"},
		{"0 25 * * *", "", "neither"},
		{"* * * * * *", "", "neither"}, // seconds
		{"-10m", "", "at least 5m"},
		{"1m", "", "at least 5m"},
		{"@every 1s", "", "separately"},
		{"TZ=UTC", "", "separately"},
		{"CRON_TZ=UTC 0 6 * * *", "", "separately"},
		{"0 0 30 2 *", "", "never runs"},
		{"* * * * *", "", "5m0s apart"},
		{"0,1 6 * * *", "", "5m0s apart"},
		{"0 6 * * *", "Mars/Olympus", "isn't known"},
		{"0 6 * * *", "Local", "give its name"},
		{"0 6 * * *", "../etc/passwd", "isn't known"},
	} {
		if _, err := Parse(tc.text, tc.zone, 5*time.Minute); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%q %q: %v, want an error with %q", tc.text, tc.zone, err, tc.says)
		}
	}
	if _, err := Parse("*/5 * * * *", "", 5*time.Minute); err != nil {
		t.Error(err)
	}
	if _, err := Parse("0s", "", 0); err == nil {
		t.Error("an interval of zero was accepted")
	}
}

func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if !Wait(t.Context(), start.Add(26*time.Hour)) || time.Since(start) != 26*time.Hour {
			t.Errorf("waited %s", time.Since(start))
		}
		if !Wait(t.Context(), start) {
			t.Error("a time in the past isn't a reason to stop")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if Wait(ctx, time.Now().Add(2*time.Hour)) {
			t.Error("didn't stop with its context")
		}
	})
}
