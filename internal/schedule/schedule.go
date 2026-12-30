// Package schedule says when talam's checks run: at an interval, or at set
// times written as a cron expression (ADR-0019).
package schedule

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // time zones must not depend on what the image ships

	"github.com/robfig/cron/v3"
)

// MinScan is the shortest time between an agent's scans.
const MinScan = 10 * time.Second

// Schedule is when a check runs. Make one with Every or Parse.
type Schedule struct {
	every time.Duration // if cron is nil
	cron  cron.Schedule
	zone  *time.Location
	text  string
}

// Every runs a check at a fixed interval, which must be above zero.
func Every(d time.Duration) Schedule {
	return Schedule{every: d, text: "every " + d.String()}
}

// Parse reads an interval such as "10m", or a cron expression such as
// "0 6 * * 1-5" whose times are in timeZone, a name like "Europe/Berlin"
// (empty means UTC). It refuses a schedule that never runs, or that runs
// twice within atLeast.
func Parse(text, timeZone string, atLeast time.Duration) (Schedule, error) {
	text = strings.TrimSpace(text)
	if d, err := time.ParseDuration(text); err == nil {
		if d < atLeast || d <= 0 {
			return Schedule{}, fmt.Errorf("schedule %q: the interval must be at least %s", text, atLeast)
		}
		return Every(d), nil
	}
	s, err := ParseCron(text, timeZone)
	if errors.Is(err, errNotCron) {
		return Schedule{}, fmt.Errorf("schedule %q is neither an interval such as 10m nor a cron expression such as \"0 6 * * *\"", text)
	}
	if err != nil {
		return Schedule{}, err
	}
	last := s.Next(time.Now())
	if atLeast > time.Minute { // cron can't run more often than that
		for range 1500 { // more than a day of runs every minute
			next := s.Next(last)
			if next.IsZero() {
				break
			}
			if next.Sub(last) < atLeast {
				return Schedule{}, fmt.Errorf("schedule %q: runs must be at least %s apart", text, atLeast)
			}
			last = next
		}
	}
	return s, nil
}

var errNotCron = errors.New(`it isn't a cron expression such as "0 6 * * *"`)

// Zone looks up a time zone by name; empty means UTC.
func Zone(timeZone string) (*time.Location, error) {
	if timeZone == "Local" {
		return nil, errors.New(`time zone "Local": give its name, such as Europe/Berlin`)
	}
	zone, err := time.LoadLocation(timeZone)
	if err != nil {
		return nil, fmt.Errorf("time zone %q isn't known; use a name such as Europe/Berlin", timeZone)
	}
	return zone, nil
}

// ParseCron reads a cron expression alone; see Parse.
func ParseCron(text, timeZone string) (Schedule, error) {
	zone, err := Zone(timeZone)
	if err != nil {
		return Schedule{}, err
	}
	text = strings.TrimSpace(text)
	// The library's own forms for these would be a second way to say the
	// same, and it panics on some malformed zones.
	if strings.Contains(text, "TZ=") || strings.HasPrefix(text, "@every") {
		return Schedule{}, fmt.Errorf("schedule %q: write an interval as 10m, and set the time zone separately", text)
	}
	c, err := cron.ParseStandard(text)
	if err != nil {
		return Schedule{}, fmt.Errorf("schedule %q can't be used: %w (%w)", text, errNotCron, err)
	}
	s := Schedule{cron: c, zone: zone, text: fmt.Sprintf("%q (%s)", text, zone)}
	if s.Next(time.Now()).IsZero() {
		return Schedule{}, fmt.Errorf("schedule %q never runs", text)
	}
	return s, nil
}

// IsZero is true without a schedule.
func (s Schedule) IsZero() bool { return s.cron == nil && s.every == 0 }

// Next is the first run after t.
func (s Schedule) Next(t time.Time) time.Time {
	if s.cron == nil {
		return t.Add(s.every)
	}
	return s.cron.Next(t.In(s.zone))
}

// String describes the schedule, for logs.
func (s Schedule) String() string { return s.text }

// Wait returns true at the given time, or false once ctx is done. It looks
// at the clock at least every minute: a timer for a run hours away would be
// late if the machine sleeps or its clock is set.
func Wait(ctx context.Context, until time.Time) bool {
	until = until.Round(0) // compare wall clocks
	for {
		left := until.Sub(time.Now().Round(0))
		if ctx.Err() != nil {
			return false
		}
		if left <= 0 {
			return true
		}
		timer := time.NewTimer(min(left, time.Minute))
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}
