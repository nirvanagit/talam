package llm

import (
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nirvanagit/talam/internal/schedule"
)

// DefaultCallsPerDay is the limit where nobody set one. Most providers bill
// each call, and how many talam makes depends on what breaks in the clusters.
const DefaultCallsPerDay = 100

// ErrLimit means that a call wasn't made because of the daily limit.
var ErrLimit = errors.New("the daily limit of LLM calls is reached")

// Limits is what keeps the LLM's bill in check (ADR-0019).
type Limits struct {
	// CallsPerDay is the most calls in one calendar day in Zone; 0 is none.
	CallsPerDay int
	// Schedule is when waiting incidents are looked at; zero means at once.
	Schedule schedule.Schedule
	Zone     *time.Location // nil is UTC
}

// Day names the calendar day of t, so that days compare as strings.
func (l Limits) Day(t time.Time) string { return t.In(l.zone()).Format(time.DateOnly) }

// NextDay is when the count starts again.
func (l Limits) NextDay(t time.Time) time.Time {
	y, m, d := t.In(l.zone()).Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, l.zone())
}

func (l Limits) zone() *time.Location {
	if l.Zone == nil {
		return time.UTC
	}
	return l.Zone
}

// Due reports whether an incident that waits since then has its turn.
func (l Limits) Due(since, now time.Time) bool {
	return l.Schedule.IsZero() || !l.Schedule.Next(since).After(now)
}

func (l Limits) String() string {
	if l.Schedule.IsZero() {
		return fmt.Sprintf("%d calls a day (%s), at once", l.CallsPerDay, l.zone())
	}
	return fmt.Sprintf("%d calls a day, at %s", l.CallsPerDay, l.Schedule)
}

// limitsOf reads a ModelBinding's limits.
func limitsOf(u *unstructured.Unstructured, callsPerDay int) (Limits, error) {
	l := Limits{CallsPerDay: callsPerDay}
	n, found, err := unstructured.NestedInt64(u.Object, "spec", "callsPerDay")
	if err != nil || n < 0 || n > 1e9 {
		return l, errors.New("spec.callsPerDay must be a whole number, 0 or more")
	}
	if found {
		l.CallsPerDay = int(n)
	}
	text, _, err := unstructured.NestedString(u.Object, "spec", "schedule")
	if err != nil {
		return l, err
	}
	name, _, err := unstructured.NestedString(u.Object, "spec", "timeZone")
	if err != nil {
		return l, err
	}
	if l.Zone, err = schedule.Zone(name); err != nil {
		return l, err
	}
	if text != "" {
		l.Schedule, err = schedule.ParseCron(text, name)
	}
	return l, err
}
