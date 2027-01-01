package main

import (
	"errors"
	"time"
)

// Compute labels when serving a request, never store a ticking counter or
// change a node's availability based on a supplier's calendar date.
type nodeExpiry struct {
	ExpiryStatus  string
	DaysRemaining *int
}

type nodeView struct {
	Node
	nodeExpiry
}

var expiryZone = time.FixedZone("UTC+8", 8*60*60)

func parseNodeDate(s string) (time.Time, error) {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil || d.Year() < 1 {
		return time.Time{}, errors.New("节点到期日期应为有效的 YYYY-MM-DD 日期")
	}
	return d, nil
}

func validateNodeDate(s string) error {
	if s == "" {
		return nil
	}
	_, err := parseNodeDate(s)
	return err
}

func expiryToday(now time.Time) time.Time {
	y, m, d := now.In(expiryZone).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func (n Node) expiryOn(today time.Time) nodeExpiry {
	if n.Expires == "" {
		return nodeExpiry{ExpiryStatus: "unset"}
	}
	d, err := parseNodeDate(n.Expires)
	if err != nil {
		return nodeExpiry{ExpiryStatus: "unset"}
	}
	// Subtract Unix seconds rather than time.Duration, which overflows on long ranges.
	days := int((d.Unix() - today.Unix()) / 86400)
	state := "active"
	switch {
	case days < 0:
		state = "expired"
	case days == 0:
		state = "today"
	case days <= 7:
		state = "soon"
	}
	return nodeExpiry{state, &days}
}

func (a *App) nodeViews() map[int]nodeView {
	today := expiryToday(time.Now())
	out := make(map[int]nodeView, len(a.Nodes))
	for id, n := range a.Nodes {
		out[id] = nodeView{n, n.expiryOn(today)}
	}
	return out
}
