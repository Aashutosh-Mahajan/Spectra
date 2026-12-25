package desk

import (
	"fmt"
	"sort"
	"time"

	"quay.local/internal/marina"
)

type Movement struct {
	At      time.Time
	Berth   string
	Boat    string
	Inbound bool
}

func (m Movement) String() string {
	direction := "out"
	if m.Inbound {
		direction = "in"
	}
	return fmt.Sprintf("%s UTC | %s | %s | %s",
		m.At.UTC().Format("15:04"), m.Berth, direction, m.Boat)
}

// Movements at shift change belong to the incoming watch.
func (c *Counter) Movements(actor marina.Member, shift marina.Window) ([]Movement, error) {
	if !actor.OnWatch() {
		return nil, marina.ErrDenied
	}
	if !shift.Valid() {
		return nil, marina.ErrInput
	}
	coverage := shift
	coverage.Arrival = coverage.Arrival.Add(-time.Nanosecond)
	var moves []Movement
	for _, row := range c.Book.During(coverage) {
		if !row.Stay.Arrival.Before(shift.Arrival) {
			moves = append(moves, Movement{
				At:      row.Stay.Arrival,
				Berth:   row.BerthCode,
				Boat:    row.Boat.Name,
				Inbound: true,
			})
		}
		if row.Stay.Departure.Before(shift.Departure) {
			moves = append(moves, Movement{
				At:    row.Stay.Departure,
				Berth: row.BerthCode,
				Boat:  row.Boat.Name,
			})
		}
	}
	sort.Slice(moves, func(i, j int) bool {
		a, b := moves[i], moves[j]
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		if a.Inbound != b.Inbound {
			return !a.Inbound
		}
		if a.Berth != b.Berth {
			return a.Berth < b.Berth
		}
		return a.Boat < b.Boat
	})
	return moves, nil
}
