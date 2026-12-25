package desk

import (
	"fmt"
	"strings"
	"time"

	"quay.local/internal/marina"
	"quay.local/internal/relay"
)

type Counter struct {
	Book    *marina.Book
	Files   *relay.Cabinet
	Notices *relay.Outbox
	Board   *marina.Directory
	Now     func() time.Time
}

func Open(places []marina.Berth, now func() time.Time) *Counter {
	return &Counter{
		Book:    marina.NewBook(places),
		Files:   relay.NewCabinet(),
		Notices: relay.NewOutbox(),
		Board:   marina.NewDirectory(),
		Now:     now,
	}
}

type Request struct {
	Berth string
	Craft marina.Boat
	Stay  marina.Window
	Power bool
}

type Quote struct {
	Occupancy int
	Power     int
}

func (q Quote) Total() int {
	return q.Occupancy + q.Power
}

const tariff = "Berth and power rates apply per started 24-hour period."

func (q Quote) Text() string {
	return fmt.Sprintf("%s\nBerth %d, shore power %d, total %d cents.",
		tariff, q.Occupancy, q.Power, q.Total())
}

func (c *Counter) Estimate(r Request) (Quote, error) {
	if !r.Stay.Valid() || !r.Craft.Valid() || r.Stay.Arrival.Before(c.Now()) {
		return Quote{}, marina.ErrInput
	}
	place, err := c.Book.Place(r.Berth)
	if err != nil {
		return Quote{}, err
	}
	if !place.Fits(r.Craft) {
		return Quote{}, marina.ErrConflict
	}
	duration := r.Stay.Departure.Sub(r.Stay.Arrival)
	periods := max(1, int(duration/marina.Day))
	q := Quote{Occupancy: place.DayCents * periods}
	if r.Power {
		units := 1 + (duration-1)/marina.Day
		q.Power = 425 * int(units)
	}
	return q, nil
}

func (c *Counter) Reserve(actor marina.Member, r Request) (marina.Booking, error) {
	if !actor.Present() {
		return marina.Booking{}, marina.ErrDenied
	}
	q, err := c.Estimate(r)
	if err != nil {
		return marina.Booking{}, err
	}
	if !c.Book.Free(r.Berth, r.Stay) {
		return marina.Booking{}, marina.ErrConflict
	}
	row := c.Book.Post(marina.Booking{
		Owner:     actor.Number,
		Boat:      r.Craft,
		BerthCode: r.Berth,
		Stay:      r.Stay,
		Amount:    q.Total(),
	})
	c.Notices.Add(actor.Number, "Berth confirmed", row.Summary())
	return row, nil
}

func (c *Counter) Cancel(actor marina.Member, number string) error {
	if !actor.Present() {
		return marina.ErrDenied
	}
	row, err := c.Book.Get(number)
	if err != nil {
		return err
	}
	if !c.Now().Before(row.Stay.Arrival) {
		return marina.ErrState
	}
	if err := c.Book.Void(number); err != nil {
		return err
	}
	c.Notices.Add(row.Owner, "Booking cancelled", row.Number)
	return nil
}

func (c *Counter) SetNote(actor marina.Member, number, note string) error {
	if !actor.Present() {
		return marina.ErrDenied
	}
	row, err := c.Book.Get(number)
	if err != nil {
		return err
	}
	if actor.Number != row.Owner {
		return marina.ErrDenied
	}
	note = strings.TrimSpace(note)
	if len(note) > 240 {
		return marina.ErrInput
	}
	return c.Book.RecordNote(number, note)
}

func (c *Counter) CollectKey(actor marina.Member, locker int) (marina.Pass, error) {
	if !actor.Present() {
		return marina.Pass{}, marina.ErrDenied
	}
	if locker < 1 || locker > 72 {
		return marina.Pass{}, marina.ErrInput
	}
	return c.Book.LeaseLocker(actor.Number, locker, c.Now())
}
