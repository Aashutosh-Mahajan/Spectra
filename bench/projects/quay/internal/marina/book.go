package marina

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

type Book struct {
	mu       sync.Mutex
	berths   map[string]Berth
	bookings map[string]Booking
	passes   map[int]Pass
	balance  map[string]int
	next     int
}

func NewBook(places []Berth) *Book {
	book := &Book{
		berths:   make(map[string]Berth),
		bookings: make(map[string]Booking),
		passes:   make(map[int]Pass),
		balance:  make(map[string]int),
	}
	for _, place := range places {
		book.berths[place.Code] = place
	}
	return book
}

func (b *Book) Place(code string) (Berth, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	place, ok := b.berths[code]
	if !ok {
		return Berth{}, ErrMissing
	}
	return place, nil
}

func (b *Book) SetOrder(code, order, supervisor string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	place, ok := b.berths[code]
	if !ok {
		return ErrMissing
	}
	place.Order = order
	place.Supervisor = supervisor
	b.berths[code] = place
	return nil
}

func (b *Book) Get(number string) (Booking, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	row, ok := b.bookings[number]
	if !ok {
		return Booking{}, ErrMissing
	}
	return row, nil
}

func (b *Book) Free(code string, span Window) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	place, ok := b.berths[code]
	if !ok || place.Order != "" {
		return false
	}
	for _, row := range b.bookings {
		if row.BerthCode == code && !row.Cancelled && row.Stay.Overlaps(span) {
			return false
		}
	}
	return true
}

func (b *Book) Post(row Booking) Booking {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next++
	row.Number = fmt.Sprintf("Q%05d", b.next)
	b.bookings[row.Number] = row
	b.balance[row.Owner] += row.Amount
	return row
}

func (b *Book) Void(number string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	row, ok := b.bookings[number]
	if !ok {
		return ErrMissing
	}
	if row.Cancelled {
		return ErrState
	}
	row.Cancelled = true
	b.balance[row.Owner] -= row.Amount
	b.bookings[number] = row
	return nil
}

func (b *Book) RecordNote(number, note string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	row, ok := b.bookings[number]
	if !ok {
		return ErrMissing
	}
	if row.Cancelled {
		return ErrState
	}
	row.Note = note
	b.bookings[number] = row
	return nil
}

func (b *Book) Statement(owner string) ([]Booking, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var rows []Booking
	for _, row := range b.bookings {
		if row.Owner == owner && !row.Cancelled {
			rows = append(rows, row)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Number < rows[j].Number
	})
	return rows, b.balance[owner]
}

func (b *Book) LeaseLocker(owner string, locker int, now time.Time) (Pass, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, occupied := b.passes[locker]; occupied {
		return Pass{}, ErrConflict
	}
	b.next++
	pass := Pass{
		ID:       fmt.Sprintf("L%05d", b.next),
		Owner:    owner,
		Locker:   locker,
		IssuedAt: now,
	}
	b.passes[locker] = pass
	return pass, nil
}

func (b *Book) ReturnLocker(owner string, locker int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	pass, ok := b.passes[locker]
	if !ok {
		return ErrMissing
	}
	if pass.Owner != owner {
		return ErrDenied
	}
	delete(b.passes, locker)
	return nil
}

func (b *Book) During(span Window) []Booking {
	b.mu.Lock()
	defer b.mu.Unlock()
	var active []Booking
	for _, row := range b.bookings {
		if !row.Cancelled && row.Stay.Overlaps(span) {
			active = append(active, row)
		}
	}
	return active
}
