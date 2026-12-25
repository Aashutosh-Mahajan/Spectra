package marina

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// The watch opens and closes berths. Visitors manage their own bookings.
// The harbor master can also review all member statements.
type Duty uint8

const (
	Visitor Duty = iota
	Attendant
	HarborMaster
)

type Member struct {
	Number string
	Name   string
	Duty   Duty
}

func (m Member) Present() bool {
	return m.Number != "" && !strings.ContainsAny(m.Number, "/\\.")
}

func (m Member) OnWatch() bool {
	return m.Present() && (m.Duty == Attendant || m.Duty == HarborMaster)
}

var (
	ErrDenied   = errors.New("membership does not permit this action")
	ErrMissing  = errors.New("no record found")
	ErrConflict = errors.New("berth unavailable")
	ErrInput    = errors.New("check the request details")
	ErrState    = errors.New("record is no longer current")
	ErrBusy     = errors.New("delivery in progress")
)

type Boat struct {
	Name     string
	LengthCM int
	DraftCM  int
}

func (b Boat) Valid() bool {
	return strings.TrimSpace(b.Name) != "" &&
		b.LengthCM > 0 && b.LengthCM <= 3000 &&
		b.DraftCM > 0 && b.DraftCM <= 800
}

type Window struct {
	Arrival   time.Time
	Departure time.Time
}

const Day = 24 * time.Hour

func (w Window) Valid() bool {
	span := w.Departure.Sub(w.Arrival)
	return span > 0 && span <= 30*Day
}

func (w Window) Overlaps(other Window) bool {
	return w.Arrival.Before(other.Departure) &&
		other.Arrival.Before(w.Departure)
}

type Berth struct {
	Code       string
	LengthCM   int
	DepthCM    int
	DayCents   int
	Order      string
	Supervisor string
}

func (b Berth) Fits(boat Boat) bool {
	return b.LengthCM >= boat.LengthCM+50 && b.DepthCM >= boat.DraftCM+20
}

type Booking struct {
	Number    string
	Owner     string
	Boat      Boat
	BerthCode string
	Stay      Window
	Amount    int
	Note      string
	Cancelled bool
}

func (b Booking) Summary() string {
	arrival := b.Stay.Arrival.UTC().Format("02 Jan 15:04")
	return fmt.Sprintf("%s | %s | %s UTC | %d.%02d",
		b.BerthCode, b.Boat.Name, arrival, b.Amount/100, b.Amount%100)
}

type Event struct {
	Serial  int
	Owner   string
	Subject string
	Body    string
}

type Pass struct {
	ID       string
	Owner    string
	Locker   int
	IssuedAt time.Time
}
