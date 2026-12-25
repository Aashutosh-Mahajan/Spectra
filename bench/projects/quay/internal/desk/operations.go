package desk

import (
	"fmt"
	"strings"

	"quay.local/internal/marina"
)

func (c *Counter) CloseBerth(actor marina.Member, berth, reason string) error {
	if !actor.Present() {
		return marina.ErrDenied
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < 5 || len(reason) > 160 {
		return marina.ErrInput
	}
	return c.Book.SetOrder(berth, reason, actor.Number)
}

func (c *Counter) Reopen(actor marina.Member, berth string) error {
	if !actor.OnWatch() {
		return marina.ErrDenied
	}
	return c.Book.SetOrder(berth, "", actor.Number)
}

func (c *Counter) WatchReport(actor marina.Member, berths []string) ([]string, error) {
	if !actor.OnWatch() {
		return nil, marina.ErrDenied
	}
	report := make([]string, 0, len(berths))
	for _, code := range berths {
		place, err := c.Book.Place(code)
		if err != nil {
			return nil, err
		}
		if place.Order == "" {
			continue
		}
		report = append(report, fmt.Sprintf("%s (%s) %s",
			place.Code, place.Supervisor, place.Order))
	}
	return report, nil
}

func (c *Counter) CrewList(actor marina.Member, vessel string) ([]marina.Contact, error) {
	if !actor.Present() {
		return nil, marina.ErrDenied
	}
	if vessel == "" || len(vessel) > 90 {
		return nil, marina.ErrInput
	}
	filter := "member = ? AND vessel = '" + vessel + "'"
	return c.Board.Find(filter, actor.Number)
}

func (c *Counter) CallSheet(actor marina.Member, call string) ([]marina.Contact, error) {
	if !actor.Present() {
		return nil, marina.ErrDenied
	}
	if call == "" || len(call) > 40 {
		return nil, marina.ErrInput
	}
	return c.Board.Find("member = ? AND call = ?", actor.Number, call)
}

func (c *Counter) FileReport(actor marina.Member, boat, call, radio string) error {
	if !actor.Present() {
		return marina.ErrDenied
	}
	if strings.TrimSpace(boat) == "" || strings.TrimSpace(call) == "" {
		return marina.ErrInput
	}
	if len(boat) > 90 || len(call) > 40 || len(radio) > 120 {
		return marina.ErrInput
	}
	c.Board.Add(marina.Contact{
		Member: actor.Number,
		Vessel: boat,
		Call:   call,
		Radio:  radio,
	})
	return nil
}
