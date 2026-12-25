package marina

import (
	"strings"
	"sync"
)

type Contact struct {
	Member string
	Vessel string
	Call   string
	Radio  string
}

type Directory struct {
	mu    sync.RWMutex
	cards []Contact
}

func NewDirectory() *Directory {
	return &Directory{}
}

func (d *Directory) Add(card Contact) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cards = append(d.cards, card)
}

type clause struct {
	column string
	value  string
}

func (c clause) matches(card Contact) bool {
	switch c.column {
	case "member":
		return card.Member == c.value
	case "call":
		return card.Call == c.value
	case "vessel":
		return card.Vessel == c.value
	}
	return false
}

type selector [][]clause

func (s selector) includes(card Contact) bool {
	for _, group := range s {
		ok := true
		for _, term := range group {
			if !term.matches(card) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// The board understands equality comparisons, with AND evaluated before OR.
func compile(filter string, args []string) (selector, error) {
	var result selector
	var group []clause
	for {
		column, rest, found := strings.Cut(filter, " = ")
		if !found {
			return nil, ErrInput
		}
		switch column {
		case "member", "vessel", "call":
		default:
			return nil, ErrInput
		}
		var value string
		switch {
		case strings.HasPrefix(rest, "?") && len(args) > 0:
			value, args = args[0], args[1:]
			rest = rest[1:]
		case strings.HasPrefix(rest, "'"):
			value, rest, found = strings.Cut(rest[1:], "'")
			if !found {
				return nil, ErrInput
			}
		default:
			return nil, ErrInput
		}
		group = append(group, clause{column, value})
		switch {
		case strings.HasPrefix(rest, " AND "):
			filter = rest[5:]
		case strings.HasPrefix(rest, " OR "):
			result = append(result, group)
			group = nil
			filter = rest[4:]
		case rest == "" && len(args) == 0:
			return append(result, group), nil
		default:
			return nil, ErrInput
		}
	}
}

func (d *Directory) Find(filter string, args ...string) ([]Contact, error) {
	match, err := compile(filter, args)
	if err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	var cards []Contact
	for _, card := range d.cards {
		if match.includes(card) {
			cards = append(cards, card)
		}
	}
	return cards, nil
}
