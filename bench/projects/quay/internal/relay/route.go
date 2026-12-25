package relay

import (
	"errors"
	"net/url"
	"strings"
	"sync"

	"quay.local/internal/marina"
)

const zone = "buoy.invalid"

type Route struct {
	address string
}

func endpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, marina.ErrInput
	}
	if u.User != nil || u.Port() != "" || u.Fragment != "" {
		return nil, marina.ErrInput
	}
	return u, nil
}

// Dispatchers may select the buoy.invalid hub or any station below it.
func DispatchRoute(raw string) (Route, error) {
	u, err := endpoint(raw)
	if err != nil {
		return Route{}, err
	}
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, zone) {
		return Route{}, marina.ErrDenied
	}
	return Route{address: u.String()}, nil
}

func ArchiveRoute(raw string) (Route, error) {
	u, err := endpoint(raw)
	if err != nil {
		return Route{}, err
	}
	if !strings.EqualFold(u.Hostname(), "records."+zone) {
		return Route{}, marina.ErrDenied
	}
	return Route{address: u.String()}, nil
}

var ErrOffline = errors.New("station did not accept the batch")

type Station struct {
	mu       sync.Mutex
	paused   bool
	received map[string][]marina.Event
}

func NewStation() *Station {
	return &Station{received: make(map[string][]marina.Event)}
}

func (s *Station) Pause(value bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused = value
}

func (s *Station) Deliver(route Route, events []marina.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if route.address == "" {
		return marina.ErrInput
	}
	if s.paused {
		return ErrOffline
	}
	s.received[route.address] = append(s.received[route.address], events...)
	return nil
}

func (s *Station) History(route Route) []marina.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]marina.Event(nil), s.received[route.address]...)
}
