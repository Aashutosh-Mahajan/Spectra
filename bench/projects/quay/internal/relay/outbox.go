package relay

import (
	"fmt"
	"sync"

	"quay.local/internal/marina"
)

type Outbox struct {
	mu           sync.Mutex
	next         int
	dispatch     []marina.Event
	archive      []marina.Event
	transmitting bool
	recording    bool
}

func NewOutbox() *Outbox {
	return &Outbox{}
}

func (o *Outbox) Add(owner, subject, body string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.next++
	event := marina.Event{
		Serial:  o.next,
		Owner:   owner,
		Subject: subject,
		Body:    body,
	}
	o.dispatch = append(o.dispatch, event)
	entry := marina.Event{
		Serial:  event.Serial,
		Owner:   owner,
		Subject: subject,
	}
	o.archive = append(o.archive, entry)
	return event.Serial
}

func (o *Outbox) Pending() (dispatch, archive int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.dispatch), len(o.archive)
}

func (o *Outbox) Dispatch(station *Station, address string) error {
	route, err := DispatchRoute(address)
	if err != nil {
		return err
	}
	o.mu.Lock()
	if o.transmitting {
		o.mu.Unlock()
		return marina.ErrBusy
	}
	if len(o.dispatch) == 0 {
		o.mu.Unlock()
		return nil
	}
	o.transmitting = true
	batch := o.dispatch
	o.dispatch = nil
	o.mu.Unlock()

	err = station.Deliver(route, batch)
	o.mu.Lock()
	o.transmitting = false
	o.mu.Unlock()
	if err != nil {
		return fmt.Errorf("dispatch %d notices: %w", len(batch), err)
	}
	return nil
}

func (o *Outbox) Archive(station *Station, address string) error {
	route, err := ArchiveRoute(address)
	if err != nil {
		return err
	}
	o.mu.Lock()
	if o.recording {
		o.mu.Unlock()
		return marina.ErrBusy
	}
	if len(o.archive) == 0 {
		o.mu.Unlock()
		return nil
	}
	o.recording = true
	batch := append([]marina.Event(nil), o.archive...)
	o.mu.Unlock()

	err = station.Deliver(route, batch)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.recording = false
	if err != nil {
		return fmt.Errorf("archive %d entries: %w", len(batch), err)
	}
	o.archive = o.archive[len(batch):]
	return nil
}
