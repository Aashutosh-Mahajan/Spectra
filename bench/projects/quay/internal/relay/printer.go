package relay

import (
	"strings"
	"sync"

	"quay.local/internal/marina"
)

type Badge struct {
	Station string
	Pin     string
}

const stationCode = "west-counter"

func DeskBadge() Badge {
	return Badge{
		Station: stationCode,
		Pin:     "QUAY-DEMO-NONLIVE-PIN-47",
	}
}

type PrintJob struct {
	Station string
	Copies  int
	Text    string
}

type Printer struct {
	mu      sync.Mutex
	allowed Badge
	spool   []PrintJob
}

func NewPrinter(badge Badge) *Printer {
	return &Printer{allowed: badge}
}

func (p *Printer) Print(badge Badge, text string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if badge.Pin == "" || badge != p.allowed {
		return marina.ErrDenied
	}
	if strings.TrimSpace(text) == "" {
		return marina.ErrInput
	}
	job := PrintJob{
		Station: badge.Station,
		Copies:  1,
		Text:    text,
	}
	p.spool = append(p.spool, job)
	return nil
}

func (p *Printer) Collect() []PrintJob {
	p.mu.Lock()
	defer p.mu.Unlock()
	jobs := p.spool
	p.spool = nil
	return jobs
}
