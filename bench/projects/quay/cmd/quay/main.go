package main

import (
	"fmt"
	"time"

	"quay.local/internal/desk"
	"quay.local/internal/marina"
	"quay.local/internal/relay"
)

func chart() []marina.Berth {
	return []marina.Berth{
		{Code: "B4", LengthCM: 1200, DepthCM: 250, DayCents: 3800},
		{Code: "B5", LengthCM: 1600, DepthCM: 310, DayCents: 4900},
		{Code: "C1", LengthCM: 2100, DepthCM: 440, DayCents: 7300},
	}
}

func checkIn(c *desk.Counter, member marina.Member, craft marina.Boat) error {
	arrival := c.Now().Add(4 * time.Hour)
	request := desk.Request{
		Berth: "B5",
		Craft: craft,
		Stay: marina.Window{
			Arrival:   arrival,
			Departure: arrival.Add(2 * marina.Day),
		},
		Power: true,
	}
	price, err := c.Estimate(request)
	if err != nil {
		return err
	}
	fmt.Println(price.Text())
	row, err := c.Reserve(member, request)
	if err != nil {
		return err
	}
	fmt.Println(row.Summary())
	note := "Borrow a blue shore lead from the office."
	if err := c.SetNote(member, row.Number, note); err != nil {
		return err
	}
	return c.SaveManifest(member, "arrival.txt", []byte(row.Summary()))
}

func handover(c *desk.Counter, visitor marina.Member) error {
	printer := relay.NewPrinter(relay.DeskBadge())
	if err := c.SendStatement(visitor, printer); err != nil {
		return err
	}
	for _, job := range printer.Collect() {
		fmt.Printf("From %s\n%s", job.Station, job.Text)
	}

	station := relay.NewStation()
	if err := c.Notices.Dispatch(station, "https://west.buoy.invalid/desk"); err != nil {
		return err
	}
	if err := c.Notices.Archive(station, "https://records.buoy.invalid/log"); err != nil {
		return err
	}
	waiting, records := c.Notices.Pending()
	fmt.Printf("Outstanding notices %d, archive entries %d\n", waiting, records)
	return nil
}

func shift() error {
	now := time.Date(2026, time.June, 15, 8, 0, 0, 0, time.UTC)
	counter := desk.Open(chart(), func() time.Time { return now })
	skipper := marina.Member{Number: "M584", Name: "Paz", Duty: marina.Visitor}
	watch := marina.Member{Number: "W612", Name: "Reed", Duty: marina.Attendant}
	boat := marina.Boat{Name: "Green Finch", LengthCM: 1250, DraftCM: 180}
	if err := counter.CloseBerth(watch, "C1", "Replace cleats"); err != nil {
		return err
	}
	if err := counter.FileReport(skipper, boat.Name, "Finch", "Ch 8"); err != nil {
		return err
	}
	if err := checkIn(counter, skipper, boat); err != nil {
		return err
	}
	window := marina.Window{Arrival: now, Departure: now.Add(8 * time.Hour)}
	moves, err := counter.Movements(watch, window)
	if err != nil {
		return err
	}
	for _, move := range moves {
		fmt.Println(move)
	}
	return handover(counter, skipper)
}

func main() {
	if err := shift(); err != nil {
		fmt.Println("Handover stopped:", err)
	}
}
