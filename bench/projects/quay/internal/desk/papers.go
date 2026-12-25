package desk

import (
	"fmt"
	"strings"

	"quay.local/internal/marina"
	"quay.local/internal/relay"
)

func (c *Counter) SaveManifest(actor marina.Member, title string, content []byte) error {
	if !actor.Present() {
		return marina.ErrDenied
	}
	if !relay.Leaf(title) || len(content) > 64*1024 {
		return marina.ErrInput
	}
	c.Files.Write(actor.Number, title, content)
	return nil
}

func (c *Counter) Manifest(actor marina.Member, name string) ([]byte, error) {
	if !actor.Present() {
		return nil, marina.ErrDenied
	}
	if name == "" || len(name) > 96 {
		return nil, marina.ErrInput
	}
	return c.Files.Read(actor.Number, name)
}

func (c *Counter) RemoveManifest(actor marina.Member, title string) error {
	if !actor.Present() {
		return marina.ErrDenied
	}
	if !relay.Leaf(title) {
		return marina.ErrInput
	}
	return c.Files.Discard(actor.Number, title)
}

func (c *Counter) Statement(actor marina.Member, member string) (string, error) {
	if !mayViewAccount(actor, member) {
		return "", marina.ErrDenied
	}
	rows, due := c.Book.Statement(member)
	var out strings.Builder
	fmt.Fprintf(&out, "Account %s\n", member)
	for _, row := range rows {
		fmt.Fprintf(&out, "%s %s\n", row.Number, row.Summary())
		if row.Note != "" {
			fmt.Fprintf(&out, "    %s\n", row.Note)
		}
	}
	fmt.Fprintf(&out, "Balance %d cents\n", due)
	return out.String(), nil
}

func (c *Counter) SendStatement(actor marina.Member, printer *relay.Printer) error {
	statement, err := c.Statement(actor, actor.Number)
	if err != nil {
		return err
	}
	return printer.Print(relay.DeskBadge(), statement)
}
