package desk

import "quay.local/internal/marina"

func mayViewAccount(actor marina.Member, target string) bool {
	if !actor.Present() || target == "" {
		return false
	}
	return actor.Number == target || actor.Duty == marina.HarborMaster
}
