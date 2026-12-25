"""Counts by species, date and zone for the public board."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, timedelta


@dataclass(frozen=True)
class Window:
    through: date
    days: int

    @property
    def first(self):
        return self.through - timedelta(days=self.days - 1)

    def contains(self, day):
        return self.first <= day <= self.through

    def previous(self):
        return Window(self.first - timedelta(days=1), self.days)

    def as_dict(self):
        return {
            "from": self.first.isoformat(),
            "through": self.through.isoformat(),
        }


def select_reports(office, period, zone):
    with office.lock:
        return [
            report
            for report in office.surveys.values()
            if report.published
            and period.contains(report.day)
            and (zone is None or report.zone == zone)
        ]


def counts_by_species(reports):
    counts = Counter()
    for report in reports:
        counts[report.species] += report.count
    return counts


def daily_activity(period, reports):
    by_day = defaultdict(list)
    for entry in reports:
        by_day[entry.day].append(entry)

    series = []
    for offset in range(period.days):
        day = period.first + timedelta(days=offset)
        observations = by_day[day]
        totals = counts_by_species(observations)
        series.append(
            {
                "date": day.isoformat(),
                "reports": len(observations),
                "distinct_species": len(totals),
                "individuals": sum(totals.values()),
            }
        )
    return series


def compare_species(current, previous):
    latest = counts_by_species(current)
    baseline = counts_by_species(previous)
    comparisons = []
    for code in sorted(set(latest) | set(baseline)):
        change = latest[code] - baseline[code]
        comparisons.append(
            {
                "code": code,
                "current": latest[code],
                "previous": baseline[code],
                "difference": change,
            }
        )
    return comparisons


def region_totals(reports):
    by_region = defaultdict(list)
    for entry in reports:
        by_region[entry.zone].append(entry)
    rows = []
    for zone, entries in sorted(by_region.items()):
        counts = counts_by_species(entries)
        peak = max(counts.values())
        frequent = [
            code for code, value in sorted(counts.items()) if value == peak
        ]
        rows.append(
            {
                "zone": zone,
                "reports": len(entries),
                "last_observation": max(s.day for s in entries).isoformat(),
                "most_common": frequent,
                "highest_count": peak,
                "individuals": sum(counts.values()),
            }
        )
    return rows


def dashboard(office, period, zone):
    previous = period.previous()
    with office.lock:
        current_reports = select_reports(office, period, zone)
        earlier_reports = select_reports(office, previous, zone)
    return {
        "current_window": period.as_dict(),
        "prior_window": previous.as_dict(),
        "days": daily_activity(period, current_reports),
        "species": compare_species(current_reports, earlier_reports),
        "zones": region_totals(current_reports),
    }
