"""CVSS 3.1 base scores.

Severity in Spectra is computed from a vector, never taken from an agent's own
label, so two findings with the same exploitability always rank the same.
"""

from __future__ import annotations

import math
import re

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_ALLOWED = {
    "AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN",
}


# What a weakness is usually worth. Reviewers tend to overrate the first group and to underrate the second.
_AT_MOST = {
    "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": ("CWE-79", "CWE-80", "CWE-601"),                     # 6.1
    "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N": ("CWE-352",),                                       # 6.5
    "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N": ("CWE-1021",),                                      # 4.3
    "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": ("CWE-200", "CWE-203", "CWE-204", "CWE-209", "CWE-307", "CWE-497",
                                            "CWE-548"),                                        # 5.3
    "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N": ("CWE-117",),                                       # 5.3
    "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": ("CWE-532",),                                       # 5.5
    "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": ("CWE-326", "CWE-327", "CWE-328", "CWE-916"),       # 5.9
    "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N": ("CWE-208",),                                       # 3.7
    "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": ("CWE-614", "CWE-1004", "CWE-1275", "CWE-693", "CWE-16"),  # 3.1
}
_AT_LEAST = {
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": (                                                  # 7.5
        ("CWE-89", "CWE-943"), "an injected query reads whatever the database account can, not only what this query was for"),
    "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": (                                                  # 8.8
        ("CWE-77", "CWE-78", "CWE-88", "CWE-94", "CWE-95", "CWE-96", "CWE-502", "CWE-1336"),
        "code that runs in the process can read, change and stop everything the process can"),
}
_PERMISSION = frozenset({"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-269", "CWE-284", "CWE-285", "CWE-425", "CWE-566", "CWE-639",
                         "CWE-862", "CWE-863", "CWE-1220"})
RAISED = "raised because any signed-in user gets past a permission check"
MARGIN = 1.5             # how far above the usual a score may be before it needs a reason


class VectorError(ValueError):
    """The CVSS vector is malformed or incomplete."""


def parse(vector: str) -> dict[str, str]:
    text = re.sub(r"^\s*(CVSS:3\.[01]/)?", "", vector.strip(), flags=re.IGNORECASE).upper()
    metrics: dict[str, str] = {}
    for part in filter(None, text.split("/")):
        name, sep, value = part.partition(":")
        if not sep:
            raise VectorError(f"Cannot read {part!r} in the CVSS vector.")
        if name in _ALLOWED:
            if value not in _ALLOWED[name] or len(value) != 1:
                raise VectorError(f"{name} must be one of {'/'.join(_ALLOWED[name])}, not {value!r}.")
            metrics[name] = value
    missing = [m for m in _ORDER if m not in metrics]
    if missing:
        raise VectorError(
            "The CVSS vector needs all eight base metrics; missing "
            + ", ".join(missing) + ". Example: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        )
    return metrics


def normalize(vector: str) -> str:
    metrics = parse(vector)
    return "CVSS:3.1/" + "/".join(f"{m}:{metrics[m]}" for m in _ORDER)


def _roundup(value: float) -> float:
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (math.floor(scaled / 10_000) + 1) / 10


def base_score(vector: str) -> float:
    """Base score per section 7.1 of the CVSS 3.1 specification."""
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _WEIGHTS["C"][m["C"]]) * (1 - _WEIGHTS["I"][m["I"]]) * (1 - _WEIGHTS["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = (
        8.22 * _WEIGHTS["AV"][m["AV"]] * _WEIGHTS["AC"][m["AC"]] * _PR[m["S"]][m["PR"]] * _WEIGHTS["UI"][m["UI"]]
    )
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return _roundup(min(total, 10.0))


def severity_for(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def raised(cwe: str, vector: str) -> bool:
    """Whether an ordinary account gets everything that a permission check should have kept from it.

    CVSS gives this 6.5, a medium, because an account is needed. Where anybody can have one, that is no protection.
    """
    if cwe not in _PERMISSION or not vector:
        return False
    m = parse(vector)
    return (m["AV"], m["AC"], m["PR"], m["UI"]) == ("N", "L", "L", "N") and "H" in (m["C"], m["I"]) \
        and severity_for(base_score(vector)) == "medium"


def level(cwe: str, vector: str) -> str:
    """The severity of a weakness with this vector."""
    return "high" if raised(cwe, vector) else severity_for(base_score(vector))


def unusual(cwe: str, score: float) -> str:
    """A sentence about a score that is far above or below what the weakness usually gets, else an empty string."""
    for vector, names in _AT_MOST.items():
        if cwe in names and score > base_score(vector) + MARGIN:
            return f"{score} is far above the usual {base_score(vector)} for this weakness ({vector})."
    for vector, (names, why) in _AT_LEAST.items():
        if cwe in names and severity_for(score) in ("medium", "low", "info"):
            return f"{score} is below the usual {base_score(vector)} for this weakness ({vector}): {why}."
    return ""
