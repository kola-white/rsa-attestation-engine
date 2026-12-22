"""Fail on unreviewed compiler advisory classes; fixed-template applicability only."""
import json
import sys

REVIEWED = {
    "GHSA-4x64-245j-54h4", "GHSA-2xp8-p559-r942", "GHSA-9j36-46c5-8qff",
    "GHSA-qxr8-q827-836c", "GHSA-g3hv-75wg-m249", "GHSA-c859-jr93-m5j4",
}
data = json.load(open(sys.argv[1]))
assert "error" not in data and "metadata" in data and "vulnerabilities" in data, "Audit observation unavailable"
assert not data["metadata"]["vulnerabilities"]["high"] and not data["metadata"]["vulnerabilities"]["critical"], "High/critical compiler advisory requires review"
actual = {v["url"].rsplit("/", 1)[-1] for dependency in data["vulnerabilities"].values() for v in dependency["via"] if isinstance(v, dict)}
assert actual <= REVIEWED, "Unreviewed compiler advisory requires review: " + str(sorted(actual - REVIEWED))
print("Compiler dependency applicability verified against OM03.md; no compiler dependency deployed")
