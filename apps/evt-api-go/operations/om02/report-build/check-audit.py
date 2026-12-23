"""Fail on unreviewed compiler advisory classes; fixed-template applicability only."""
import json
import sys
import hashlib
from pathlib import Path

REVIEWED = {
    "GHSA-4x64-245j-54h4", "GHSA-2xp8-p559-r942", "GHSA-9j36-46c5-8qff",
    "GHSA-qxr8-q827-836c", "GHSA-g3hv-75wg-m249", "GHSA-c859-jr93-m5j4",
    "GHSA-42h4-gpjh-8xhf", "GHSA-67qx-9g9r-35qr", "GHSA-qx47-vpjg-465w",
    "GHSA-f3vc-4w2g-4762", "GHSA-5pwf-qwq7-cwxj", "GHSA-pvqx-4ghw-x6gp",
}
FIXED_INPUT_HIGH = {"GHSA-42h4-gpjh-8xhf", "GHSA-67qx-9g9r-35qr"}
data = json.load(open(sys.argv[1]))
assert "error" not in data and "metadata" in data and "vulnerabilities" in data, "Audit observation unavailable"
assert not data["metadata"]["vulnerabilities"]["critical"], "Critical compiler advisory requires review"
actual = {v["url"].rsplit("/", 1)[-1] for dependency in data["vulnerabilities"].values() for v in dependency["via"] if isinstance(v, dict)}
assert actual <= REVIEWED, "Unreviewed compiler advisory requires review: " + str(sorted(actual - REVIEWED))
high = {v["url"].rsplit("/", 1)[-1] for dependency in data["vulnerabilities"].values() for v in dependency["via"] if isinstance(v, dict) and v.get("severity") == "high"}
assert high <= FIXED_INPUT_HIGH, "Unreviewed high compiler advisory requires review"
if data["metadata"]["vulnerabilities"]["high"]:
    assert high, "High severity without an attributable reviewed advisory"
    # These input-complexity findings are inapplicable only to the exact fixed
    # template and compiler entry point reviewed in recovery-applicability.md.
    # Any changed template/compiler must obtain a new applicability review.
    root = Path(__file__).resolve().parent
    for filename, expected in {
        "insights.mjml": "3d96e837b402b432032e364ecd60a9d2cc797678e7dcb00435856acc4e76d73a",
        "build.mjs": "8f634d2e0bffc3b31efdded2d5059f067351d54576895d9a0ab2ac8cb3e286d5",
    }.items():
        assert hashlib.sha256((root/filename).read_bytes()).hexdigest() == expected, "Fixed compiler input changed; review required"
print("Compiler dependency applicability verified against OM03.md; no compiler dependency deployed")
