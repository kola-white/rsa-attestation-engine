"""Validate the exact monitoring release artifact against its binary scan."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("release_directory", type=Path)
    parser.add_argument("scan", type=Path)
    args = parser.parse_args()
    manifest = json.loads((args.release_directory / "manifest.json").read_text())
    if manifest["go_version"].split()[2] != "go1.26.12":
        raise SystemExit("Unexpected monitoring release toolchain")
    for name, digest in manifest["sha256"].items():
        if Path(name).name != name or hashlib.sha256((args.release_directory / name).read_bytes()).hexdigest() != digest:
            raise SystemExit("Monitoring artifact integrity mismatch")
    raw = args.scan.read_text()
    decoder = json.JSONDecoder()
    binary_scan = expected_sbom = False
    findings = set()
    while raw.strip():
        value, end = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[end:]
        if "config" in value:
            binary_scan = value["config"].get("scan_mode") == "binary"
        if "SBOM" in value:
            expected_sbom = value["SBOM"].get("go_version") == "go1.26.12"
        if "finding" in value:
            findings.add(value["finding"]["osv"])
    if not binary_scan or not expected_sbom or findings:
        raise SystemExit("Monitoring release requires security review: " + ", ".join(sorted(findings)))
    print("Monitoring artifact hashes, accepted toolchain and binary security scan PASS")


if __name__ == "__main__":
    main()
