"""Build source-bound monitoring artifacts only; no cloud or production access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import zipfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--lambda-only", action="store_true", help="Leave accepted, unchanged source exporters alone")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    root = Path(__file__).resolve().parents[4]
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if subprocess.run(["git", "diff", "--quiet", "HEAD"], cwd=root).returncode:
        raise SystemExit("Build requires an unchanged checked-out source revision")
    toolchain_env = dict(os.environ, GOTOOLCHAIN="go1.26.12")
    go_version = subprocess.check_output(["go", "version"], env=toolchain_env, text=True).strip()
    if go_version.split()[2] != "go1.26.12":
        raise SystemExit("Monitoring release requires the accepted Go 1.26.12 toolchain")
    if out.exists() and any(out.iterdir()):
        raise SystemExit("Use a new empty release directory; preserve prior artifacts")
    out.mkdir(parents=True, exist_ok=True)
    archive = out / "norstar-ops-lambda.zip"
    if archive.exists():
        raise SystemExit("Preserve existing release artifacts instead of overwriting")
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as bundle:
        for name in ("handler.py", "insights.py", "insights.html"):
            data = subprocess.check_output(["git", "show", source + ":apps/evt-api-go/operations/om02/lambda/" + name], cwd=root)
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            bundle.writestr(info, data)
    for platform, arch in ([] if args.lambda_only else [("linux", "amd64"), ("darwin", "arm64")]):
        target = out / ("ops-signal-" + platform + "-" + arch)
        if target.exists():
            raise SystemExit("Preserve existing release artifacts instead of overwriting")
        subprocess.run(["go", "build", "-trimpath", "-o", str(target), "./cmd/ops-signal"],
                       cwd=root / "apps/evt-api-go", check=True,
                       env=dict(toolchain_env, GOOS=platform, GOARCH=arch, CGO_ENABLED="0"))
    manifest = {"source_revision": source, "lambda_runtime": "python3.13",
                "lambda_handler": "handler.lambda_handler", "weekly_reporting": "EXPLICIT_RUNTIME_ENABLEMENT_REQUIRED",
                "go_version": go_version,
                "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in sorted(out.iterdir()) if p.is_file()}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"source_revision": source, "artifacts": list(manifest["sha256"]),
                      "cloud_access": False, "deployed": False}))


if __name__ == "__main__":
    main()
