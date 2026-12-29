"""Avoid rebuilding the production API for this separate Python/email release.

Only an explicit operational-only path set skips deployment. Unknown paths,
unavailable ancestry, or an empty comparison conservatively require the API.
The full CI and security suite remains mandatory in either case.
"""
import os
import re
import subprocess


def requires_api(paths):
    operational_only = {"apps/evt-api-go/operations/marketplace-synthetic-acceptance.py",
                        "apps/evt-api-go/operations/test_marketplace_synthetic_acceptance.py",
                        "apps/evt-api-go/internal/presentationaccess/marketplace_cases_test.go",
                        ".github/workflows/main.yml", ".github/workflows/publish.yml",
                        "apps/evt-api-go/operations/managed-recovery.py",
                        "apps/evt-api-go/operations/test_managed_recovery.py",
                        "apps/evt-api-go/operations/mcp03-owner-dispatch.py",
                        "apps/evt-api-go/operations/test_mcp03_owner_dispatch.py",
                        "docs/operations/governed-signing-transition.md",
                        "keys/public/issuer-prod-2026-12-23.pub.pem",
                        "trust/jwks.json", "scripts/make-jwks.mjs",
                        "tests/issuer-jwks.test.mjs"}
    # These standalone main packages are not importable by the API. Shared Go
    # libraries, dependency/build inputs and unknown paths still require it.
    owner_tools = ("apps/evt-api-go/cmd/publish-portable/", "apps/evt-api-go/cmd/mcp03-control/")
    return not paths or any(not (p.startswith("apps/evt-api-go/operations/om02/") or p.startswith(owner_tools) or p in operational_only) for p in paths)


def main():
    before = os.environ.get("IMPACT_BASE_SHA", "")
    required = True
    if re.fullmatch(r"[0-9a-f]{40}", before) and before != "0" * 40:
        if subprocess.run(["git", "merge-base", "--is-ancestor", before, "HEAD"]).returncode == 0:
            result = subprocess.run(["git", "diff", "--name-only", "-z", before, "HEAD"], capture_output=True, check=True)
            required = requires_api(result.stdout.decode().rstrip("\0").split("\0"))
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        out.write("api_required=" + str(required).lower() + "\n")
    print("API deployment required: " + str(required).lower() + "; full validation unchanged")


if __name__ == "__main__":
    main()
