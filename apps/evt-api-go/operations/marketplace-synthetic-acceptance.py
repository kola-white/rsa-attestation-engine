#!/usr/bin/env python3
"""Bounded local synthetic coverage for the existing marketplace review cases.

Run with a disposable loopback connectortest database, never a production DSN:
 CVERA_CONNECTOR_TEST_DATABASE_URL=... python3 <this-file> --output /tmp/report.json
No cloud credentials, browser automation, external OAuth, deployment, scheduler
or LLM is used. Existing Go fixtures own native trust/state/holder simulation.
P1-P5/N1-N3 describe server coverage only: ChatGPT prompt behavior, real holder
participation, OpenAI config adoption/callback/scan and live review remain NOT_RUN.
One selected test may support multiple cases; it executes only once per run.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit, parse_qsl

MODULE = "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/"
PA = MODULE + "presentationaccess"
API = MODULE + "connectorapi"
AUTH = MODULE + "connectorauth"
WAIT = (PA, "TestMarketplaceWaitingStatusCannotInventConsentOrEmploymentDecision")
PRIVATE = (PA, "TestPrivateWorkflowAndDurableReconciliation")
SOAK = (PA, "TestBoundedSyntheticWorkflowSoakAcrossTwoTenants")
DELETE = (PA, "TestHolderDeclineAndPrivateReceiptDeletionPreserveReplayLedger")
CASES = {
 "P1": [PRIVATE, (API, "TestSDKAndAPICallTheSameWorkflowWithTrustedPrincipal")],
 "P2": [SOAK],
 "P3": [WAIT],
 "P4": [(PA, "TestAmbiguousCommitReconcilesWithoutSecondAcceptance")],
 "P5": [PRIVATE, DELETE],
 "N1": [WAIT, (API, "TestListedToolsExplicitlyDeclareRequiredMarketplaceHints")],
 "N2": [PRIVATE, (PA, "TestFinalVerificationRechecksRequestLocalClientAuthority"), (AUTH, "TestDisconnectReconnectionNeverRearmsOldGrantsAndRechecksQueuedAccess")],
 "N3": [PRIVATE, DELETE, (PA, "TestCurrentStatusAndRollbackProtection"), (PA, "TestGenuineGuardCannotBeEnabledBySyntheticInputs")],
}
REQUIRED = set(pair for tests in CASES.values() for pair in tests)


def validate_database(dsn):
 try:
  u = urlsplit(dsn)
  if (u.scheme not in ("postgres", "postgresql") or u.hostname not in ("127.0.0.1", "localhost")
      or u.username != "cvera_test" or not u.password or not u.port or not 1 <= u.port <= 65535
      or (u.path != "/cvera_authority_test" and not u.path.startswith("/cvera_mcp_test"))
      or u.fragment or dict(parse_qsl(u.query)) != {"sslmode": "disable"}
      or len(parse_qsl(u.query)) != 1):
   raise ValueError
 except (ValueError, TypeError):
  raise ValueError("Disposable loopback cvera_test database required; DSN withheld") from None


def summarize(events, returncode):
 """A failed/missing/skipped test or incomplete package must never become PASS."""
 terminal = {}
 package_pass = set()
 bad = []
 for event in events:
  if not isinstance(event, dict) or not isinstance(event.get("Action"), str):
   raise ValueError("Malformed Go event stream")
  action, package, test = event["Action"], event.get("Package"), event.get("Test")
  if action in ("fail", "skip"):
   bad.append({"package": package, "test": test, "action": action})
  if action in ("pass", "fail", "skip") and test:
   key = (package, test)
   if key in terminal:
    raise ValueError("Duplicate test terminal event")
   terminal[key] = action
  if action == "pass" and not test:
   package_pass.add(package)
 passed = returncode == 0 and not bad and all(terminal.get(k) == "pass" and k[0] in package_pass for k in REQUIRED)
 return {
  "status": "SYNTHETIC_SERVER_COVERAGE_PASS" if passed else "INCOMPLETE_OR_FAILED",
  "scope": "Layered isolated engineering fixtures; not one actual ChatGPT conversation or OpenAI acceptance",
  "cases": {case: {"server_coverage": "PASS" if all(terminal.get(k) == "pass" and k[0] in package_pass for k in tests) and not bad and returncode == 0 else "INCOMPLETE_OR_FAILED",
                   "required_tests": [{"package": p, "test": t, "result": terminal.get((p,t), "MISSING")} for p,t in tests],
                   "actual_OpenAI_case": "NOT_RUN"} for case,tests in CASES.items()},
  "skips_or_failures": bad,
  "required_tests": len(REQUIRED),
  "automatic_consent_or_real_credentials": False,
  "assistant_employment_refusal_semantics": "NOT_EVALUATED; N1 covers server purpose/tool boundaries only",
  "external_OAuth_and_configuration_adoption": "NOT_RUN",
  "live_review_acceptance": "NOT_RUN",
 }


def main():
 parser = argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--output", type=Path, required=True)
 args = parser.parse_args()
 validate_database(os.environ.get("CVERA_CONNECTOR_TEST_DATABASE_URL", ""))
 module = Path(__file__).resolve().parents[1]
 repo = module.parents[1]
 output = args.output.resolve()
 if output.exists() or output.is_relative_to(repo):
  raise ValueError("Use a fresh output outside the source checkout")
 # No operator/cloud/app credentials are inherited by the selected fixtures.
 env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "GOCACHE", "GOMODCACHE", "GOPATH", "GOTOOLCHAIN") if k in os.environ}
 env["CVERA_CONNECTOR_TEST_DATABASE_URL"] = os.environ["CVERA_CONNECTOR_TEST_DATABASE_URL"]
 names = "^(" + "|".join(sorted(re.escape(t) for _,t in REQUIRED)) + ")$"
 command = ["go", "test", "-json", "-race", "-count=1", "-timeout=180s", "-run", names,
            "./internal/presentationaccess", "./internal/connectorapi", "./internal/connectorauth"]
 result = subprocess.run(command, cwd=module, env=env, capture_output=True, timeout=240)
 # Never print fixture diagnostics/connection strings. Only terminal metadata is retained.
 try:
  events = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
  report = summarize(events, result.returncode)
 except (ValueError, UnicodeError):
  report = {"status": "INCOMPLETE_OR_FAILED", "reason": "Invalid event stream; raw diagnostics withheld"}
 report.update({"recorded_utc": datetime.now(timezone.utc).isoformat(),
                "source": subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip(),
                "tracked_source_dirty": bool(subprocess.run(["git", "diff", "--name-only", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "raw_event_stream_sha256": hashlib.sha256(result.stdout).hexdigest(),
                "production_or_portal_mutations": False})
 output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
 with output.open("x") as f:
  os.chmod(output, 0o600)
  json.dump(report, f, indent=2)
  f.write("\n")
 print(json.dumps({"status": report["status"], "output": str(output), "actual_OpenAI_acceptance": "NOT_RUN"}))
 return 0 if report["status"] == "SYNTHETIC_SERVER_COVERAGE_PASS" else 1


if __name__ == "__main__":
 try:
  sys.exit(main())
 except (ValueError, OSError, subprocess.SubprocessError):
  print("Synthetic acceptance incomplete; no PASS emitted. Diagnostics withheld.", file=sys.stderr)
  sys.exit(1)
