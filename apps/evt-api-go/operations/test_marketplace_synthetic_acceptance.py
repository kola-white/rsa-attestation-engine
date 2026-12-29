import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("acceptance", Path(__file__).with_name("marketplace-synthetic-acceptance.py"))
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)


class EvidenceTests(unittest.TestCase):
 def complete(self):
  events = [{"Action": "pass", "Package": p, "Test": t} for p,t in sorted(acceptance.REQUIRED)]
  return events + [{"Action": "pass", "Package": p} for p in sorted({p for p,_ in acceptance.REQUIRED})]

 def test_complete_evidence_never_claims_platform_or_human_acceptance(self):
  report = acceptance.summarize(self.complete(), 0)
  self.assertEqual(report["status"], "SYNTHETIC_SERVER_COVERAGE_PASS")
  self.assertEqual(set(report["cases"]), {"P1","P2","P3","P4","P5","N1","N2","N3"})
  self.assertTrue(all(c["actual_OpenAI_case"] == "NOT_RUN" for c in report["cases"].values()))
  self.assertFalse(report["automatic_consent_or_real_credentials"])
  self.assertIn("NOT_EVALUATED", report["assistant_employment_refusal_semantics"])

 def test_missing_skipped_failed_or_incomplete_package_cannot_pass(self):
  for action in ("skip", "fail", "absent"):
   events = self.complete()
   if action == "absent": events.pop(0)
   else: events[0]["Action"] = action
   self.assertEqual(acceptance.summarize(events, 0)["status"], "INCOMPLETE_OR_FAILED")
  self.assertEqual(acceptance.summarize(self.complete()[:-1], 0)["status"], "INCOMPLETE_OR_FAILED")
  self.assertEqual(acceptance.summarize(self.complete(), 1)["status"], "INCOMPLETE_OR_FAILED")

 def test_child_skip_or_failure_and_duplicate_terminal_events_fail_closed(self):
  p,t = next(iter(acceptance.REQUIRED))
  for action in ("skip", "fail"):
   events = self.complete() + [{"Action": action, "Package": p, "Test": t+"/child"}]
   self.assertEqual(acceptance.summarize(events, 0)["status"], "INCOMPLETE_OR_FAILED")
  with self.assertRaises(ValueError): acceptance.summarize(self.complete() + self.complete()[:1], 0)
  with self.assertRaises(ValueError): acceptance.summarize(["not an event"], 0)

 def test_only_explicit_loopback_disposable_database_is_allowed(self):
  good = "postgres://cvera_test:synthetic_only@127.0.0.1:55254/cvera_authority_test?sslmode=disable"
  acceptance.validate_database(good)
  for dsn in ("",good.replace("127.0.0.1","api.cvera.app"),good.replace("cvera_test:","cvera_api_runtime:"),good.replace("cvera_authority_test","evt"),good+"&host=production",good.replace(":55254", "")):
   with self.assertRaises(ValueError): acceptance.validate_database(dsn)


if __name__ == "__main__": unittest.main()
