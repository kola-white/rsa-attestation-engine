from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import Mock, patch
import insights as i

NOW = datetime(2026, 12, 21, 18, 35, tzinfo=timezone.utc)
ENV = {"BROKER_VALID_UNTIL_UTC": "2026-12-17T17:09:32Z", "PUBLISHER_VALID_UNTIL_UTC": "2026-12-16T17:45:00Z", "TRUST_STATUS_VALID_UNTIL_UTC": "2026-12-17T05:32:41Z", "ISSUER_VALID_UNTIL_UTC": "2027-01-05T15:10:59.940584Z"}


def point(value=0, when=NOW):
    return {"Timestamp": when, "Minimum": value, "Maximum": value, "SampleCount": 30}


def snapshot():
    return {"observed_at": NOW.isoformat(), "signals": {s: {"recent": [point(4 if s == "MCPReadiness" else 0)]} for s in i.SIGNALS}, "budget": None}


class InsightsTests(unittest.TestCase):
    def test_missing_malformed_and_old_never_healthy(self):
        for p in ({}, point(0, NOW - timedelta(seconds=301)), point(0, NOW + timedelta(seconds=1)), point(True), point(float('nan')), dict(point(), Maximum=1), dict(point(), Maximum=-1)):
            self.assertNotEqual(i.state(p, NOW), "Healthy")
        self.assertEqual(i.state(point(), NOW), "Healthy")
        self.assertEqual(i.state(dict(point(), Maximum=1), NOW), "Mixed")

    def test_availability_not_commercial_or_security_all_clear(self):
        r = i.analyse(snapshot(), ENV, NOW)
        self.assertEqual(r["technical"], 3)
        self.assertIn("No technical-availability intervention", r["overview"][0])
        self.assertTrue(any("does not establish commercial readiness" in s for s in r["overview"]))
        self.assertTrue(any("Expired" in line for line in r["security"]))
        self.assertTrue(any("absence of security incidents" in line for line in r["security"]))

    def test_combined_expired_prerequisites_explain_external_path_hold(self):
        r = i.analyse(snapshot(), ENV, NOW)
        self.assertTrue(any("usable external presentation path" in s for s in r["overview"]))
        valid = dict(ENV, TRUST_STATUS_VALID_UNTIL_UTC="2027-01-30T00:00:00Z")
        self.assertFalse(any("have all passed" in s for s in i.analyse(snapshot(), valid, NOW)["overview"]))

    def test_actions_are_specific_and_preserve_key_history(self):
        actions = i.analyse(snapshot(), ENV, NOW)["actions"]
        self.assertTrue(any("bounded mechanism" in a["text"] for a in actions))
        self.assertTrue(any("publisher authentication and operating coverage" in a["text"] for a in actions))
        self.assertTrue(any("refresh authenticated trust/status" in a["text"] for a in actions))
        self.assertTrue(any("Do not reset installed trust or extend key validity" in a["text"] for a in actions))

    def test_expiry_instants_timezone_and_machine_controls(self):
        r = i.analyse(snapshot(), ENV, NOW)
        due = {a["due"] for a in r["actions"]}
        self.assertIn(i.stamp(i.WRITER_ROTATION), due)
        self.assertIn(i.stamp(i.WRITER_EXPIRY), due)
        exact = dict(ENV, ISSUER_VALID_UNTIL_UTC=NOW.isoformat())
        self.assertTrue(any("Issuer signing key" in a["text"] and "OVERDUE" in a["text"] for a in i.analyse(snapshot(), exact, NOW)["actions"]))
        offset = dict(ENV, ISSUER_VALID_UNTIL_UTC="2026-12-21T10:35:00-08:00")
        self.assertTrue(any("Issuer signing key" in a["text"] and "OVERDUE" in a["text"] for a in i.analyse(snapshot(), offset, NOW)["actions"]))

    def test_sample_rotation_deadline_is_explicit_without_new_metrics(self):
        env = dict(ENV, MCP_EXPECT_REVIEWER_SAMPLE="1", REVIEWER_SAMPLE_VALID_UNTIL_UTC="2027-03-01T00:00:00Z")
        report = i.analyse(snapshot(), env, NOW)
        self.assertTrue(any("no genuine disclosure" in line for line in report["security"]))
        action = next(a for a in report["actions"] if "bounded synthetic reviewer fixture" in a["text"])
        self.assertEqual(action["due"], i.stamp(env["REVIEWER_SAMPLE_VALID_UNTIL_UTC"]) - timedelta(days=7))
        del env["REVIEWER_SAMPLE_VALID_UNTIL_UTC"]
        report = i.analyse(snapshot(), env, NOW)
        self.assertTrue(any("authority expiry unknown" in line for line in report["security"]))

    def test_no_trend_from_partial_history(self):
        d = snapshot(); d["signals"]["API"]["history"] = [point(1, NOW - timedelta(hours=2))]
        r = i.analyse(d, ENV, NOW)
        self.assertIn("incomplete", r["insights"][0])
        self.assertTrue(any("not support an uptime percentage" in s for s in r["insights"]))
        self.assertIn("coverage is unknown, not zero", i.analyse(snapshot(), ENV, NOW)["insights"][1])

    def test_complete_comparable_observations_support_bounded_change(self):
        d = snapshot(); end = NOW.replace(minute=0)
        for signal in i.SIGNALS:
            d["signals"][signal]["history"] = [point(0, end - timedelta(hours=h)) for h in range(1, 337)]
        d["signals"]["API"]["history"][0]["Maximum"] = 1
        r = i.analyse(d, ENV, NOW)
        self.assertTrue(any("changed from 0 to 1" in s for s in r["insights"]))
        self.assertTrue(any("not incident duration" in s for s in r["insights"]))

    def test_unknown_recovery_requires_action_even_if_api_healthy(self):
        d = snapshot(); del d["signals"]["Recovery"]
        r = i.analyse(d, ENV, NOW)
        self.assertEqual(r["recovery_state"], "Unknown")
        self.assertTrue(any("Reconcile recovery/reserve" in a["text"] for a in r["actions"]))
        self.assertTrue(any("protection is not confirmed" in s for s in r["overview"]))

    def test_budget_unknown_configuration_age_and_over_limit(self):
        d = snapshot()
        self.assertTrue(any("No zero-spend" in s for s in i.analyse(d, ENV, NOW)["cost"]))
        d["budget"] = {"LastUpdatedTime": NOW, "CalculatedSpend": {"ActualSpend": {"Amount": "7", "Unit": "USD"}}}
        r = i.analyse(d, ENV, NOW)
        self.assertTrue(any("Reconcile account-wide" in a["text"] for a in r["actions"]))
        self.assertTrue(any("actual or forecast spending meets" in s for s in r["overview"]))
        self.assertTrue(any("forecast unknown" in s for s in r["cost"]))
        d["budget"]["LastUpdatedTime"] = NOW - timedelta(days=3)
        cost = i.analyse(d, ENV, NOW)["cost"]
        self.assertTrue(any("actual $7.00" in s for s in cost))
        self.assertTrue(any("not the spending refresh time" in s for s in cost))
        self.assertTrue(any("underlying cost-refresh time is not provided" in s for s in cost))
        self.assertFalse(any("No zero-spend" in s for s in cost))

    def test_trust_status_expiry_is_separate_from_publisher_auth(self):
        r = i.analyse(snapshot(), ENV, NOW)
        self.assertTrue(any("Published trust/status" in line and "Expired" in line for line in r["security"]))
        self.assertTrue(any("Published trust/status" in a["text"] and a["due"] == i.stamp(ENV["TRUST_STATUS_VALID_UNTIL_UTC"]) for a in r["actions"]))

    def test_forecast_trigger_is_not_reported_as_actual_spend(self):
        d = snapshot(); d["budget"] = {"CalculatedSpend": {"ActualSpend": {"Amount": "1", "Unit": "USD"}, "ForecastedSpend": {"Amount": "7", "Unit": "USD"}}}
        r = i.analyse(d, ENV, NOW)
        self.assertTrue(any("actual $1.00, forecast $7.00" in s for s in r["cost"]))
        self.assertTrue(any("actual or forecast" in s for s in r["overview"]))
        self.assertFalse(any("spending has reached" in s for s in r["overview"]))

    def test_technical_exception_does_not_invent_an_authority_deadline(self):
        d = snapshot(); del d["signals"]["API"]
        future = {k: "2027-01-30T00:00:00Z" for k in ENV}
        r = i.analyse(d, future, NOW)
        self.assertFalse(any("deadlines need action" in s for s in r["overview"]))
        self.assertTrue(any("technical services" in s for s in r["overview"]))

    def test_stale_snapshot_rejected(self):
        d = snapshot(); d["observed_at"] = (NOW - timedelta(minutes=6)).isoformat()
        with self.assertRaises(ValueError): i.analyse(d, ENV, NOW)

    def test_fixed_metadata_read_boundary_no_customer_fields(self):
        cw, budgets = Mock(), Mock()
        cw.get_metric_statistics.return_value = {"Datapoints": [dict(point(), private="must-not-leave")]}
        budgets.describe_budget.return_value = {"Budget": {"BudgetName": i.BUDGET, "CalculatedSpend": {}, "LastUpdatedTime": NOW, "private": "must-not-leave"}}
        result = i.gather(cw, budgets, NOW)
        self.assertEqual(cw.get_metric_statistics.call_count, 16)
        budgets.describe_budget.assert_called_once_with(AccountId=i.ACCOUNT, BudgetName=i.BUDGET)
        self.assertNotIn("must-not-leave", str(result))
        self.assertEqual({c.kwargs["Namespace"] for c in cw.get_metric_statistics.call_args_list}, set(i.SIGNALS.values()))

    def test_html_plaintext_equivalence_escape_and_size(self):
        r = i.analyse(snapshot(), ENV, NOW)
        r["overview"].append('<img src="https://invalid">&')
        html, text = i.render(r, preview=True)
        self.assertIn('&lt;img', html)
        self.assertIn('<img', text)
        for label in ("Executive Overview", "Operational Insights", "Security and Trust Continuity", "Cost and Resource Governance"):
            self.assertIn(label, text)
        self.assertIn("PREVIEW", html)
        self.assertNotIn("@@", html)
        self.assertLess(len(html.encode()), 95000)
        self.assertIn("13 Jan 2027, 01:00:00 UTC", text)
        self.assertIn("20 Jan 2027, 01:00:00 UTC", text)

    def test_one_send_exact_recipient_and_no_auto_retry(self):
        cw, budgets, ses, sns = Mock(), Mock(), Mock(), Mock()
        ses.send_email.return_value = {"MessageId": "synthetic"}
        with patch.object(i, "gather", return_value=snapshot()):
            result = i.deliver(cw, budgets, ses, sns, ENV, NOW)
        self.assertEqual(result["status"], "REPORT_ACCEPTED_BY_SES")
        self.assertEqual(ses.send_email.call_args.kwargs["Destination"], {"ToAddresses": ["admin@cvera.app"]})
        ses.send_email.assert_called_once(); sns.publish.assert_not_called()
        ses.reset_mock(); ses.send_email.side_effect = RuntimeError("private provider content")
        with patch.object(i, "gather", return_value=snapshot()), self.assertRaisesRegex(RuntimeError, "REPORT_DELIVERY_UNCONFIRMED"):
            i.deliver(cw, budgets, ses, sns, ENV, NOW)
        ses.send_email.assert_called_once(); sns.publish.assert_called_once()
        self.assertNotIn("private provider", str(sns.publish.call_args))
        self.assertEqual(sns.publish.call_args.kwargs["TopicArn"], i.TOPIC)


if __name__ == "__main__":
    unittest.main()
