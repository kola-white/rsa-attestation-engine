"""Deterministic, metadata-only founder briefing; no remediation or inference service."""
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from html import escape
import json
import math
from pathlib import Path
import re
from zoneinfo import ZoneInfo

ACCOUNT = "345798129810"
TOPIC = "arn:aws:sns:us-west-1:345798129810:norstar-ops-material"
RECIPIENT = "admin@cvera.app"
SENDER = "support@cvera.app"
BUDGET = "NorStar-Operational-Monitoring"
SIGNALS = {name: "NorStar/CveraOps" for name in ("API", "Auth", "Website", "SESAccount", "MCPReadiness")}
SIGNALS.update({"Recovery": "NorStar/CveraRecovery", "MemoryReserve": "NorStar/CveraHost", "DiskReserve": "NorStar/CveraHost"})
LABELS = {"API": "Application API", "Auth": "Authentication", "Website": "Public website",
          "SESAccount": "Transactional email account", "MCPReadiness": "Connector readiness",
          "Recovery": "Recovery protection", "MemoryReserve": "Memory reserve", "DiskReserve": "Disk reserve"}
STATES = {0: "Healthy", 1: "Unhealthy", 2: "Stale", 3: "Unavailable", 4: "Held / unmonitored"}
COLOURS = {"Healthy": "#256344", "Unhealthy": "#A12E36", "Stale": "#875000",
           "Unavailable": "#875000", "Held / unmonitored": "#586279", "Unknown": "#586279", "Mixed": "#875000"}
DEADLINES = (("Broker authority", "BROKER_VALID_UNTIL_UTC", 24),
             ("Publisher authentication", "PUBLISHER_VALID_UNTIL_UTC", 72),
             ("Published trust/status", "TRUST_STATUS_VALID_UNTIL_UTC", 72),
             ("Issuer signing key", "ISSUER_VALID_UNTIL_UTC", 24 * 7))
DIRECTIVES = {
    "Broker authority": "Restore the existing request-broker authorization through its approved bounded mechanism before relying on the external request path; do not extend privileged access indefinitely.",
    "Publisher authentication": "Restore sustainable least-privilege publisher authentication and operating coverage before relying on unattended trust/status refresh.",
    "Published trust/status": "After publisher and issuer authority pass, refresh authenticated trust/status through the approved publication workflow and verify freshness. Preserve historical verification records.",
    "Issuer signing key": "Complete the governed signing-key and pinned trust-anchor transition before expiry, verifying continuity and historical verification. Do not reset installed trust or extend key validity.",
}
# Existing immutable writer boundary and accepted rotation control, not new authority.
WRITER_ROTATION = "2027-01-13T01:00:00Z"
WRITER_EXPIRY = "2027-01-20T01:00:00Z"


def stamp(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("A timezone-aware observation is required")
    return value.astimezone(timezone.utc)


def utc(value):
    return stamp(value).strftime("%d %b %Y, %H:%M:%S UTC")


def state(point, now):
    try:
        age = (now - stamp(point["Timestamp"])).total_seconds()
        low, high = point["Minimum"], point["Maximum"]
        if any(type(v) not in (int, float) or not math.isfinite(v) or int(v) != v or v not in STATES for v in (low, high)) or low > high:
            return "Unknown"
        if age < 0:
            return "Unknown"
        if age > 300:
            return "Stale"
        return STATES[low] if low == high else "Mixed"
    except (KeyError, TypeError, ValueError, OverflowError):
        return "Unknown"


def history(points, start, end):
    """Count observed hourly buckets; never reinterpret counts as uptime."""
    buckets = {}
    for point in points:
        try:
            t = stamp(point["Timestamp"])
            low, high = point["Minimum"], point["Maximum"]
            count = point["SampleCount"]
            if not start <= t < end or state(dict(point, Timestamp=end), end) == "Unknown" or type(count) not in (float, int) or not math.isfinite(count) or count <= 0:
                continue
            bucket = t.replace(minute=0, second=0, microsecond=0)
            # Duplicate aggregate timestamps are ambiguous; omit that bucket.
            buckets[bucket] = (low, high) if bucket not in buckets else None
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
    values = [v for v in buckets.values() if v is not None]
    return {"hours": len(values), "exception_hours": sum(v != (0, 0) for v in values)}


def gather(cw, budgets, now):
    """Fixed read set: 16 metric reads plus one existing budget, bounded concurrency."""
    now = stamp(now)
    end = now.replace(minute=0, second=0, microsecond=0)
    executor = ThreadPoolExecutor(max_workers=6)
    jobs = {}
    for signal, namespace in SIGNALS.items():
        common = {"Namespace": namespace, "MetricName": "SignalState",
                  "Dimensions": [{"Name": "Signal", "Value": signal}],
                  "Statistics": ["Minimum", "Maximum", "SampleCount"]}
        for kind, start, period, stop in (("recent", now - timedelta(minutes=8), 120, now),
                                          ("history", end - timedelta(days=14), 3600, end)):
            future = executor.submit(cw.get_metric_statistics, **common, StartTime=start, EndTime=stop, Period=period)
            jobs[future] = (signal, kind)
    jobs[executor.submit(budgets.describe_budget, AccountId=ACCOUNT, BudgetName=BUDGET)] = ("budget", "value")
    result = {"observed_at": now.isoformat(), "signals": {s: {} for s in SIGNALS}, "budget": None}
    done, pending = wait(jobs, timeout=6)
    for future in done:
        signal, kind = jobs[future]
        try:
            value = future.result()
            if signal == "budget":
                # Allowlist exact fields; never transport provider response wholesale.
                budget = value["Budget"]
                if budget["BudgetName"] == BUDGET:
                    result["budget"] = {k: budget.get(k) for k in ("CalculatedSpend", "LastUpdatedTime")}
            else:
                result["signals"][signal][kind] = [{k: p[k] for k in ("Timestamp", "Minimum", "Maximum", "SampleCount") if k in p}
                                                     for p in value.get("Datapoints", [])[:336]]
        except Exception:
            pass  # Failure remains unknown, never substitute healthy or disclose raw error.
    for future in pending:
        future.cancel()
    executor.shutdown(wait=False, cancel_futures=True)
    return result


def analyse(data, env, now):
    now = stamp(now)
    if abs((now - stamp(data["observed_at"])).total_seconds()) > 300:
        raise ValueError("Report snapshot is stale")
    end = now.replace(minute=0, second=0, microsecond=0)
    rows, changes, coverage = [], [], []
    for signal in SIGNALS:
        observed = data.get("signals", {}).get(signal, {})
        recent = observed.get("recent", [])
        # Invalid timestamps cannot suppress a legitimate valid latest sample.
        valid = []
        for point in recent:
            try:
                valid.append((stamp(point["Timestamp"]), point))
            except (KeyError, TypeError, ValueError):
                continue
        latest = max(valid, key=lambda p: p[0])[1] if valid else {}
        status = state(latest, now)
        current = history(observed.get("history", []), end - timedelta(days=7), end)
        previous = history(observed.get("history", []), end - timedelta(days=14), end - timedelta(days=7))
        rows.append({"signal": signal, "label": LABELS[signal], "state": status, "hours": current["hours"] if "history" in observed else None})
        if "history" in observed:
            coverage.append(current["hours"])
        if current["hours"] == previous["hours"] == 168:
            delta = current["exception_hours"] - previous["exception_hours"]
            if delta:
                changes.append(f"{LABELS[signal]}: hourly buckets containing non-healthy states changed from {previous['exception_hours']} to {current['exception_hours']}. This is an observed change, not incident duration or a causal finding.")
    status = {r["signal"]: r["state"] for r in rows}
    technical = sum(status[s] == "Healthy" for s in ("API", "Auth", "Website"))
    actions, security, expired = [], [], set()
    for label, key, warning in DEADLINES:
        try:
            until = stamp(env[key]); hours = (until - now).total_seconds() / 3600
            security.append(f"{label}: configured validity ends {utc(until)}. " + ("Expired; dependent operations remain held." if hours <= 0 else f"Approximately {hours / 24:.1f} days remain."))
            if hours <= 0:
                expired.add(label)
            if hours <= warning or label == "Issuer signing key":
                actions.append({"due": until, "text": f"{'OVERDUE — ' if hours <= 0 else ''}{label}: {DIRECTIVES[label]}", "owner": "Nicholas Whitehouse; Codex executes through approved channels"})
        except (KeyError, TypeError, ValueError):
            security.append(f"{label}: expiry unknown; eligibility cannot be inferred.")
            actions.append({"due": now, "text": f"Establish authoritative {label.lower()} validity; keep dependent operations held.", "owner": "Nicholas Whitehouse / Codex"})
    for label, date, text in (("Machine-writer rotation", WRITER_ROTATION, "Rotate the existing scoped machine-writer credentials through the approved secure procedure; verify delivery before retiring old credentials."),
                               ("Machine-writer authorization", WRITER_EXPIRY, "Authorization expires by enforceable boundary. Establish the next bounded authorization or retire the writers; do not extend privileged access indefinitely.")):
        due = stamp(date)
        actions.append({"due": due, "text": f"{label}: {text}", "owner": "Nicholas Whitehouse / Codex"})
    if env.get("MCP_EXPECT_REVIEWER_SAMPLE") == "1":
        try:
            until = stamp(env["REVIEWER_SAMPLE_VALID_UNTIL_UTC"])
            security.append(f"Synthetic reviewer capability: bounded sample authority ends {utc(until)}; it grants no genuine disclosure or issuance authority.")
            actions.append({"due": until - timedelta(days=7), "text": "Rotate the bounded synthetic reviewer fixture through the approved isolated installation procedure before its recorded expiry; preserve retained state and genuine authority.", "owner": "Codex; Nicholas Whitehouse accountable"})
        except (KeyError, TypeError, ValueError):
            security.append("Synthetic reviewer capability: authority expiry unknown; continuing reviewer availability is not established.")
            actions.append({"due": now, "text": "Reconcile the synthetic reviewer authority deadline against the protected fixture; do not infer continuing availability.", "owner": "Codex; Nicholas Whitehouse accountable"})
    security.append("Validity dates are configured operational metadata, not a fresh adjudication of issuer authority. This report does not inspect private evidence or establish the absence of security incidents.")
    held = status["MCPReadiness"] == "Held / unmonitored"
    security.append("MCP-03 is reported held / unmonitored; activation remains gated." if held else "Connector readiness signal: " + status["MCPReadiness"] + ". A health signal alone never authorizes commercial activation.")
    deadline_attention = any(a["due"] <= now + timedelta(days=7) for a in actions)
    if technical == 3:
        overview = ["The API, authentication service and public website have healthy recent observations. No technical-availability intervention is indicated by those observations."]
    else:
        overview = [f"Only {technical} of 3 technical services have a healthy recent observation. Review the affected service or missing monitoring evidence before relying on availability."]
        actions.append({"due": now, "text": "Reconcile affected technical services or missing monitoring evidence; no availability conclusion is supported for an unknown state.", "owner": "Codex; Nicholas Whitehouse accountable"})
    if {"Broker authority", "Publisher authentication", "Published trust/status"} <= expired:
        overview.append("Configured broker and publisher authorization deadlines and the published trust/status deadline have all passed. Reachable services therefore do not establish a usable external presentation path. Keep connector activation held until these operating prerequisites are reconciled and current validity is re-established.")
    overview.append("Commercial activation remains subject to trust, authority and marketplace prerequisites; technical availability does not establish commercial readiness.")
    comparable = all(history(data.get("signals", {}).get(s, {}).get("history", []), end - timedelta(days=14), end - timedelta(days=7))["hours"] == 168 and r["hours"] == 168 for s, r in zip(SIGNALS, rows))
    insights = changes[:4] or (["No change in the count of hourly buckets containing non-healthy states was observed across the complete comparable windows. This does not prove uninterrupted service."] if comparable else ["No complete week-over-week trend conclusion is available: comparable monitoring history is incomplete. Missing history is not evidence of an incident or of uninterrupted service."])
    if coverage:
        insights.append(f"Observed hourly coverage this week ranges from {min(coverage)}/168 to {max(coverage)}/168 across {len(coverage)} of eight queried signal histories. Any unavailable history remains unknown. Hourly aggregates can conceal short gaps and do not support an uptime percentage.")
    else:
        insights.append("Historical observations are unavailable in this snapshot; weekly coverage is unknown, not zero. Hourly aggregates, when available, do not support an uptime percentage.")
    if status["SESAccount"] != "Healthy":
        insights.append("The transactional email account signal is not healthy. Account eligibility or its observation needs reconciliation; inbox delivery cannot be assumed.")
        actions.append({"due": now, "text": "Reconcile SES account eligibility or missing email-account monitoring evidence through the existing supported diagnostics.", "owner": "Codex; Nicholas Whitehouse accountable"})
    else:
        insights.append("SES account eligibility has a healthy recent observation. This is not an end-to-end inbox-delivery test; accepted BO-02 delivery evidence is preserved.")
    if status["Recovery"] == "Healthy" and all(status[s] == "Healthy" for s in ("MemoryReserve", "DiskReserve")):
        recovery = ["Recovery and both reserve signals are healthy in their recent observations. The existing recovery age limit is 900 seconds; reserve floors remain 256 MiB available memory and 3 GiB free disk. No intervention is indicated by these observations."]
    else:
        recovery = [f"Recovery is {status['Recovery'].lower()}; memory reserve is {status['MemoryReserve'].lower()}; disk reserve is {status['DiskReserve'].lower()}. Investigate the affected control and hold operations that require it. A reachable API does not compensate for unavailable recovery or inadequate reserves."]
        overview.append("Recovery or infrastructure protection is not confirmed healthy. Reachable services do not justify production operations that depend on those safeguards.")
        actions.append({"due": now, "text": "Reconcile recovery/reserve exceptions against authoritative source observations before dependent production mutations.", "owner": "Codex; Nicholas Whitehouse accountable"})
    cost = ["Incremental monitoring ceiling: $7/month. Approved bounded planning estimate: up to $2.50/month; this is an estimate, independent of promotional credits. Reserved Lambda concurrency remains a deployment safeguard, not a spending cap."]
    budget = data.get("budget")
    try:
        spend = budget["CalculatedSpend"]
        amounts = []
        over = False
        for key, label in (("ActualSpend", "actual"), ("ForecastedSpend", "forecast")):
            item = spend.get(key)
            if not item:
                amounts.append(label + " unknown"); continue
            amount = Decimal(item["Amount"])
            if item["Unit"] != "USD" or not amount.is_finite() or amount < 0:
                raise ValueError("budget amount")
            amounts.append(f"{label} ${amount:.2f}"); over = over or amount >= 7
        cost.append(f"Provider account-wide month-to-date budget: {', '.join(amounts)}; retrieved for this report at {utc(now)}. The underlying cost-refresh time is not provided. This includes non-monitoring costs and provider reporting lag; incremental monitoring expenditure cannot be isolated from this figure.")
        if budget.get("LastUpdatedTime") is not None:
            try:
                edited = stamp(budget["LastUpdatedTime"])
                if edited > now:
                    raise ValueError("future edit time")
                cost.append(f"Budget configuration last edited {utc(edited)}; this is not the spending refresh time.")
            except (TypeError, ValueError):
                cost.append("Budget configuration edit time is invalid or unknown; spending freshness is not inferred from it.")
        if over:
            overview.append("Account-wide actual or forecast spending meets the $7 review threshold. Reconcile monitoring attribution before additional metered activity; the budget is not an automatic spending stop.")
            actions.append({"due": now, "text": "Reconcile account-wide actual/forecast spending and monitoring attribution against the $7 incremental ceiling before additional metered activity.", "owner": "Nicholas Whitehouse / Codex"})
    except (AttributeError, KeyError, TypeError, ValueError, InvalidOperation):
        cost.append("Current budget data is unavailable or invalid. No zero-spend or affordability conclusion is inferred; reconcile the existing AWS budget before additional cost commitments.")
    cost.append("Actual alerts at $5, $6 and $7 and forecast $7 are notifications, not hard expenditure limits. Sparse SES reputation data is not an all-clear; existing exception monitoring remains authoritative.")
    actions.sort(key=lambda a: a["due"])
    intervention = any(a["due"] <= now + timedelta(days=7) for a in actions)
    if deadline_attention:
        overview.append("Current or approaching authority or credential-maintenance deadlines need action before dependent workflows. The date-led actions identify the accountable owner and exact recorded validity limits.")
    return {"now": now, "start": end - timedelta(days=7), "end": end, "rows": rows,
            "headline": "Services available. Operating safeguards need attention." if technical == 3 and intervention else ("Review the exceptions before relying on service." if technical != 3 else "Technical observations are healthy; preserve the operating gates."),
            "overview": overview, "insights": insights, "security": security, "recovery": recovery, "cost": cost,
            "actions": actions, "technical": technical, "recovery_state": status["Recovery"], "active_actions": sum(a["due"] <= now + timedelta(days=7) for a in actions)}


def render(report, preview=False):
    paragraphs = lambda lines: "".join("<p>" + escape(line) + "</p>" for line in lines)
    mode = "PREVIEW — accepted observations; not a live delivery" if preview else "Private weekly founder briefing"
    period = f"{utc(report['start'])} – {utc(report['end'])} · Generated {utc(report['now'])}"
    method = "Deterministic interpretation of allowlisted CloudWatch operational metadata and the existing AWS budget. No AI inference. Dates shown in UTC; delivery Monday 07:00 America/Los_Angeles. Recent states expire after 300 seconds. No causal, compliance, adoption or security-incident conclusion is implied."
    action_lines = [f"{utc(a['due'])} — {a['text']} Owner: {a['owner']}." for a in report["actions"]]
    values = {"PREHEADER": report["headline"], "PERIOD": period, "MODE": mode, "HEADLINE": report["headline"],
              "TECH_CARD": f"{report['technical']} / 3", "RECOVERY_CARD": report["recovery_state"], "ACTION_CARD": str(len(report["actions"])), "METHOD": method}
    encoded = {k: escape(v) for k, v in values.items()}
    for token, key in (("OVERVIEW", "overview"), ("INSIGHTS", "insights"), ("SECURITY", "security"), ("RECOVERY", "recovery"), ("COST", "cost")):
        encoded[token] = paragraphs(report[key])
    encoded["ACTIONS"] = "".join('<div class="action"><strong>' + escape(utc(a["due"])) + '</strong><br />' + escape(a["text"]) + '<br /><span style="font-size:13px;color:#586279">Owner: ' + escape(a["owner"]) + '</span></div>' for a in report["actions"])
    encoded["HEALTH_ROWS"] = "".join('<tr><td style="padding:12px 8px 12px 0;border-bottom:1px solid #E7E2ED">' + escape(r["label"]) + '</td><td style="padding:12px 0;border-bottom:1px solid #E7E2ED;text-align:right;color:' + COLOURS[r["state"]] + ';font-weight:bold">' + escape(r["state"]) + '</td></tr>' for r in report["rows"])
    template = Path(__file__).with_name("insights.html").read_text()
    tokens = set(re.findall(r"@@([A-Z_]+)@@", template))
    if tokens != set(encoded):
        raise RuntimeError("REPORT_TEMPLATE_CONTRACT_INVALID")
    html = re.sub(r"@@([A-Z_]+)@@", lambda m: encoded[m[1]], template)
    sections = [("Executive Overview", report["overview"]), ("Operational Health at a Glance", [r["label"] + ": " + r["state"] for r in report["rows"]]),
                ("Operational Insights", report["insights"]), ("Security and Trust Continuity", report["security"]),
                ("Recovery and Infrastructure Reserves", report["recovery"]), ("Cost and Resource Governance", report["cost"]),
                ("Upcoming Deadlines and Required Actions", action_lines)]
    text = "CVERA | OPERATIONAL INSIGHTS\nNorStar Systems LLC\n" + mode + "\n" + period + "\n\n" + report["headline"] + "\n\n"
    text += "\n\n".join(f"{i}. {title}\n" + "\n".join(lines) for i, (title, lines) in enumerate(sections, 1)) + "\n\n" + method
    if len(html.encode()) > 95000:
        raise RuntimeError("REPORT_EXCEEDS_EMAIL_SIZE_BOUND")
    return html, text


def deliver(cw, budgets, ses, sns, env, now):
    """One SES attempt. Uncertain result alerts independently; never auto-resend."""
    try:
        observations = gather(cw, budgets, now)
        html, text = render(analyse(observations, env, now))
        result = ses.send_email(FromEmailAddress="Cvera Operations <" + SENDER + ">",
            Destination={"ToAddresses": [RECIPIENT]},
            Content={"Simple": {"Subject": {"Data": "Cvera Operational Insights | " + now.strftime("%d %b %Y"), "Charset": "UTF-8"},
                                "Body": {"Html": {"Data": html, "Charset": "UTF-8"}, "Text": {"Data": text, "Charset": "UTF-8"}}}})
        if not result.get("MessageId"):
            raise RuntimeError("unconfirmed")
    except Exception:
        try:
            sns.publish(TopicArn=TOPIC, Subject="Cvera weekly report delivery requires reconciliation",
                        Message=json.dumps({"category": "operations", "event": "OM03_DELIVERY_UNCONFIRMED", "instruction": "Reconcile original SES attempt before retry; no automatic resend.", "observed_at": now.isoformat()}))
        except Exception:
            raise RuntimeError("REPORT_DELIVERY_AND_EXCEPTION_UNCONFIRMED") from None
        raise RuntimeError("REPORT_DELIVERY_UNCONFIRMED") from None
    accepted = {"status": "REPORT_ACCEPTED_BY_SES", "message_id": result["MessageId"],
                "recent_sources_observed": sum("recent" in s for s in observations["signals"].values()),
                "history_sources_observed": sum("history" in s for s in observations["signals"].values()),
                "budget_observed": observations["budget"] is not None}
    print(json.dumps(accepted))
    return accepted
