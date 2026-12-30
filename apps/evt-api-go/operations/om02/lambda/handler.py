"""Fixed-source operational collector; no customer data or remediation authority."""
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
import json
import os
import ssl
import urllib.error
import urllib.request

HEALTHY, UNHEALTHY, STALE, UNAVAILABLE, UNMONITORED = range(5)
URLS = {
    "API": "https://api.cvera.app/healthz",
    "Auth": "https://auth.cvera.app/health/ready",
    "Website": "https://www.cvera.app/",
    "MCPReadiness": "https://api.cvera.app/mcp03/health",
}
EXPECTED = {"API": {"ok": "true"}, "Auth": {"status": "ok"}, "MCPReadiness": {"ready": True}}
DEADLINES = {
    "BrokerHoursRemaining": ("BROKER_VALID_UNTIL_UTC", 3600),
    "PublisherHoursRemaining": ("PUBLISHER_VALID_UNTIL_UTC", 3600),
    "IssuerDaysRemaining": ("ISSUER_VALID_UNTIL_UTC", 86400),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(signal):
    """No event/config supplied URL, redirects, raw body, or insecure TLS."""
    if signal not in URLS:
        return UNAVAILABLE
    opener = urllib.request.build_opener(
        NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    request = urllib.request.Request(URLS[signal], headers={"Cache-Control": "no-cache"})
    try:
        with opener.open(request, timeout=2) as response:
            if response.status != 200:
                return UNHEALTHY
            try:
                age = int(response.headers.get("Age", "0"))
            except (TypeError, ValueError):
                return UNAVAILABLE
            if age < 0:
                return UNAVAILABLE
            # Static CDN content age is not the age of this availability probe.
            # Dynamic health responses still require fresh origin observations.
            if age > 300 and signal != "Website":
                return STALE
            if signal == "Website":
                return HEALTHY
            raw = response.read(1025)
            if len(raw) > 1024:
                return UNHEALTHY
            body = json.loads(raw)
            if signal == "MCPReadiness" and (os.environ.get("MCP_EXPECT_REVIEWER_SAMPLE") == "1" or isinstance(body, dict) and "reviewerSample" in body):
                if not isinstance(body, dict) or set(body) != {"ready", "reviewerSample"} or body["ready"] is not True:
                    return UNHEALTHY
                sample = body["reviewerSample"]
                if not isinstance(sample, dict) or set(sample) != {"synthetic", "ready", "reviewRequired", "until"} or sample["synthetic"] is not True or sample["ready"] is not True or sample["reviewRequired"] is not False:
                    return UNHEALTHY
                until = datetime.fromisoformat(sample["until"].replace("Z", "+00:00"))
                return HEALTHY if until.tzinfo is not None and until > datetime.now(timezone.utc) else UNHEALTHY
            return HEALTHY if body == EXPECTED[signal] else UNHEALTHY
    except urllib.error.HTTPError:
        return UNHEALTHY
    except Exception:
        return UNAVAILABLE


def state_datum(signal, value, now):
    return {"MetricName": "SignalState", "Dimensions": [{"Name": "Signal", "Value": signal}],
            "Timestamp": now, "Value": value, "Unit": "None", "StorageResolution": 60}


def collect(cw, ses, env, now, observe=probe):
    mode = env.get("MCP_EXPECTED_MODE", "HELD")
    if mode not in ("HELD", "LIVE") or now.tzinfo is None:
        raise RuntimeError("OPS_COLLECTOR_CONFIGURATION_INVALID")
    states = {"MCPReadiness": UNMONITORED} if mode == "HELD" else {}
    signals = [key for key in URLS if key not in states]
    executor = ThreadPoolExecutor(max_workers=4)
    futures = {executor.submit(observe, signal): signal for signal in signals}
    try:
        # A stalled individual source becomes unavailable, never healthy, and
        # cannot cause another source's successful observation to be substituted.
        done, pending = wait(futures, timeout=5)
        for future in done:
            try:
                value = future.result()
                states[futures[future]] = value if type(value) is int and 0 <= value <= 4 else UNAVAILABLE
            except Exception:
                states[futures[future]] = UNAVAILABLE
        for future in pending:
            states[futures[future]] = UNAVAILABLE
            future.cancel()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    try:
        account = ses.get_account()
        states["SESAccount"] = (HEALTHY if account.get("SendingEnabled") is True
                                and account.get("ProductionAccessEnabled") is True
                                and account.get("EnforcementStatus") == "HEALTHY" else UNHEALTHY)
    except Exception:
        states["SESAccount"] = UNAVAILABLE
    data = [state_datum(key, states[key], now) for key in sorted(states)]
    missing = []
    for metric, (key, divisor) in DEADLINES.items():
        try:
            until = datetime.fromisoformat(env[key].replace("Z", "+00:00"))
            if until.tzinfo is None:
                raise ValueError("UTC required")
            data.append({"MetricName": metric, "Timestamp": now,
                         "Value": (until - now).total_seconds() / divisor, "Unit": "None",
                         "StorageResolution": 60})
        except (KeyError, TypeError, ValueError, OverflowError):
            # Omit unknown deadlines: the existing missing-data alarm must fire.
            # Never invent a future date or a positive eligibility assertion.
            missing.append(metric)
    try:
        cw.put_metric_data(Namespace="NorStar/CveraOps", MetricData=data)
    except Exception:
        raise RuntimeError("OPS_METRIC_DELIVERY_UNCONFIRMED") from None
    print(json.dumps({"status": "OBSERVED", "states": states, "missing_deadlines": missing}, sort_keys=True))
    return {"status": "METRICS_ACCEPTED", "series": len(data), "mode": mode}


def lambda_handler(event, context):
    if event == {"action": "weekly_digest"}:
        if os.environ.get("OM03_REPORTING_ENABLED") != "true":
            return {"status": "HELD_OM03_NOT_ENABLED"}
    elif event != {"action": "collect"}:
        raise RuntimeError("OPS_EVENT_NOT_ALLOWED")
    # Managed Lambda SDK, authenticated by the execution role only. These
    # explicit official endpoints prevent configured endpoint redirection.
    import boto3
    from botocore.config import Config
    configuration = Config(region_name="us-west-1", retries={"total_max_attempts": 1},
                           connect_timeout=1, read_timeout=1)
    cw = boto3.client("cloudwatch", endpoint_url="https://monitoring.us-west-1.amazonaws.com", config=configuration)
    ses = boto3.client("sesv2", endpoint_url="https://email.us-west-1.amazonaws.com", config=configuration)
    if event == {"action": "weekly_digest"}:
        from insights import deliver
        budgets = boto3.client("budgets", endpoint_url="https://budgets.amazonaws.com",
                               config=configuration.merge(Config(region_name="us-east-1")))
        sns = boto3.client("sns", endpoint_url="https://sns.us-west-1.amazonaws.com", config=configuration)
        return deliver(cw, budgets, ses, sns, os.environ, datetime.now(timezone.utc))
    return collect(cw, ses, os.environ, datetime.now(timezone.utc))
