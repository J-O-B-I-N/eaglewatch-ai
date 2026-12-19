"""Privacy-conscious AI security briefing generation with provider failover."""

import ipaddress
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from security.assessment_status import is_current_manual_assessment


DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"
GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent"
GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
REQUEST_TIMEOUT = (4, 45)
LOGGER = logging.getLogger(__name__)
SYSTEM_MAX_AGE = timedelta(minutes=10)
INTELLIGENCE_MAX_AGE = timedelta(hours=26)

ALERT_TYPES = ("HIGH_CPU", "HIGH_MEMORY", "NETWORK_EXPOSURE", "OTHER_ALERT")
ALERT_SEVERITIES = ("WARNING", "INFO", "UNKNOWN")
ASSESSMENT_LABELS = ("MATCH", "PARTIAL_MATCH", "NO_MATCH", "UNKNOWN")
CVSS_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class BriefingError(Exception):
    """A safe, user-displayable briefing failure."""

    def __init__(self, code, message, diagnostic=None):
        super().__init__(message)
        self.code = code
        self.public_message = message
        self.diagnostic = diagnostic


def _safe_provider_error_code(response):
    """Return only a conservative symbolic provider code, never its message."""
    try:
        error = response.json().get("error")
        code = error.get("status") if isinstance(error, dict) else None
    except (AttributeError, TypeError, ValueError, json.JSONDecodeError):
        return None
    if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
        return code
    return None


def _log_transport_failure(error):
    # Exception messages can contain URLs or other request-specific data.
    LOGGER.warning(
        "AI briefing failed: type=transport exception_class=%s",
        type(error).__name__,
    )


def _parse_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _read_report(report_dir, filename):
    path = Path(report_dir) / filename
    try:
        with path.open("r", encoding="utf-8") as source:
            data = json.load(source)
    except FileNotFoundError:
        return None, "MISSING"
    except (OSError, json.JSONDecodeError):
        return None, "INVALID"
    if not isinstance(data, dict):
        return None, "INVALID"
    return data, "AVAILABLE"


def _freshness(timestamp, now, max_age):
    parsed = _parse_timestamp(timestamp)
    if parsed is None:
        return "INVALID", None
    age = now - parsed
    if age < timedelta(0) or age > max_age:
        return "STALE", parsed
    return "CURRENT", parsed


def _is_nonnegative_integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _report_status(data, read_status, timestamp_field, now, max_age):
    if read_status != "AVAILABLE":
        return read_status, None
    status, timestamp = _freshness(data.get(timestamp_field), now, max_age)
    return status, timestamp


def _is_wildcard_address(value):
    if not isinstance(value, str):
        return False
    try:
        return ipaddress.ip_address(value).is_unspecified
    except ValueError:
        return False


def normalize_alert_severity(value):
    """Return a known alert severity, or UNKNOWN for missing or odd values."""
    if isinstance(value, str) and value.strip().upper() in ALERT_SEVERITIES:
        return value.strip().upper()
    return "UNKNOWN"


def build_sanitized_snapshot(report_dir, now=None):
    """Read reports and return an allowlisted, aggregate-only AI input."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)

    system, system_read_status = _read_report(report_dir, "system_report.json")
    inventory, inventory_read_status = _read_report(
        report_dir, "software_inventory.json"
    )
    risk, risk_read_status = _read_report(report_dir, "risk_report.json")
    update, update_read_status = _read_report(
        report_dir, "intelligence_update_status.json"
    )
    manual_assessment, manual_read_status = _read_report(
        report_dir, "manual_assessment_status.json"
    )

    system_status, _ = _report_status(
        system, system_read_status, "scan_time", now, SYSTEM_MAX_AGE
    ) if system is not None else (system_read_status, None)
    if system_status == "CURRENT":
        network = system.get("network")
        security_analysis = system.get("security_analysis")
        if (
            not isinstance(network, dict)
            or not isinstance(network.get("ports"), list)
            or not isinstance(security_analysis, dict)
            or not isinstance(security_analysis.get("alerts"), list)
        ):
            system_status = "INVALID"

    inventory_status, _ = _report_status(
        inventory, inventory_read_status, "collected_at", now,
        INTELLIGENCE_MAX_AGE,
    ) if inventory is not None else (inventory_read_status, None)
    if (
        inventory_status == "CURRENT"
        and not isinstance(inventory.get("software"), list)
    ):
        inventory_status = "INVALID"

    snapshot = {
        "data_status": {
            "system_monitoring": system_status,
            "software_inventory": inventory_status,
            "vulnerability_assessments": "MISSING",
        }
    }

    if system is not None and system_status == "CURRENT":
        network = system.get("network")
        security_analysis = system.get("security_analysis")
        network = network if isinstance(network, dict) else {}
        security_analysis = (
            security_analysis if isinstance(security_analysis, dict) else {}
        )
        ports = network.get("ports", [])
        alerts = security_analysis.get("alerts", [])
        ports = ports if isinstance(ports, list) else []
        alerts = alerts if isinstance(alerts, list) else []

        alert_counts = {name: 0 for name in ALERT_TYPES}
        alert_severity_counts = {name: 0 for name in ALERT_SEVERITIES}
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            alert_type = alert.get("type")
            if alert_type not in ALERT_TYPES[:-1]:
                alert_type = "OTHER_ALERT"
            alert_counts[alert_type] += 1
            alert_severity_counts[
                normalize_alert_severity(alert.get("severity"))
            ] += 1

        wildcard_bindings = sum(
            1 for port in ports
            if isinstance(port, dict)
            and _is_wildcard_address(port.get("local_address"))
        )
        endpoint_count = network.get("total_network_endpoints")
        if not _is_nonnegative_integer(endpoint_count):
            endpoint_count = len(ports)

        snapshot["system_monitoring"] = {
            "security_alert_counts": alert_counts,
            "security_alert_severity_counts": alert_severity_counts,
            "listening_endpoint_count": endpoint_count,
            "wildcard_bound_endpoint_count": wildcard_bindings,
        }

    if inventory is not None and inventory_status == "CURRENT":
        software = inventory.get("software", [])
        software = software if isinstance(software, list) else []
        package_count = inventory.get("total_packages")
        if not _is_nonnegative_integer(package_count):
            package_count = len(software)
        snapshot["software_inventory"] = {
            "installed_package_count": package_count
        }

    risk_status = risk_read_status
    if risk is not None:
        assessments = risk.get("assessments")
        if not isinstance(assessments, list):
            risk_status = "INVALID"
        else:
            risk_time_status, report_time = _freshness(
                risk.get("generated_at"), now, INTELLIGENCE_MAX_AGE
            )
            update_time = None
            update_status = update_read_status
            if update is not None:
                update_status, update_time = _freshness(
                    update.get("timestamp_utc"), now, INTELLIGENCE_MAX_AGE
                )
                collectors = update.get("collectors")
                pipeline = update.get("pipeline")
                if not isinstance(collectors, dict) or not isinstance(pipeline, dict):
                    update_status = "INVALID"
                pipeline_results = pipeline.get("results", []) if isinstance(pipeline, dict) else []
                if not isinstance(pipeline_results, list):
                    pipeline_results = []
                risk_stage = next(
                    (
                        stage for stage in pipeline_results
                        if isinstance(stage, dict)
                        and stage.get("module") == "security.risk_engine"
                    ),
                    None,
                )
                if (
                    update.get("overall_status") != "SUCCESS"
                    or risk_stage is None
                    or risk_stage.get("status") != "SUCCESS"
                ):
                    update_status = "STALE"

            # Match dashboard policy: a missing/invalid report timestamp may
            # use a valid successful update timestamp; a valid old one may not.
            effective_risk_time = report_time
            if risk_time_status == "INVALID":
                effective_risk_time = update_time
                risk_time_status = update_status
            if (
                risk_time_status == "CURRENT"
                and update_status == "CURRENT"
                and effective_risk_time is not None
                and update_time is not None
                and effective_risk_time > update_time
            ):
                risk_time_status = "STALE"
            automatic_current = (
                risk_time_status == "CURRENT" and update_status == "CURRENT"
            )
            manual_current = (
                manual_read_status == "AVAILABLE"
                and is_current_manual_assessment(
                    manual_assessment, risk, now, INTELLIGENCE_MAX_AGE
                )
            )
            risk_status = "CURRENT" if automatic_current or manual_current else "STALE"

            if risk_status == "CURRENT":
                confirmed = 0
                needs_review = 0
                safe = 0
                unknown = 0
                overall_counts = {name: 0 for name in ASSESSMENT_LABELS}
                severity_counts = {name: 0 for name in CVSS_SEVERITIES}
                for assessment in assessments:
                    if not isinstance(assessment, dict):
                        unknown += 1
                        overall_counts["UNKNOWN"] += 1
                        severity_counts["UNKNOWN"] += 1
                        continue

                    # Use vulnerability_status for accurate counts
                    status = assessment.get("vulnerability_status", "")
                    if status == "VULNERABLE":
                        confirmed += 1
                    elif status in ("POTENTIALLY VULNERABLE", "INVESTIGATION REQUIRED"):
                        needs_review += 1
                    elif status in ("LIKELY SAFE", "NO KNOWN VULNERABILITY DETECTED"):
                        safe += 1
                    else:
                        unknown += 1

                    overall = assessment.get("overall_assessment")
                    if overall not in ASSESSMENT_LABELS:
                        overall = "UNKNOWN"
                    overall_counts[overall] += 1

                    severity = assessment.get("cvss_severity")
                    if not isinstance(severity, str):
                        severity = "UNKNOWN"
                    severity = severity.upper()
                    if severity not in CVSS_SEVERITIES:
                        severity = "UNKNOWN"
                    severity_counts[severity] += 1

                snapshot["vulnerability_assessments"] = {
                    "confirmed_vulnerabilities": confirmed,
                    "unverified_candidates": needs_review,
                    "safe_packages": safe,
                    "unknown_assessments": unknown,
                    "overall_assessment_counts": overall_counts,
                    "severity_counts": severity_counts,
                }

    snapshot["data_status"]["vulnerability_assessments"] = risk_status
    return snapshot


def _validate_model_output(text):
    try:
        result = json.loads(text)
    except (TypeError, json.JSONDecodeError) as error:
        raise BriefingError(
            "invalid_response",
            "The AI provider returned an unreadable briefing. Please try again.",
        ) from error

    if not isinstance(result, dict):
        raise BriefingError(
            "invalid_response",
            "The AI provider returned an unreadable briefing. Please try again.",
        )

    summary = result.get("summary")
    observations = result.get("top_observations")
    next_steps = result.get("recommended_next_steps")
    if (
        not isinstance(summary, str)
        or not summary.strip()
        or not isinstance(observations, list)
        or not isinstance(next_steps, list)
        or any(not isinstance(item, str) or not item.strip() for item in observations)
        or any(not isinstance(item, str) or not item.strip() for item in next_steps)
        or len(observations) > 5
        or len(next_steps) > 5
    ):
        raise BriefingError(
            "invalid_response",
            "The AI provider returned an incomplete briefing. Please try again.",
        )

    def clean(value, limit):
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
        return value.strip()[:limit]

    return {
        "summary": clean(summary, 1200),
        "top_observations": [clean(item, 500) for item in observations],
        "recommended_next_steps": [clean(item, 500) for item in next_steps],
    }


def _extract_response_text(payload):
    if not isinstance(payload, dict):
        return None
    candidates = payload.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        return None
    content = candidates[0].get("content") if isinstance(candidates[0], dict) else None
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list):
        return None
    text_parts = [part.get("text") for part in parts if isinstance(part, dict)]
    text_parts = [part for part in text_parts if isinstance(part, str)]
    return "\n".join(text_parts) if text_parts else None


@dataclass(frozen=True)
class Provider:
    name: str
    model: str
    api_key: str
    kind: str
    url: str


def _configured_providers():
    providers = []
    gemini_key = os.environ.get("GEMINI_API_KEY")
    if gemini_key:
        providers.append(Provider("gemini", os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip(), gemini_key, "gemini", ""))
    groq_key = os.environ.get("GROQ_API_KEY")
    if groq_key:
        providers.append(Provider("groq", os.environ.get("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip(), groq_key, "openai", GROQ_API_URL))
    router_key = os.environ.get("OPENROUTER_API_KEY")
    if router_key:
        # This special model performs free-only routing and does not route to paid models.
        providers.append(Provider("openrouter", "openrouter/free", router_key, "openai", OPENROUTER_API_URL))
    return providers


def _provider_request(provider, snapshot, system_instruction):
    user_text = json.dumps(snapshot, separators=(",", ":"))
    if provider.kind == "gemini":
        body = {
            "systemInstruction": {"parts": [{"text": system_instruction}]},
            "contents": [{"role": "user", "parts": [{"text": user_text}]}],
            "generationConfig": {"responseMimeType": "application/json", "maxOutputTokens": 900, "temperature": 0.2, "thinkingConfig": {"thinkingLevel": "low"}},
        }
        for attempt in range(2):
            response = requests.post(provider.url or GEMINI_API_URL.format(provider.model), headers={"x-goog-api-key": provider.api_key, "Content-Type": "application/json"}, json=body, timeout=REQUEST_TIMEOUT)
            if response.status_code != 503 or attempt == 1:
                break
            time.sleep(2)
    else:
        body = {"model": provider.model, "messages": [{"role": "system", "content": system_instruction}, {"role": "user", "content": user_text}], "response_format": {"type": "json_object"}, "temperature": 0.2, "max_tokens": 2000}
        headers = {"Authorization": f"Bearer {provider.api_key}", "Content-Type": "application/json"}
        if provider.name == "openrouter":
            headers["HTTP-Referer"] = "https://eaglewatch.ai"
            headers["X-Title"] = "EagleWatch AI"
        response = requests.post(provider.url, headers=headers, json=body, timeout=REQUEST_TIMEOUT)
    return response


def _response_text(provider, payload):
    if provider.kind == "gemini":
        return _extract_response_text(payload)
    if not isinstance(payload, dict) or payload.get("error") is not None:
        return None
    try:
        choice = payload["choices"][0]
        if choice.get("finish_reason") in ("length", "content_filter"):
            return None
        content = choice["message"]["content"]
        if isinstance(content, str):
            return content if content.strip() else None
        if isinstance(content, list):
            text_parts = [
                part["text"]
                for part in content
                if isinstance(part, dict)
                and part.get("type", "text") == "text"
                and isinstance(part.get("text"), str)
                and part["text"].strip()
            ]
            return "".join(text_parts) if text_parts else None
    except (KeyError, IndexError, TypeError):
        pass
    return None


def _returned_model(provider, payload):
    """Use provider-reported model metadata while enforcing OpenRouter free tier."""
    if provider.name != "openrouter" or not isinstance(payload, dict):
        return provider.model
    usage = payload.get("usage")
    cost = usage.get("cost") if isinstance(usage, dict) else None
    if isinstance(cost, (int, float)) and not isinstance(cost, bool) and cost > 0:
        return None
    returned = payload.get("model")
    if not isinstance(returned, str) or not returned.strip():
        return provider.model
    returned = returned.strip()
    if not re.fullmatch(r"[A-Za-z0-9._:/+-]{1,200}", returned):
        return None
    # OpenRouter's free router must resolve to an explicitly free model.
    if returned != "openrouter/free" and not returned.endswith(":free"):
        return None
    return returned


def generate_security_briefing(report_dir, now=None):
    """Create sanitized context and ask configured providers in priority order."""
    providers = _configured_providers()
    if not providers:
        raise BriefingError("not_configured", "AI briefing is unavailable because no provider is configured in the dashboard process.")
    for provider in providers:
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", provider.model) or (provider.name == "openrouter" and provider.model != "openrouter/free"):
            LOGGER.warning("AI briefing provider configuration rejected: provider=%s reason=invalid_model", provider.name)
            continue

    snapshot = build_sanitized_snapshot(report_dir, now=now)
    if not any(
        status == "CURRENT"
        for status in snapshot["data_status"].values()
    ):
        unavailable = [
            f"{name.replace('_', ' ').capitalize()} data is {status.lower()}."
            for name, status in snapshot["data_status"].items()
        ]
        return {
            "summary": (
                "No current monitoring, inventory, or vulnerability data is "
                "available to summarize."
            ),
            "top_observations": unavailable,
            "recommended_next_steps": [
                "Run a local system monitoring scan and refresh the inventory.",
                "Complete the intelligence and risk assessment update, then try again.",
            ],
            "data_status": snapshot["data_status"],
            "engine_classifications": {
                "confirmed_vulnerabilities": None,
                "unverified_candidates": None,
                "unknown_assessments": None,
            },
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "ai_generated": False,
            "provider": None,
            "model": None,
        }

    system_instruction = (
        "You explain a computer's security status to someone with NO technical knowledge. "
        "Write like you're explaining to a family member. Use simple everyday words only. "
        "\n\nREPLACE JARGON WITH PLAIN ENGLISH:"
        "\n- 'vulnerability' → 'security problem' or 'weakness'"
        "\n- 'confirmed vulnerabilities' → 'known security problems that need fixing'"
        "\n- 'unverified candidates' or 'needs review' → 'items we should double-check'"
        "\n- 'safe packages' → 'software that looks safe'"
        "\n- 'wildcard-bound' or 'listening on all interfaces' → 'accepting connections from anywhere'"
        "\n- 'network exposure' → 'service that might be accessible from outside'"
        "\n- 'endpoints' → 'services' or 'programs running'"
        "\n- 'severity critical/high' → 'serious' or 'important'"
        "\n- 'assessments unknown' → 'items we couldn't fully check'"
        "\n\nRULES:"
        "\n- Use only the supplied facts. Never invent data."
        "\n- Start the summary with a clear YES/NO answer: 'Your system appears safe' or 'Your system needs attention'"
        "\n- If confirmed_vulnerabilities is 0 and safe_packages is high, emphasize the system looks good"
        "\n- Explain what each finding means in real-world terms"
        "\n- Give specific, actionable advice a non-technical person can follow"
        "\n- Never use CVE IDs, technical terms, or abbreviations"
        "\n- Do not claim the system is 100% secure"
        "\n\nReturn JSON only with exactly these keys: summary (string), "
        "top_observations (array of at most 5 strings), recommended_next_steps (array of at most 5 strings)."
    )
    last_failure = None
    for provider in providers:
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", provider.model):
            continue
        try:
            response = _provider_request(provider, snapshot, system_instruction)
            status = response.status_code
            if status in (401, 403):
                LOGGER.warning("AI briefing provider authentication failed: provider=%s status=%d", provider.name, status)
                last_failure = BriefingError("not_configured", "A configured AI provider rejected its credentials or access.")
                continue
            if status == 429 or 500 <= status <= 599:
                LOGGER.warning("AI briefing provider failed: provider=%s type=http status=%d provider_code=%s", provider.name, status, _safe_provider_error_code(response) or "unavailable")
                public_message = (
                    "Gemini is temporarily unavailable. The dashboard is still available."
                    if provider.name == "gemini" and len(providers) == 1 and status >= 500
                    else "AI providers are temporarily unavailable. The dashboard is still available."
                )
                last_failure = BriefingError("quota" if status == 429 else "unavailable", public_message)
                continue
            if status < 200 or status >= 300:
                LOGGER.warning("AI briefing provider rejected request: provider=%s type=http status=%d", provider.name, status)
                last_failure = BriefingError("api_error", "AI could not generate a briefing for this request.")
                continue
            try:
                payload = response.json()
            except (ValueError, json.JSONDecodeError):
                payload = None
            text = _response_text(provider, payload)
            if text is None:
                raise BriefingError("invalid_response", "The AI provider returned an unreadable briefing. Please try again.")
            model = _returned_model(provider, payload)
            if model is None:
                LOGGER.warning("AI briefing provider returned a disallowed model: provider=%s", provider.name)
                last_failure = BriefingError("invalid_response", "OpenRouter did not return a verified free model. Please try again.")
                continue
            briefing = _validate_model_output(text)
            briefing["_provider"] = provider.name
            briefing["_model"] = model
            break
        except requests.Timeout as error:
            _log_transport_failure(error)
            diagnostic = {requests.ConnectTimeout: "connect_timeout", requests.ReadTimeout: "read_timeout"}.get(type(error), "timeout_unknown_phase")
            last_failure = BriefingError("timeout", "AI providers took too long to respond. Try generating the briefing again.", diagnostic=diagnostic)
        except requests.RequestException as error:
            _log_transport_failure(error)
            last_failure = BriefingError("unavailable", "AI providers are temporarily unreachable. The dashboard is still available.")
        except BriefingError as error:
            LOGGER.warning("AI briefing provider returned invalid output: provider=%s", provider.name)
            last_failure = error
    else:
        raise last_failure or BriefingError("not_configured", "AI briefing is unavailable because no valid provider is configured.")

    # Keep authoritative classifications outside model-generated text.
    briefing["data_status"] = snapshot["data_status"]
    briefing["engine_classifications"] = snapshot.get(
        "vulnerability_assessments",
        {
            "confirmed_vulnerabilities": None,
            "unverified_candidates": None,
            "unknown_assessments": None,
        },
    )
    briefing["generated_at"] = datetime.now(timezone.utc).isoformat()
    briefing["ai_generated"] = True
    briefing["provider"] = briefing.pop("_provider")
    briefing["model"] = briefing.pop("_model")
    return briefing
