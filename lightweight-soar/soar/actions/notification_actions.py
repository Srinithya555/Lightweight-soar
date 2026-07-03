"""
LIVE notification actions. Needs real webhook URLs/API credentials
supplied via environment variables — never hardcode them (see the
hardcoded-secret rules from earlier projects in this portfolio; this
project holds itself to the same standard).

⚠️ UNVERIFIED against a real Slack webhook or ticketing API — written
against documented API shapes, not executed (no network access in the
build environment).
"""
import os
import requests


def notify_slack(message: str) -> str:
    webhook_url = os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook_url:
        raise RuntimeError("SLACK_WEBHOOK_URL environment variable not set")
    resp = requests.post(webhook_url, json={"text": message}, timeout=5)
    resp.raise_for_status()
    return f"Sent Slack notification: {message}"


def create_ticket(title: str, description: str = "") -> str:
    """
    Placeholder for a real ticketing system integration (Jira, ServiceNow,
    etc.) — the specific API shape depends entirely on which system you
    use, so this is left as a documented extension point rather than a
    fake implementation.
    """
    raise NotImplementedError(
        "Wire this up to your actual ticketing system's API "
        "(Jira: POST /rest/api/2/issue, ServiceNow: POST /api/now/table/incident, etc.)"
    )


LIVE_NOTIFICATION_REGISTRY = {
    "notify_slack": notify_slack,
    "create_ticket": create_ticket,
}
