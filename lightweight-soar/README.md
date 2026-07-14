# Lightweight SOAR (Security Orchestration, Automation & Response)

A YAML-playbook-driven automation engine that matches incoming security
alerts (from any source — the AWS CSPM scanner, a SIEM, an IDS) against
trigger conditions and executes a sequence of containment/notification
actions. Designed to plug into the other detection tools in this
portfolio: an alert from `aws-cspm-scanner` or `soc-siem-lab` can flow
directly into this engine's `run_playbooks()`.

## The most important design decision: safe by default

A SOAR tool that can disable IAM credentials or isolate running instances
is genuinely dangerous if it misfires. This project's central safety
decision: **every execution path defaults to dry-run with mock actions**.
`run_playbooks()` defaults to `dry_run=True` and a mock action registry —
getting real side effects requires explicitly passing a live registry
AND setting `dry_run=False`, which cannot happen by accident from a
default argument. Mock and live actions share identical function
signatures, so switching from dry-run to live is a deliberate,
one-line, reviewable change — not a config flag buried somewhere that
could be flipped by mistake.

## Repository layout

```
soar/
  condition_matcher.py    evaluates playbook trigger conditions against alerts
  playbook_engine.py        loads YAML playbooks, executes matched actions
  models.py                  ActionResult / PlaybookExecutionResult
  actions/
    mock_actions.py           SAFE, default — logs what would happen, no side effects
    aws_actions.py             LIVE — real boto3 calls (not yet run against real AWS)
    notification_actions.py    LIVE — real Slack webhook (not yet run against a real webhook)
playbooks/
  disable_compromised_iam_key.yml
  isolate_c2_host.yml
  escalate_critical_finding.yml
fixtures/
  sample_alerts.json
tests/
  test_condition_matcher.py
  test_playbook_engine.py
```

## Try it immediately — fully safe, no credentials needed

```bash
pip install -r requirements.txt
python scripts/run_soar_demo.py
```

Runs all 3 playbooks against 4 sample alerts, entirely in dry-run mode.
Output shows exactly which playbook matched each alert and what actions
*would* be taken — nothing touches any real system.

## The 3 playbooks

| Playbook | Trigger | Actions |
|---|---|---|
| Disable compromised IAM key | `rule_id == IAM-COMPROMISED-KEY`, severity CRITICAL/HIGH | Disable key → Slack → ticket |
| Isolate C2 host | `category == c2_beacon`, severity CRITICAL/HIGH | Isolate instance → Slack → ticket |
| Escalate critical (catch-all) | severity CRITICAL, excluding the two above | Slack → ticket |

The catch-all playbook uses **explicit exclusion conditions** (not
implicit ordering or "first match wins") to avoid double-firing alongside
the specific playbooks.

## Running the tests

```bash
pytest tests/ -v
```

32 tests: on the condition matcher (every operator, all/any
combination logic, nested field paths), and on the playbook engine
(template rendering, action execution including failure handling, and —
critically — a test asserting **no single alert ever matches more than
one playbook** across the entire sample set).

## Going live (real actions)

```python
from soar.playbook_engine import run_playbooks, load_all_playbooks
from soar.actions.aws_actions import LIVE_ACTION_REGISTRY

playbooks = load_all_playbooks()
results = run_playbooks(playbooks, alert, action_registry=LIVE_ACTION_REGISTRY, dry_run=False)
```

Requires real AWS credentials with `iam:UpdateAccessKey` /
`ec2:ModifyInstanceAttribute` permissions, and `SLACK_WEBHOOK_URL` set in
the environment for notifications. **Test against a disposable sandbox
account first** — these actions are genuinely destructive by design.

## Screenshots

### Full demo run — every alert matched to exactly one playbook
![SOAR demo](screenshots/soar-demo.png)
`python scripts/run_soar_demo.py` — 3 playbooks loaded, 4 sample alerts
processed. The IAM key leak and C2 beacon alerts each match their
specific playbook; the full-admin IAM policy alert (no specific playbook
exists for it) correctly falls through to the catch-all "escalate
critical" playbook; the LOW-severity alert correctly matches nothing.
Every action shows `[dry_run]` — nothing here touches a real system.

### Test suite
![pytest passing](screenshots/pytest-passing.png)
`pytest tests/ -v` — all 32 tests passing, including the condition
matcher, template rendering, action execution, and the end-to-end
playbook matching invariants.

## Testing status

- All 32 tests pass, and I ran the full demo and read every line of
  output to confirm each alert triggered exactly the right playbook with
  correctly-templated parameters — including confirming the catch-all
  playbook correctly picks up the full-admin IAM policy alert (which has
  no dedicated playbook of its own) without also firing on the two
  alerts that DO have specific playbooks.
- **A real design bug caught and fixed during development**: my first
  draft of the catch-all "escalate critical" playbook had no exclusion
  logic, so a CRITICAL alert matching a SPECIFIC playbook (like the IAM
  key one) would ALSO match the catch-all, firing two sets of
  notifications/tickets for one incident. Caught this with a broad
  regression test (`test_no_alert_triggers_more_than_one_playbook`) that
  checks the invariant across every sample alert rather than one
  hand-picked case, found the failure, and fixed it by adding explicit
  `not_equals` exclusion conditions to the catch-all's trigger. The
  regression test stays in the suite specifically to catch this class of
  bug again if more playbooks are added later.
- **Still needs a live test**: `soar/actions/aws_actions.py` and
  `notification_actions.py` (the LIVE registries) haven't been run
  against real AWS or a real Slack webhook yet. They're written against
  documented API shapes — test against a disposable sandbox account/webhook
  before relying on them for anything real.

## Limitations

- **No playbook priority/ordering system** — if you add more playbooks,
  you're responsible for keeping trigger conditions mutually exclusive
  where that matters (as the catch-all does today). A more mature version
  would add an explicit priority field and "stop on first match" semantics.
- **No retry/backoff on action failures** — a failed live action (e.g. a
  transient AWS API throttle) is recorded as FAILED and the playbook
  moves on to the next action; there's no automatic retry.
- **No persistent state** — this doesn't track "have I already responded
  to this alert" across runs; wiring it to a real alert queue would need
  idempotency keys to avoid re-triggering actions on redelivered alerts.

## License

MIT — see [LICENSE](./LICENSE).
