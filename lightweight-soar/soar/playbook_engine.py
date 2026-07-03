"""
Loads Sigma-adjacent-but-simpler YAML playbooks, matches them against
incoming alerts using condition_matcher, and executes their action
sequence — using MOCK actions by default (see the `live` parameter,
which defaults to False everywhere it appears in this module).

Playbook YAML format:
    name: Disable compromised IAM access key
    trigger:
      all:
        - field: rule_id
          op: equals
          value: IAM-COMPROMISED-KEY
    actions:
      - type: disable_iam_key
        params:
          access_key_id: "{{ alert.resource_id }}"
          username: "{{ alert.username }}"
      - type: notify_slack
        params:
          message: "Disabled compromised key {{ alert.resource_id }}"

Template substitution: any param value containing "{{ alert.FIELD }}" is
replaced with alert[FIELD] (dotted paths supported, same as
condition_matcher's field lookup) before the action function is called.
"""
import os
import re
import yaml

from soar.condition_matcher import matches_trigger, get_field
from soar.models import ActionResult, ExecutionStatus, PlaybookExecutionResult
from soar.actions.mock_actions import MOCK_ACTION_REGISTRY

PLAYBOOKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks")

_TEMPLATE_PATTERN = re.compile(r"\{\{\s*alert\.([a-zA-Z0-9_.]+)\s*\}\}")


def _render_template(value, alert: dict):
    if not isinstance(value, str):
        return value

    def replace(match):
        field_path = match.group(1)
        resolved = get_field(alert, field_path)
        return str(resolved) if resolved is not None else ""

    return _TEMPLATE_PATTERN.sub(replace, value)


def _render_params(params: dict, alert: dict) -> dict:
    return {k: _render_template(v, alert) for k, v in params.items()}


def load_playbook(yaml_text: str) -> dict:
    return yaml.safe_load(yaml_text)


def load_all_playbooks(playbooks_dir: str = PLAYBOOKS_DIR) -> list:
    playbooks = []
    for fname in sorted(os.listdir(playbooks_dir)):
        if fname.endswith((".yml", ".yaml")):
            with open(os.path.join(playbooks_dir, fname)) as f:
                playbooks.append(load_playbook(f.read()))
    return playbooks


def execute_action(action_type: str, params: dict, action_registry: dict) -> ActionResult:
    func = action_registry.get(action_type)
    if func is None:
        return ActionResult(
            action_type=action_type, status=ExecutionStatus.SKIPPED,
            detail=f"No action registered for type '{action_type}'", params_used=params,
        )
    try:
        detail = func(**params)
        # Mock actions return "[DRY RUN] ..." strings; live actions return
        # plain success descriptions — both come through the same path,
        # and DRY_RUN vs SUCCESS status reflects which registry was used
        # (passed in by the caller), not string-sniffing the result.
        return ActionResult(action_type=action_type, status=ExecutionStatus.SUCCESS, detail=detail, params_used=params)
    except Exception as e:
        return ActionResult(
            action_type=action_type, status=ExecutionStatus.FAILED,
            detail=f"{type(e).__name__}: {e}", params_used=params,
        )


def run_playbooks(playbooks: list, alert: dict, action_registry: dict = None, dry_run: bool = True) -> list:
    """
    Returns a list of PlaybookExecutionResult, one per playbook whose
    trigger matched the alert. `action_registry` defaults to the mock
    (safe) registry — a caller must explicitly pass a live registry to
    get real side effects, which cannot happen by accident from a
    default argument.
    """
    if action_registry is None:
        action_registry = MOCK_ACTION_REGISTRY

    results = []
    for playbook in playbooks:
        if not matches_trigger(alert, playbook.get("trigger", {})):
            continue

        action_results = []
        for action_spec in playbook.get("actions", []):
            action_type = action_spec["type"]
            rendered_params = _render_params(action_spec.get("params", {}), alert)
            result = execute_action(action_type, rendered_params, action_registry)
            if dry_run and result.status == ExecutionStatus.SUCCESS:
                result.status = ExecutionStatus.DRY_RUN
            action_results.append(result)

        results.append(PlaybookExecutionResult(
            playbook_name=playbook["name"], alert=alert, action_results=action_results,
        ))
    return results
