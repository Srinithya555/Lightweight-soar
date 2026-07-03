"""
Evaluates a playbook's trigger conditions against an alert dict.

Trigger format:
    trigger:
      all:                    # ALL of these conditions must be true
        - field: severity
          op: in
          value: [CRITICAL, HIGH]
        - field: source
          op: equals
          value: aws-cspm
      any:                    # optionally, ANY of these must also be true
        - field: rule_id
          op: equals
          value: IAM-003

A trigger can have "all", "any", or both (in which case both must pass —
i.e. they're AND-ed together at the top level). This mirrors a common
real SOAR trigger pattern (Splunk SOAR, Tines, etc. all support
all/any-style condition grouping) without inventing a bespoke DSL.

Supported operators: equals, not_equals, in, not_in, contains, gt, lt, exists
"""


def get_field(alert: dict, field_path: str):
    """Supports dotted paths like 'event.resource_id' for nested alert data."""
    value = alert
    for part in field_path.split("."):
        if isinstance(value, dict):
            value = value.get(part)
        else:
            return None
    return value


def _evaluate_single_condition(alert: dict, condition: dict) -> bool:
    field_path = condition["field"]
    op = condition["op"]
    expected = condition.get("value")
    actual = get_field(alert, field_path)

    if op == "exists":
        return actual is not None
    if op == "equals":
        return actual == expected
    if op == "not_equals":
        return actual != expected
    if op == "in":
        return actual in expected
    if op == "not_in":
        return actual not in expected
    if op == "contains":
        return actual is not None and expected in actual
    if op == "gt":
        return actual is not None and actual > expected
    if op == "lt":
        return actual is not None and actual < expected

    raise ValueError(f"Unknown condition operator: '{op}'")


def matches_trigger(alert: dict, trigger: dict) -> bool:
    all_conditions = trigger.get("all", [])
    any_conditions = trigger.get("any", [])

    if not all_conditions and not any_conditions:
        return False  # an empty trigger matches nothing — must be explicit

    all_pass = all(_evaluate_single_condition(alert, c) for c in all_conditions) if all_conditions else True
    any_pass = any(_evaluate_single_condition(alert, c) for c in any_conditions) if any_conditions else True

    return all_pass and any_pass
