import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from soar.playbook_engine import load_all_playbooks, run_playbooks, execute_action, _render_params
from soar.models import ExecutionStatus
from soar.actions.mock_actions import MOCK_ACTION_REGISTRY

FIXTURES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "sample_alerts.json")


def load_alerts():
    with open(FIXTURES_PATH) as f:
        return json.load(f)


class TestPlaybookLoading:
    def test_loads_all_three_playbooks(self):
        playbooks = load_all_playbooks()
        assert len(playbooks) == 3

    def test_each_playbook_has_required_fields(self):
        for p in load_all_playbooks():
            assert "name" in p
            assert "trigger" in p
            assert "actions" in p


class TestTemplateRendering:
    def test_renders_simple_field(self):
        rendered = _render_params({"key": "{{ alert.resource_id }}"}, {"resource_id": "i-123"})
        assert rendered["key"] == "i-123"

    def test_renders_multiple_placeholders_in_one_string(self):
        rendered = _render_params(
            {"msg": "Key {{ alert.resource_id }} for {{ alert.username }}"},
            {"resource_id": "AKIA1", "username": "bob"},
        )
        assert rendered["msg"] == "Key AKIA1 for bob"

    def test_missing_field_renders_as_empty_string(self):
        rendered = _render_params({"key": "{{ alert.missing_field }}"}, {})
        assert rendered["key"] == ""

    def test_non_string_params_pass_through_unchanged(self):
        rendered = _render_params({"count": 5, "flag": True}, {})
        assert rendered == {"count": 5, "flag": True}


class TestActionExecution:
    def test_known_action_executes_successfully(self):
        result = execute_action("notify_slack", {"message": "test"}, MOCK_ACTION_REGISTRY)
        assert result.status == ExecutionStatus.SUCCESS
        assert "test" in result.detail

    def test_unknown_action_is_skipped_not_crashed(self):
        result = execute_action("nonexistent_action", {}, MOCK_ACTION_REGISTRY)
        assert result.status == ExecutionStatus.SKIPPED

    def test_action_raising_exception_is_marked_failed_not_propagated(self):
        def broken_action(**kwargs):
            raise RuntimeError("simulated failure")
        result = execute_action("broken", {}, {"broken": broken_action})
        assert result.status == ExecutionStatus.FAILED
        assert "simulated failure" in result.detail


class TestEndToEndPlaybookExecution:
    def test_iam_compromised_key_alert_triggers_correct_playbook_only(self):
        playbooks = load_all_playbooks()
        alerts = load_alerts()
        iam_alert = next(a for a in alerts if a.get("rule_id") == "IAM-COMPROMISED-KEY")
        results = run_playbooks(playbooks, iam_alert)
        assert len(results) == 1
        assert results[0].playbook_name == "Disable compromised IAM access key"

    def test_c2_beacon_alert_triggers_correct_playbook_only(self):
        playbooks = load_all_playbooks()
        alerts = load_alerts()
        c2_alert = next(a for a in alerts if a.get("category") == "c2_beacon")
        results = run_playbooks(playbooks, c2_alert)
        assert len(results) == 1
        assert results[0].playbook_name == "Isolate host showing C2 beacon behavior"

    def test_generic_critical_alert_falls_to_catchall_only(self):
        """
        Regression test for a real design issue caught during development:
        a generic CRITICAL alert must trigger ONLY the catch-all playbook,
        not also accidentally match a specific one, and specific alerts
        must NOT also trigger the catch-all (which would double-notify).
        """
        playbooks = load_all_playbooks()
        alerts = load_alerts()
        generic_alert = next(a for a in alerts if a.get("rule_id") == "IAM-001")
        results = run_playbooks(playbooks, generic_alert)
        assert len(results) == 1
        assert results[0].playbook_name == "Escalate critical finding without automated containment"

    def test_low_severity_alert_matches_no_playbook(self):
        playbooks = load_all_playbooks()
        alerts = load_alerts()
        low_alert = next(a for a in alerts if a["severity"] == "LOW")
        results = run_playbooks(playbooks, low_alert)
        assert results == []

    def test_no_alert_triggers_more_than_one_playbook(self):
        """
        Broader version of the regression test above: across ALL sample
        alerts, no single alert should match more than one playbook —
        confirms the exclusion conditions in the catch-all playbook work
        correctly as a set, not just for one hand-picked case.
        """
        playbooks = load_all_playbooks()
        for alert in load_alerts():
            results = run_playbooks(playbooks, alert)
            assert len(results) <= 1, f"Alert matched {len(results)} playbooks: {alert}"

    def test_dry_run_true_by_default_marks_actions_as_dry_run(self):
        playbooks = load_all_playbooks()
        alerts = load_alerts()
        iam_alert = next(a for a in alerts if a.get("rule_id") == "IAM-COMPROMISED-KEY")
        results = run_playbooks(playbooks, iam_alert)  # dry_run defaults to True
        for action_result in results[0].action_results:
            assert action_result.status == ExecutionStatus.DRY_RUN

    def test_all_action_results_succeed_in_dry_run_mode(self):
        playbooks = load_all_playbooks()
        for alert in load_alerts():
            for result in run_playbooks(playbooks, alert):
                assert result.all_succeeded is True
