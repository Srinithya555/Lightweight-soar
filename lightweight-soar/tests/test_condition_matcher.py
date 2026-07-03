import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from soar.condition_matcher import matches_trigger, get_field


class TestGetField:
    def test_simple_field(self):
        assert get_field({"a": 1}, "a") == 1

    def test_nested_field(self):
        assert get_field({"a": {"b": 2}}, "a.b") == 2

    def test_missing_field_returns_none(self):
        assert get_field({"a": 1}, "b") is None

    def test_missing_nested_field_returns_none(self):
        assert get_field({"a": {}}, "a.b") is None


class TestOperators:
    def test_equals(self):
        assert matches_trigger({"x": "a"}, {"all": [{"field": "x", "op": "equals", "value": "a"}]}) is True
        assert matches_trigger({"x": "a"}, {"all": [{"field": "x", "op": "equals", "value": "b"}]}) is False

    def test_not_equals(self):
        assert matches_trigger({"x": "a"}, {"all": [{"field": "x", "op": "not_equals", "value": "b"}]}) is True

    def test_in(self):
        assert matches_trigger({"x": "a"}, {"all": [{"field": "x", "op": "in", "value": ["a", "b"]}]}) is True
        assert matches_trigger({"x": "c"}, {"all": [{"field": "x", "op": "in", "value": ["a", "b"]}]}) is False

    def test_not_in(self):
        assert matches_trigger({"x": "c"}, {"all": [{"field": "x", "op": "not_in", "value": ["a", "b"]}]}) is True

    def test_contains(self):
        assert matches_trigger({"x": "hello world"}, {"all": [{"field": "x", "op": "contains", "value": "world"}]}) is True

    def test_gt_lt(self):
        assert matches_trigger({"x": 10}, {"all": [{"field": "x", "op": "gt", "value": 5}]}) is True
        assert matches_trigger({"x": 10}, {"all": [{"field": "x", "op": "lt", "value": 5}]}) is False

    def test_exists(self):
        assert matches_trigger({"x": None}, {"all": [{"field": "x", "op": "exists"}]}) is False
        assert matches_trigger({"x": "present"}, {"all": [{"field": "x", "op": "exists"}]}) is True
        assert matches_trigger({}, {"all": [{"field": "x", "op": "exists"}]}) is False


class TestTriggerCombination:
    def test_all_requires_every_condition(self):
        trigger = {"all": [
            {"field": "severity", "op": "equals", "value": "CRITICAL"},
            {"field": "source", "op": "equals", "value": "aws-cspm"},
        ]}
        assert matches_trigger({"severity": "CRITICAL", "source": "aws-cspm"}, trigger) is True
        assert matches_trigger({"severity": "CRITICAL", "source": "other"}, trigger) is False

    def test_any_requires_one_condition(self):
        trigger = {"any": [
            {"field": "rule_id", "op": "equals", "value": "A"},
            {"field": "rule_id", "op": "equals", "value": "B"},
        ]}
        assert matches_trigger({"rule_id": "B"}, trigger) is True
        assert matches_trigger({"rule_id": "C"}, trigger) is False

    def test_all_and_any_combined_are_and_ed_together(self):
        trigger = {
            "all": [{"field": "severity", "op": "equals", "value": "CRITICAL"}],
            "any": [{"field": "rule_id", "op": "equals", "value": "A"}, {"field": "rule_id", "op": "equals", "value": "B"}],
        }
        assert matches_trigger({"severity": "CRITICAL", "rule_id": "A"}, trigger) is True
        assert matches_trigger({"severity": "LOW", "rule_id": "A"}, trigger) is False  # all fails

    def test_empty_trigger_matches_nothing(self):
        assert matches_trigger({"anything": "value"}, {}) is False

    def test_unknown_operator_raises(self):
        try:
            matches_trigger({"x": 1}, {"all": [{"field": "x", "op": "bogus_op", "value": 1}]})
            assert False, "expected ValueError"
        except ValueError:
            pass
