"""
Run: python scripts/run_soar_demo.py
Runs all playbooks against the sample alerts in dry-run mode (the only
mode this demo script supports — see README for how live execution
requires an explicit, separate opt-in and real AWS/Slack credentials).
"""
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from soar.playbook_engine import load_all_playbooks, run_playbooks

FIXTURES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "sample_alerts.json")


def main():
    playbooks = load_all_playbooks()
    print(f"Loaded {len(playbooks)} playbooks: {[p['name'] for p in playbooks]}\n")

    with open(FIXTURES_PATH) as f:
        alerts = json.load(f)

    for alert in alerts:
        print(f"### Alert: {alert['title']} (severity={alert['severity']}) ###")
        results = run_playbooks(playbooks, alert)  # dry_run=True by default
        if not results:
            print("  No playbook matched.\n")
            continue
        for r in results:
            print(f"  Playbook matched: {r.playbook_name}")
            for ar in r.action_results:
                print(f"    [{ar.status.value}] {ar.action_type}: {ar.detail}")
        print()


if __name__ == "__main__":
    main()
