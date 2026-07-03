"""
Mock implementations of every action type — these are what run by
DEFAULT. A SOAR tool that can disable credentials or isolate hosts is
inherently dangerous if misconfigured; defaulting to dry-run and
requiring an explicit opt-in for live execution (see playbook_engine.py's
`live=False` default) is the single most important safety decision in
this project.

Each mock function has the exact same signature as its real counterpart
in aws_actions.py / notification_actions.py, so swapping dry-run for live
execution is a matter of changing which registry is used — not rewriting
playbook logic.
"""
import logging

logger = logging.getLogger("soar.mock_actions")


def mock_disable_iam_key(access_key_id: str, username: str = "") -> str:
    logger.info(f"[DRY RUN] Would disable IAM access key {access_key_id} (user: {username})")
    return f"[DRY RUN] Would call iam.update_access_key(AccessKeyId='{access_key_id}', Status='Inactive')"


def mock_isolate_ec2_instance(instance_id: str) -> str:
    logger.info(f"[DRY RUN] Would isolate EC2 instance {instance_id} (replace SGs with an isolation SG)")
    return f"[DRY RUN] Would call ec2.modify_instance_attribute(InstanceId='{instance_id}', Groups=[ISOLATION_SG])"


def mock_revoke_rbac_session(user_id: str) -> str:
    logger.info(f"[DRY RUN] Would revoke active sessions/tokens for user {user_id}")
    return f"[DRY RUN] Would call auth_service.revoke_all_tokens(user_id='{user_id}')"


def mock_notify_slack(message: str) -> str:
    logger.info(f"[DRY RUN] Would send Slack notification: {message}")
    return f"[DRY RUN] Would POST to Slack webhook: {message}"


def mock_create_ticket(title: str, description: str = "") -> str:
    logger.info(f"[DRY RUN] Would create ticket: {title}")
    return f"[DRY RUN] Would create ticket titled '{title}'"


MOCK_ACTION_REGISTRY = {
    "disable_iam_key": mock_disable_iam_key,
    "isolate_ec2_instance": mock_isolate_ec2_instance,
    "revoke_rbac_session": mock_revoke_rbac_session,
    "notify_slack": mock_notify_slack,
    "create_ticket": mock_create_ticket,
}
