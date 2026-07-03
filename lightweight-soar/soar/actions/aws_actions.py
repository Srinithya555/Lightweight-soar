"""
LIVE containment actions that make real, destructive AWS API calls.

⚠️ UNVERIFIED: written against the documented boto3 API but never
executed against real AWS (no network access in the build environment,
same limitation as aws-cspm-scanner/cspm/collectors.py). Test against a
disposable sandbox AWS account before wiring this into anything that
touches production credentials.

Same function signatures as soar/actions/mock_actions.py by design — the
playbook engine can swap between MOCK_ACTION_REGISTRY and
LIVE_ACTION_REGISTRY without any change to playbook YAML or engine logic.
"""
import boto3


def disable_iam_key(access_key_id: str, username: str = "") -> str:
    iam = boto3.client("iam")
    iam.update_access_key(UserName=username, AccessKeyId=access_key_id, Status="Inactive")
    return f"Disabled IAM access key {access_key_id} for user {username}"


def isolate_ec2_instance(instance_id: str, isolation_security_group_id: str = "") -> str:
    """
    Replaces an instance's security groups with a single isolation SG
    (one with no inbound/outbound rules — or only a rule allowing IR
    tooling to reach it) rather than terminating or stopping the
    instance, so the compromised instance remains available for forensic
    investigation while being cut off from the network.
    """
    if not isolation_security_group_id:
        raise ValueError(
            "isolation_security_group_id is required — create a dedicated "
            "isolation SG in your VPC with no rules (or IR-tooling-only "
            "rules) before using this action, and pass its ID here."
        )
    ec2 = boto3.client("ec2")
    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[isolation_security_group_id])
    return f"Isolated instance {instance_id} — security groups replaced with {isolation_security_group_id}"


LIVE_ACTION_REGISTRY = {
    "disable_iam_key": disable_iam_key,
    "isolate_ec2_instance": isolate_ec2_instance,
}
