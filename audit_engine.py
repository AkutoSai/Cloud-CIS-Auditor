"""Read-only cloud evidence collectors and CIS result evaluator."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable


def _json(value: Any) -> str:
    return json.dumps(value, default=str, indent=2)[:12000]


def _result(control: dict, value: str, status: str, raw: Any) -> dict:
    return {
        "Control ID": control["control_id"],
        "Control name": control["control_name"],
        "Expected value": control["expected_value"],
        "Value found from console": value,
        "Pass/Fail": status,
        "Raw output": _json(raw),
        "Benchmark": control["benchmark"],
        "Source PDF": control["source_pdf"],
        "Assessment": control["assessment"],
    }


def _not_assessed(control: dict, evidence: dict, note: str | None = None) -> dict:
    reason = note or (
        "CIS classifies this as Manual; review the audit procedure in the source PDF."
        if control["assessment"] == "Manual"
        else "No safe automated evaluator is implemented for this recommendation yet."
    )
    return _result(control, reason, "NOT ASSESSED", {"reason": reason, "evidence": evidence})


def _aws_evidence(creds: dict) -> tuple[dict, str]:
    import boto3

    session = boto3.Session(
        aws_access_key_id=creds["access_key"],
        aws_secret_access_key=creds["secret_key"],
        aws_session_token=creds.get("session_token") or None,
        region_name=creds["region"],
    )
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    iam = session.client("iam")
    ec2 = session.client("ec2")
    s3 = session.client("s3")
    rds = session.client("rds")
    cloudtrail = session.client("cloudtrail")
    evidence: dict[str, Any] = {"identity": identity}
    calls: dict[str, Callable[[], Any]] = {
        "account_summary": iam.get_account_summary,
        "credential_report": lambda: iam.get_credential_report().get("Content", b"").decode(),
        "password_policy": iam.get_account_password_policy,
        "buckets": s3.list_buckets,
        "security_groups": lambda: ec2.describe_security_groups()["SecurityGroups"],
        "ebs_default_encryption": ec2.get_ebs_encryption_by_default,
        "db_instances": lambda: rds.describe_db_instances()["DBInstances"],
        "trails": cloudtrail.describe_trails,
    }
    for name, fn in calls.items():
        try:
            evidence[name] = fn()
        except Exception as exc:
            evidence[name] = {"unavailable": str(exc)}
    bucket_details = []
    for bucket in evidence.get("buckets", {}).get("Buckets", []):
        name = bucket["Name"]
        item: dict[str, Any] = {"Name": name}
        for label, call in {
            "public_access_block": lambda: s3.get_public_access_block(Bucket=name),
            "encryption": lambda: s3.get_bucket_encryption(Bucket=name),
        }.items():
            try:
                item[label] = call()
            except Exception as exc:
                item[label] = {"unavailable": str(exc)}
        bucket_details.append(item)
    evidence["bucket_details"] = bucket_details
    return evidence, identity.get("Arn", "AWS identity verified")


def _gcp_evidence(creds: dict) -> tuple[dict, str]:
    import json as json_module
    from google.auth.transport.requests import AuthorizedSession
    from google.oauth2 import service_account

    info = json_module.loads(creds["service_account_json"])
    credentials = service_account.Credentials.from_service_account_info(
        info, scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    session = AuthorizedSession(credentials)
    project = creds["project_id"]
    project_response = session.get(f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}")
    project_response.raise_for_status()
    assets_response = session.post(
        f"https://cloudasset.googleapis.com/v1/projects/{project}:searchAllResources",
        json={"pageSize": 500},
    )
    evidence: dict[str, Any] = {"project": project_response.json()}
    if assets_response.ok:
        evidence["assets"] = assets_response.json().get("results", [])
    else:
        evidence["assets"] = {"unavailable": assets_response.text[:1000]}
    return evidence, project


def _azure_evidence(creds: dict) -> tuple[dict, str]:
    from azure.identity import ClientSecretCredential
    from azure.mgmt.resource import ResourceManagementClient
    from azure.mgmt.subscription import SubscriptionClient

    credential = ClientSecretCredential(creds["tenant_id"], creds["client_id"], creds["client_secret"])
    subscription = creds["subscription_id"]
    sub_client = SubscriptionClient(credential)
    resource_client = ResourceManagementClient(credential, subscription)
    evidence = {
        "subscription": sub_client.subscriptions.get(subscription).as_dict(),
        "resources": [resource.as_dict() for resource in resource_client.resources.list()],
    }
    return evidence, subscription


def _do_evidence(creds: dict) -> tuple[dict, str]:
    import requests

    headers = {"Authorization": f"Bearer {creds['token']}"}
    evidence: dict[str, Any] = {}
    for name, path in {"account": "/account", "droplets": "/droplets", "firewalls": "/firewalls", "projects": "/projects"}.items():
        response = requests.get("https://api.digitalocean.com/v2" + path, headers=headers, timeout=30)
        response.raise_for_status()
        evidence[name] = response.json()
    return evidence, evidence["account"].get("account", {}).get("email", "DigitalOcean account")


def _all_s3_encrypted(evidence: dict) -> tuple[bool, Any]:
    details = evidence.get("bucket_details", [])
    if not details:
        return False, "No bucket evidence available"
    missing = [x["Name"] for x in details if "Rules" not in x.get("encryption", {})]
    return not missing, {"unencrypted_buckets": missing, "checked": len(details)}


def _all_s3_blocked(evidence: dict) -> tuple[bool, Any]:
    details = evidence.get("bucket_details", [])
    missing = []
    for item in details:
        config = item.get("public_access_block", {}).get("PublicAccessBlockConfiguration", {})
        if not all(config.get(key) for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            missing.append(item["Name"])
    return bool(details) and not missing, {"buckets_without_full_block": missing, "checked": len(details)}


def _public_admin_sg(evidence: dict) -> list[str]:
    exposed: list[str] = []
    for group in evidence.get("security_groups", []):
        for permission in group.get("IpPermissions", []):
            port = permission.get("FromPort")
            if port in (22, 3389) and any(r.get("CidrIp") == "0.0.0.0/0" or r.get("CidrIpv6") == "::/0" for r in permission.get("IpRanges", []) + permission.get("Ipv6Ranges", [])):
                exposed.append(group.get("GroupId", "unknown"))
    return exposed


def _evaluate_aws(control: dict, evidence: dict) -> dict:
    title = control["control_name"].lower()
    if "root' user account access key" in title:
        report = evidence.get("credential_report", "")
        found = "<root_account>" in report and "true" in report.lower()
        return _result(control, "Root access key present" if found else "No root access key found", "FAIL" if found else "PASS", {"credential_report": report})
    if "mfa is enabled for the 'root'" in title and "hardware" not in title:
        value = evidence.get("account_summary", {}).get("SummaryMap", {}).get("AccountMFAEnabled")
        return _result(control, str(bool(value)), "PASS" if value else "FAIL", {"AccountMFAEnabled": value})
    if "password policy requires minimum length" in title:
        value = evidence.get("password_policy", {}).get("PasswordPolicy", {}).get("MinimumPasswordLength")
        return _result(control, str(value), "PASS" if isinstance(value, int) and value >= 14 else "FAIL", {"MinimumPasswordLength": value})
    if "s3" in title and "block public access" in title:
        passed, raw = _all_s3_blocked(evidence)
        return _result(control, "All buckets blocked" if passed else "One or more buckets lack complete public access blocks", "PASS" if passed else "FAIL", raw)
    if ("s3" in title or "bucket" in title) and "encryption" in title:
        passed, raw = _all_s3_encrypted(evidence)
        return _result(control, "Default encryption configured" if passed else "One or more buckets have no default encryption", "PASS" if passed else "FAIL", raw)
    if "ebs default encryption" in title:
        value = evidence.get("ebs_default_encryption", {}).get("EbsEncryptionByDefault")
        return _result(control, str(bool(value)), "PASS" if value else "FAIL", {"EbsEncryptionByDefault": value})
    if "security groups allow ingress" in title and ("remote server administration" in title or "22" in title or "3389" in title):
        exposed = _public_admin_sg(evidence)
        return _result(control, "No public SSH/RDP rules" if not exposed else ", ".join(exposed), "PASS" if not exposed else "FAIL", {"exposed_security_groups": exposed})
    if "cloudtrail" in title and "enabled" in title:
        trails = evidence.get("trails", {}).get("trailList", [])
        enabled = [trail.get("Name") for trail in trails if trail.get("IsMultiRegionTrail")]
        return _result(control, ", ".join(enabled) or "No multi-region trail found", "PASS" if enabled else "FAIL", {"trails": trails})
    return _not_assessed(control, evidence)


def run_audit(platform: str, credentials: dict, controls: list[dict]) -> tuple[list[dict], str]:
    collectors = {"AWS": _aws_evidence, "GCP": _gcp_evidence, "Azure": _azure_evidence, "DigitalOcean": _do_evidence}
    evidence, identity = collectors[platform](credentials)
    if platform == "AWS":
        results = [_evaluate_aws(control, evidence) for control in controls]
    else:
        results = [_not_assessed(control, evidence) for control in controls]
    return results, f"{platform} connection verified as {identity} at {datetime.now(timezone.utc).isoformat()}"
