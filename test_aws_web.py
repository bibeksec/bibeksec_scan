from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from bibeksec_scan.core.engine import evaluate
from bibeksec_scan.scanners.aws import collect
from bibeksec_scan.store import save
from bibeksec_scan.web import create_app


def fake_session():
    s3, ec2, rds, iam = (MagicMock() for _ in range(4))
    s3.list_buckets.return_value = {"Buckets": [{"Name": "b"}]}
    s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "BlockPublicPolicy": True,
        "IgnorePublicAcls": True, "RestrictPublicBuckets": False}}
    data = {
        "describe_security_groups": {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
        "describe_volumes": {"Volumes": [{"VolumeId": "v-1", "Encrypted": False}]},
    }
    ec2.get_paginator.side_effect = lambda op: MagicMock(paginate=lambda: [data[op]])
    rds.get_paginator.side_effect = RuntimeError("AccessDenied")
    iam.get_paginator.return_value.paginate.return_value = [{"RoleDetailList": [{
        "RoleName": "r", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}]}]
    session = MagicMock(region_name="ap-south-1")
    session.client.side_effect = {"s3": s3, "ec2": ec2, "rds": rds, "iam": iam}.get
    return session


def test_aws_findings_and_partial_failure():
    resources, errors = collect(session=fake_session())
    assert sorted(f.rule_id for f in evaluate(resources)) == ["BS001", "BS002", "BS003", "BS004"]
    assert errors == ["rds: AccessDenied"]


def test_dashboard_escapes_html_and_checks_host(tmp_path):
    db = tmp_path / "s.db"
    save(db, [], ["<script>"], 1)
    client = TestClient(create_app(db))
    assert "&lt;script&gt;" in client.get("/").text
    assert client.get("/api/scans/1").json()["files_scanned"] == 1
    assert client.get("/api/scans/9").status_code == 404
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400
