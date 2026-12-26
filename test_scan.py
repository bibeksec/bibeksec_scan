import json
from pathlib import Path

import pytest

from bibeksec_scan.cli import main
from bibeksec_scan.core.engine import scan

ROOT = Path(__file__).parent.parent / "examples"


def ids(tmp_path, source):
    (tmp_path / "t.tf").write_text(source)
    findings, errors, _ = scan(str(tmp_path))
    assert not errors
    return [f.rule_id for f in findings]


def test_vulnerable_example_triggers_every_rule():
    findings, errors, _ = scan(str(ROOT / "vulnerable"))
    assert not errors
    assert sorted(f.rule_id for f in findings) == ["BS001", "BS002", "BS003", "BS004", "BS005", "BS006"]
    assert all(f.line > 1 for f in findings)


def test_secure_example_is_clean():
    assert scan(str(ROOT / "secure"))[:2] == ([], [])


@pytest.mark.parametrize("source, expected", [
    ('resource "aws_security_group_rule" "a" {\n type="ingress"\n protocol="-1"\n from_port=0\n to_port=0\n ipv6_cidr_blocks=["::/0"]\n}\n', ["BS002", "BS006"]),
    ('resource "aws_vpc_security_group_ingress_rule" "a" {\n ip_protocol="tcp"\n from_port=0\n to_port=1024\n cidr_ipv4="0.0.0.0/0"\n}\n', ["BS002"]),
    ('resource "aws_security_group_rule" "a" {\n type="egress"\n protocol="-1"\n cidr_blocks=["0.0.0.0/0"]\n}\n', []),
    ('data "aws_iam_policy_document" "a" {\n statement {\n  actions=["s3:*"]\n  resources=["*"]\n }\n}\n', ["BS003"]),
    ('resource "aws_iam_role_policy" "a" {\n policy = <<EOF\n{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}\nEOF\n}\n', ["BS003"]),
    ('resource "aws_iam_policy" "a" {\n policy = file("p.json")\n}\n', ["BS003"]),
    ('resource "aws_s3_bucket_public_access_block" "a" {\n block_public_acls=true\n}\n', ["BS001"] * 3),
    ('resource "aws_ebs_volume" "a" {\n encrypted = var.e\n}\n', ["BS004"]),
])
def test_variants(tmp_path, source, expected):
    assert ids(tmp_path, source) == expected


@pytest.mark.parametrize("fmt", ["json", "sarif"])
def test_machine_reports_are_valid_json(capsys, fmt):
    assert main([str(ROOT / "vulnerable"), "-f", fmt]) == 1
    json.loads(capsys.readouterr().out)


def test_exit_codes(tmp_path):
    assert main([str(ROOT / "secure")]) == 0
    assert main([str(ROOT / "vulnerable"), "--fail-on", "never"]) == 0
    assert main([str(tmp_path)]) == 2
    (tmp_path / "bad.tf").write_text('resource "x" {{{')
    assert main([str(tmp_path)]) == 2
