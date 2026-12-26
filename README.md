# bibeksec-scan

A small offline scanner that finds common AWS security mistakes in Terraform.
It needs no cloud account or credentials.
<img width="1600" height="900" alt="Untitled" src="https://github.com/user-attachments/assets/d2b4e8aa-218a-49ae-857f-877580745a27" />


## Install

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev]"
    <img width="1600" height="900" alt="Untitled" src="https://github.com/user-attachments/assets/ca49375a-e10b-437c-b30e-72b8a2e27177" />


## Use

    bibeksec-scan examples/vulnerable
    bibeksec-scan infra/ -f json -o report.json
    bibeksec-scan infra/ -f sarif -o results.sarif --fail-on high

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` scan error.

## AWS, history and dashboard

    pip install -e ".[aws,web]"
    bibeksec-scan --aws --region ap-south-1 --inventory --save scans.db
    bibeksec-scan infra/ -f html -o report.html
    bibeksec-scan --serve scans.db      # http://127.0.0.1:8000

AWS mode uses your normal AWS credentials. Grant only the actions in
`docs/aws-readonly-policy.json`. The dashboard has no login: keep it local.

BS006 (critical) detects RDP open to the internet.

## Rules

| ID | Severity | Detects |
|----|----------|---------|
| BS001 | high | Public S3 ACL or incomplete public access block |
| BS002 | critical | SSH reachable from 0.0.0.0/0 or ::/0 |
| BS003 | high | Allow of `*` or `service:*` on Resource `*` |
| BS004 | medium | Unencrypted EBS or RDS storage |
| BS005 | critical | Publicly accessible RDS instance |

## Limitations

A clean result does not mean your infrastructure is secure.

- Variables, locals, modules and `dynamic` blocks are not evaluated, so some
  problems behind them are missed.
- S3 bucket policies are not checked, and a bucket with no public access block
  is not reported.
- AWS mode covers one region per run (S3 and IAM are global). It does not
  check S3 ACLs, bucket policies or the account-level public access block.

## Test

    pytest
