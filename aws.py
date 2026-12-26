"""Read-only AWS discovery, mapped onto the same Resource model as Terraform."""
import json

from ..core.models import Resource


def s3(client, res):
    for bucket in client.list_buckets()["Buckets"]:
        try:
            block = client.get_public_access_block(Bucket=bucket["Name"])["PublicAccessBlockConfiguration"]
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code != "NoSuchPublicAccessBlockConfiguration":
                raise
            block = {}
        body = {re_key: block.get(key, False) for re_key, key in (
            ("block_public_acls", "BlockPublicAcls"), ("block_public_policy", "BlockPublicPolicy"),
            ("ignore_public_acls", "IgnorePublicAcls"),
            ("restrict_public_buckets", "RestrictPublicBuckets"))}
        res("aws_s3_bucket_public_access_block", bucket["Name"], body)


def pages(client, operation, key, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page[key]


def ec2(client, res):
    for group in pages(client, "describe_security_groups", "SecurityGroups"):
        ingress = [{
            "protocol": p["IpProtocol"], "from_port": p.get("FromPort"), "to_port": p.get("ToPort"),
            "cidr_blocks": [x["CidrIp"] for x in p.get("IpRanges", [])],
            "ipv6_cidr_blocks": [x["CidrIpv6"] for x in p.get("Ipv6Ranges", [])],
        } for p in group["IpPermissions"]]
        res("aws_security_group", group["GroupId"], {"ingress": ingress})
    for volume in pages(client, "describe_volumes", "Volumes"):
        res("aws_ebs_volume", volume["VolumeId"], {"encrypted": volume["Encrypted"]})


def rds(client, res):
    for db in pages(client, "describe_db_instances", "DBInstances"):
        res("aws_db_instance", db["DBInstanceIdentifier"], {
            "publicly_accessible": db["PubliclyAccessible"],
            "storage_encrypted": db["StorageEncrypted"]})


def iam(client, res):
    def policy(name, document):
        res("aws_iam_policy", name, {"policy": json.dumps(document)})

    paginator = client.get_paginator("get_account_authorization_details")
    for page in paginator.paginate(Filter=["User", "Role", "Group", "LocalManagedPolicy"]):
        for p in page.get("Policies", []):
            for version in p["PolicyVersionList"]:
                if version["IsDefaultVersion"]:
                    policy(p["PolicyName"], version["Document"])
        for kind in ("User", "Role", "Group"):
            for owner in page.get(f"{kind}DetailList", []):
                for p in owner.get(f"{kind}PolicyList", []):
                    policy(f"{owner[kind + 'Name']}/{p['PolicyName']}", p["PolicyDocument"])


def collect(region=None, session=None):
    """Return (resources, errors). One denied service does not stop the others."""
    if session is None:
        import boto3
        session = boto3.Session(region_name=region)
    where = f"aws:{session.region_name or 'global'}"
    resources, errors = [], []

    def res(rtype, name, body):
        resources.append(Resource(rtype, name, body, where, 0))

    for service, reader in (("s3", s3), ("ec2", ec2), ("rds", rds), ("iam", iam)):
        try:
            reader(session.client(service), res)
        except Exception as exc:
            errors.append(f"{service}: {exc}")
    return resources, errors
