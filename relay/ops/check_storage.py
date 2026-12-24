"""Read-only placement and privacy preflight for the Fly Tigris replica."""

import os
import re
import sys


def verify_bucket(client, anonymous, bucket, *, reviewed_sharing=False):
    from botocore.exceptions import ClientError

    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket):
        raise ValueError("Invalid bucket")
    # The global default, a nearby endpoint, and the Fly machine region
    # cannot establish where the replica objects are stored.
    location = client.get_bucket_location(Bucket=bucket)
    if location.get("LocationConstraint") != "usa":
        raise ValueError("US multi-region storage required")
    if client.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"].get("IsPublic") is not False:
        raise ValueError("Bucket policy is not private")
    try:
        acl = client.get_bucket_acl(Bucket=bucket)
    except ClientError as exc:
        # Object-only credentials must never receive administrative access.
        if not reviewed_sharing or exc.response["Error"]["Code"] != "AccessDenied":
            raise
    else:
        check_grants(acl)
    try:
        anonymous.list_objects_v2(Bucket=bucket, MaxKeys=1)
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403:
            return
        raise
    raise ValueError("Anonymous access allowed")


def check_grants(acl):
    owner = acl["Owner"]["ID"]
    if not owner or not acl["Grants"]:
        raise ValueError("Missing owner")
    for grant in acl["Grants"]:
        who = grant["Grantee"]
        if who["Type"] == "CanonicalUser" and who.get("ID") == owner:
            continue
        if who["Type"] == "Group" and who.get("URI") == "https://groups.tigris.dev/org/admins":
            continue
        raise ValueError("Unexpected grantee")


def main():
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config

    def client(unsigned=False):
        return boto3.client(
            "s3", endpoint_url="https://fly.storage.tigris.dev", region_name="auto",
            aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
            config=Config(signature_version=UNSIGNED if unsigned else "s3v4",
                          s3={"addressing_style": "path"}, connect_timeout=8,
                          read_timeout=15, retries={"max_attempts": 2}),
        )
    if sys.argv[1:] not in ([], ["--reviewed-sharing"]):
        sys.exit("Expected no arguments or --reviewed-sharing")
    verify_bucket(client(), client(True), os.environ["BUCKET_NAME"],
                  reviewed_sharing=sys.argv[1:] == ["--reviewed-sharing"])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Storage preflight failed. Stop before staging credentials or writing data.")
    print("US multi-region location and private access checks passed.")
