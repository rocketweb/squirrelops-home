"""Local fixtures only. Run with the same dependencies as object-drill.py."""
import runpy
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import Mock

from botocore.exceptions import ClientError

verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ops/check_storage.py"))["verify_bucket"]


class StorageTests(TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.get_bucket_location.return_value = {"LocationConstraint": "usa"}
        self.client.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
        self.client.get_bucket_acl.return_value = {
            "Owner": {"ID": "fixture"},
            "Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "fixture"}}],
        }
        self.public = Mock()
        self.public.list_objects_v2.side_effect = ClientError(
            {"ResponseMetadata": {"HTTPStatusCode": 403}}, "ListObjectsV2"
        )

    def check(self):
        verify(self.client, self.public, "fixture-only")

    def test_private_us(self):
        self.check()

    def test_bucket_only_grant_requires_reviewed_sharing(self):
        self.client.get_bucket_acl.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied"}}, "GetBucketAcl"
        )
        with self.assertRaises(ClientError):
            self.check()
        verify(self.client, self.public, "fixture-only", reviewed_sharing=True)
        self.client.get_bucket_acl.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            verify(self.client, self.public, "fixture-only", reviewed_sharing=True)

    def test_other_or_unknown_location(self):
        for region in ("global", "eur", None, "auto"):
            self.client.get_bucket_location.return_value = {"LocationConstraint": region}
            with self.assertRaises(ValueError):
                self.check()
        self.public.list_objects_v2.assert_not_called()

    def test_other_grantee(self):
        self.client.get_bucket_acl.return_value["Grants"][0]["Grantee"]["ID"] = "other"
        with self.assertRaises(ValueError):
            self.check()

    def test_public_policy(self):
        self.client.get_bucket_policy_status.return_value["PolicyStatus"]["IsPublic"] = True
        with self.assertRaises(ValueError):
            self.check()

    def test_anonymous_or_unverified(self):
        self.public.list_objects_v2.side_effect = None
        with self.assertRaises(ValueError):
            self.check()
        self.public.list_objects_v2.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.check()


if __name__ == "__main__":
    main()
