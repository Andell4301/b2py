from __future__ import annotations

import unittest

from b2py.enums import CORSRuleOperation
from b2py.models import BucketEventNotificationRule, CORSRule, ServerSideEncryptionValue


class BucketTests(unittest.TestCase):
    def test_webhook_batch_size(self) -> None:
        batch_size = 25
        target = {"targetType": "webhook", "url": "https://example.com/events", "maxEventsPerBatch": batch_size}
        request = {
            "name": "uploads",
            "eventTypes": ["b2:ObjectCreated:*"],
            "isEnabled": True,
            "objectNamePrefix": "",
            "targetConfiguration": target,
        }
        response = {**request, "isSuspended": False, "suspensionReason": ""}
        rule = BucketEventNotificationRule.from_dict(response)
        assert rule.max_events_per_batch == batch_size
        assert rule.to_dict() == response
        assert rule.to_request_dict() == request

        rule.max_events_per_batch = None
        unbatched = rule.to_request_dict()
        assert "maxEventsPerBatch" not in unbatched["targetConfiguration"]
        legacy = {**unbatched, "maxEventsPerBatch": batch_size}
        assert BucketEventNotificationRule.from_dict(legacy).to_request_dict() == request

    def test_s3_cors_operations(self) -> None:
        cors = {
            "corsRuleName": "browser",
            "allowedOrigins": ["*"],
            "allowedOperations": ["s3_delete", "s3_get", "s3_head", "s3_put"],
            "maxAgeSeconds": 60,
        }
        rule = CORSRule.from_dict(cors)
        assert rule.allowed_operations == [
            CORSRuleOperation.S3_DELETE,
            CORSRuleOperation.S3_GET,
            CORSRuleOperation.S3_HEAD,
            CORSRuleOperation.S3_PUT,
        ]
        assert rule.to_dict() == cors

    def test_reset_default_encryption(self) -> None:
        reset = ServerSideEncryptionValue(algorithm=None, mode=None)
        assert reset.to_request_dict() == {"mode": None}
