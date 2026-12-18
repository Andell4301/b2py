from __future__ import annotations

from unittest import IsolatedAsyncioTestCase
from unittest.mock import Mock

from niquests import AsyncSession

from b2py import B2Auth, B2Client, B2Error
from b2py.enums import Capability


class AuthorizationTests(IsolatedAsyncioTestCase):
    @staticmethod
    def authorization(token: str, download_url: str) -> Mock:
        result = Mock(status_code=200)
        result.json.return_value = {
            "accountId": "account",
            "authorizationToken": token,
            "apiInfo": {
                "storageApi": {
                    "absoluteMinimumPartSize": 5_000_000,
                    "recommendedPartSize": 100_000_000,
                    "apiUrl": "https://api.example.com",
                    "downloadUrl": download_url,
                    "s3ApiUrl": "https://s3.example.com",
                    "allowed": {"buckets": None, "capabilities": ["listKeys"], "namePrefix": None},
                },
            },
        }
        return result

    async def test_empty_head_401_refreshes_account_token_and_server_once(self) -> None:
        session = Mock(spec=AsyncSession)
        session.get.side_effect = [
            self.authorization("stale", "https://old.example.com"),
            self.authorization("fresh", "https://new.example.com"),
        ]
        denied = Mock(status_code=401, headers={}, text="")
        denied.json.side_effect = ValueError
        session.request.side_effect = [denied, Mock(status_code=200, headers={}), denied]
        client = B2Client(B2Auth("id", "key"), session=session, max_retries=0)
        await client.head_file_by_id("id")
        first, second = session.request.await_args_list
        assert first.args == ("HEAD", "https://old.example.com/b2api/v4/b2_download_file_by_id")
        assert first.kwargs["headers"] == {"Authorization": "stale"}
        assert second.args == ("HEAD", "https://new.example.com/b2api/v4/b2_download_file_by_id")
        assert second.kwargs["headers"] == {"Authorization": "fresh"}
        with self.assertRaises(B2Error):  # noqa: PT027
            await client.head_file_by_name("bucket", "name", download_auth_token="scoped")  # noqa: S106
        assert session.request.await_args.kwargs["headers"] == {"Authorization": "scoped"}
        assert client.auth.token == "fresh"  # noqa: S105

    async def test_list_keys_authorizes_and_reads_v4_restrictions(self) -> None:
        session = Mock(spec=AsyncSession)
        session.get.return_value = self.authorization("token", "https://download.example.com")
        session.request.return_value = Mock(status_code=200)
        session.request.return_value.json.return_value = {
            "keys": [
                {
                    "accountId": "account",
                    "applicationKeyId": "key-id",
                    "bucketIds": ["first", "second"],
                    "capabilities": ["readFiles", "readBucketLogging"],
                    "keyName": "reader",
                    "namePrefix": "public/",
                },
            ],
            "nextApplicationKeyId": "cursor",
        }
        client = B2Client(B2Auth("id", "key"), session=session)
        page = await client.list_keys()
        assert session.get.await_args.args[0] == "https://api.backblazeb2.com/b2api/v4/b2_authorize_account"
        assert client.auth.allowed_buckets == []
        assert client.auth.capabilities == [Capability.LIST_KEYS]
        request = session.request.await_args
        assert request.args == ("GET", "https://api.example.com/b2api/v4/b2_list_keys")
        assert request.kwargs["headers"] == {"Authorization": "token"}
        assert request.kwargs["params"] == {"accountId": "account"}
        assert page.keys[0].bucket_ids == ["first", "second"]
        assert page.keys[0].capabilities == [Capability.READ_FILES, Capability.READ_BUCKET_LOGGING]
        assert page.keys[0].name_prefix == "public/"
        assert page.next_application_key_id == "cursor"
