from __future__ import annotations

from unittest import IsolatedAsyncioTestCase
from unittest.mock import Mock

from niquests import AsyncSession

from b2py import B2Auth, B2Client
from b2py.models import UploadUrl


class UploadTests(IsolatedAsyncioTestCase):
    async def test_uploads_preserve_names_and_inherit_bucket_encryption(self) -> None:
        name = r"folder/資料\a +%.txt"
        auth = Mock(spec=B2Auth, api_version="v4")
        auth.ensure.return_value.api_info.storage_api.api_url = "https://api.example.com"
        session = Mock(spec=AsyncSession)
        response = Mock(status_code=200)
        response.json.return_value = {
            "accountId": "account",
            "bucketId": "b",
            "action": "upload",
            "fileName": name,
            "contentLength": "3",
            "uploadTimestamp": 1,
            "serverSideEncryption": {"mode": "SSE-B2", "algorithm": "AES256"},
        }
        session.request.return_value = response
        client = B2Client(auth, session=session)
        url = UploadUrl("b", "https://upload.example.com", "upload-token")
        file = await client.upload_file(
            url,
            name,
            data=b"abc",
            file_info={"note": "café + tea"},
            cache_control="private, max-age=0",
            last_modified_millis=0,
            custom_upload_timestamp=1,
        )
        headers = session.request.await_args.kwargs["headers"]
        assert headers["X-Bz-File-Name"] == "folder/%E8%B3%87%E6%96%99%5Ca%20%2B%25.txt"
        assert headers["Authorization"] == url.authorization_token
        assert headers["X-Bz-Info-note"] == "caf%C3%A9%20%2B%20tea"
        assert headers["X-Bz-Info-b2-cache-control"] == "private%2C%20max-age%3D0"
        assert headers["X-Bz-Info-src_last_modified_millis"] == "0"
        assert headers["X-Bz-Custom-Upload-Timestamp"] == "1"
        assert "X-Bz-Server-Side-Encryption" not in headers
        assert file.content_length == len(b"abc")
        assert file.server_side_encryption is not None
        assert file.server_side_encryption.mode == "SSE-B2"

        response.json.return_value.update(action="start", contentLength=0)
        await client.start_large_file("b", name)
        body = session.request.await_args.kwargs["json"]
        assert body["fileName"] == name
        assert "serverSideEncryption" not in body
