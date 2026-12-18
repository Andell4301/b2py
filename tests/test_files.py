from __future__ import annotations

from pathlib import Path
from unittest import IsolatedAsyncioTestCase
from unittest.mock import Mock

from niquests import AsyncSession

from b2py import B2Auth, B2Client, B2ClientError
from b2py.models import FileVersion, StreamedFile


class FileTests(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        auth = Mock(spec=B2Auth, api_version="v4")
        auth.ensure.return_value.api_info.storage_api = Mock(
            api_url="https://api.example.com", download_url="https://f.example.com"
        )
        auth.ensure.return_value.authorization_token = "account-token"  # noqa: S105
        self.session = Mock(spec=AsyncSession)
        self.response = Mock(status_code=200)
        self.session.request.return_value = self.response
        self.client = B2Client(auth, session=self.session)

    async def test_download_headers_decode_spaces_and_literal_plus_signs(self) -> None:
        headers = {
            "x-bz-file-name": "dir/caf%C3%A9+%2B%20tea.txt",
            "x-bz-file-id": "file-id",
            "x-bz-info-note": "a+b%2Bc%2520",
            "content-type": "text/plain",
            "content-length": "3",
            "CONTENT-RANGE": "bytes 0-2/5",
        }
        self.response.headers = headers
        self.response.content = b"abc"
        download = await self.client.download_file_by_id("file-id")
        head = await self.client.head_file_by_id("file-id", b2_content_type="text/plain")
        assert self.session.request.await_args.kwargs["params"] == {"fileId": "file-id", "b2ContentType": "text/plain"}
        streamed = StreamedFile.from_headers(headers, Path("test.txt"), len(download.content))
        assert not streamed.is_whole_file
        for result in (download, head, streamed):
            assert result.file_name == "dir/café + tea.txt"
            assert result.file_id == "file-id"
            assert result.file_info == {"note": "a b+c%20"}
            assert result.content_length == len(b"abc")
            assert result.headers == headers

    async def test_head_includes_overrides_required_by_download_token(self) -> None:
        self.response.headers = {}
        await self.client.head_file_by_name(
            "bucket",
            "dir/one + two",
            download_auth_token="scoped",  # noqa: S106
            b2_cache_control="private",
            b2_content_language="en",
        )
        request = self.session.request.await_args
        assert request.args == ("HEAD", "https://f.example.com/file/bucket/dir/one%20%2B%20two")
        assert request.kwargs["headers"] == {"Authorization": "scoped"}
        assert request.kwargs["params"] == {"b2CacheControl": "private", "b2ContentLanguage": "en"}

    async def test_copy_accepts_object_or_one_element_array(self) -> None:
        record = {
            "accountId": "a",
            "bucketId": "b",
            "action": "copy",
            "contentLength": "42",
            "fileName": "a+b",
            "uploadTimestamp": "1536964279000",
        }
        for body in (record, [record]):
            self.response.json.return_value = body
            result = await self.client.copy_file("source", "a+b")
            assert result == FileVersion.from_dict(record)
            assert result.file_name == "a+b"
        for body in ([], [record, record]):
            self.response.json.return_value = body
            with self.assertRaises(B2ClientError):  # noqa: PT027
                await self.client.copy_file("source", "a+b")

    async def test_unfinished_file_null_fields(self) -> None:
        self.response.json.return_value = {
            "files": [
                {
                    "accountId": "a",
                    "bucketId": "b",
                    "action": "start",
                    "contentLength": None,
                    "fileInfo": None,
                    "fileName": "file",
                    "uploadTimestamp": 1,
                },
            ],
            "nextFileId": "next",
        }
        page = await self.client.list_unfinished_large_files("b")
        assert page.files[0].content_length == 0
        assert page.files[0].file_info == {}
        assert page.next_file_id == "next"
