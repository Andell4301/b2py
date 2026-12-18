# b2py

An experimental asynchronous Python client for the [Backblaze B2 Native API](https://www.backblaze.com/apidocs/introduction-to-the-b2-native-api). It defaults to v4.

## Compatibility notes

- Pass file names and metadata as ordinary strings. The client handles [B2 header encoding](https://www.backblaze.com/docs/cloud-storage-native-api-string-encoding), including spaces and literal plus signs.
- Continue setting `BucketEventNotificationRule.max_events_per_batch` on the rule. For raw dictionaries, use [`targetConfiguration.maxEventsPerBatch`](https://www.backblaze.com/apidocs/b2-set-bucket-notification-rules).
- When using a [download token](https://www.backblaze.com/apidocs/b2-get-download-authorization) with response header overrides, pass the same keyword arguments, such as `b2_content_language`, to `head_file_by_name` and `download_file_by_name`.

Run `uv run --locked python -m unittest discover` to test locally. The tests use simulated responses and require no B2 credentials.
