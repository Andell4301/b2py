from __future__ import annotations

from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from niquests import exceptions as niquests_exceptions

if TYPE_CHECKING:
    from niquests import Response

AUTH_RETRY_CODES = frozenset({"bad_auth_token", "expired_auth_token"})

TRANSPORT_ERRORS = (
    niquests_exceptions.ConnectionError,
    niquests_exceptions.Timeout,
    niquests_exceptions.ChunkedEncodingError,
)


def is_transport_error(exc: BaseException) -> bool:
    """A transport-level failure worth another attempt: the connection never opened, timed out, or broke
    while the request was being sent or the response body read."""
    return isinstance(exc, TRANSPORT_ERRORS)


def _is_server_error(status: int) -> bool:
    return HTTPStatus.INTERNAL_SERVER_ERROR <= status < HTTPStatus.INTERNAL_SERVER_ERROR + 100


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    raw = value.strip()
    try:
        return max(0.0, float(int(raw)))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - datetime.now(UTC)).total_seconds())


class B2Error(Exception):
    def __init__(
        self, status: int, code: str, message: str, raw: Any = None, retry_after: float | None = None
    ) -> None:
        self.status = status
        self.code = code
        self.message = message
        self.raw = raw
        self.retry_after = retry_after
        super().__init__(f"[{status} {code}] {message}")

    @property
    def is_auth_expired(self) -> bool:
        """The remedy is a fresh token: b2_authorize_account for an API call, a new upload URL for an upload."""
        return self.code in AUTH_RETRY_CODES

    @property
    def is_retryable(self) -> bool:
        """The B2 integration checklist asks clients to back off and retry on 429 (honouring Retry-After)
        and on every 5xx; a 408 is the server giving up on a slow request and is retried the same way."""
        return self.status in (HTTPStatus.REQUEST_TIMEOUT, HTTPStatus.TOO_MANY_REQUESTS) or _is_server_error(
            self.status
        )

    @property
    def is_upload_retryable(self) -> bool:
        """Uploads retry everything ``is_retryable`` does, plus a 401, which for an upload URL means its token
        expired."""
        return self.status == HTTPStatus.UNAUTHORIZED or self.is_retryable

    @property
    def requires_new_upload_url(self) -> bool:
        """Per the B2 upload rules, a 401, a 408, or any 5xx means the upload URL is spent and the retry needs a
        new one from b2_get_upload_url. A 429 is the one retryable failure that leaves the URL usable: the client
        only has to wait."""
        return self.is_upload_retryable and self.status != HTTPStatus.TOO_MANY_REQUESTS


class BadRequestError(B2Error):
    pass


class InvalidBucketNameError(BadRequestError):
    pass


class DuplicateBucketNameError(BadRequestError):
    pass


class UnauthorizedError(B2Error):
    pass


class BadAuthTokenError(UnauthorizedError):
    pass


class ExpiredAuthTokenError(UnauthorizedError):
    pass


class ForbiddenError(B2Error):
    pass


class CapExceededError(ForbiddenError):
    pass


class NotFoundError(B2Error):
    pass


class RequestTimeoutError(B2Error):
    pass


class TooManyRequestsError(B2Error):
    pass


class InternalError(B2Error):
    pass


class ServiceUnavailableError(B2Error):
    pass


class B2ClientError(Exception):
    pass


class B2NotYetAuthorizedError(B2ClientError):
    def __init__(
        self, message: str = "Client is not authorized yet. Call authorize_account() before making API requests."
    ) -> None:
        super().__init__(message)


_STATUS_MAP: dict[int, type[B2Error]] = {
    HTTPStatus.BAD_REQUEST: BadRequestError,
    HTTPStatus.UNAUTHORIZED: UnauthorizedError,
    HTTPStatus.FORBIDDEN: ForbiddenError,
    HTTPStatus.NOT_FOUND: NotFoundError,
    HTTPStatus.REQUEST_TIMEOUT: RequestTimeoutError,
    HTTPStatus.TOO_MANY_REQUESTS: TooManyRequestsError,
    HTTPStatus.INTERNAL_SERVER_ERROR: InternalError,
    HTTPStatus.SERVICE_UNAVAILABLE: ServiceUnavailableError,
}

_CODE_MAP: dict[str, type[B2Error]] = {
    "bad_request": BadRequestError,
    "invalid_bucket_name": InvalidBucketNameError,
    "duplicate_bucket_name": DuplicateBucketNameError,
    "bad_auth_token": BadAuthTokenError,
    "expired_auth_token": ExpiredAuthTokenError,
    "unauthorized": UnauthorizedError,
    "unsupported": UnauthorizedError,
    "cap_exceeded": CapExceededError,
    "storage_cap_exceeded": CapExceededError,
    "transaction_cap_exceeded": CapExceededError,
    "download_cap_exceeded": CapExceededError,
    "not_found": NotFoundError,
    "file_not_present": NotFoundError,
    "request_timeout": RequestTimeoutError,
    "too_many_requests": TooManyRequestsError,
    "internal_error": InternalError,
    "service_unavailable": ServiceUnavailableError,
}


def from_response(status: int | None, body: Any, retry_after: float | None = None) -> B2Error:
    status = status if status is not None else -1
    if isinstance(body, dict):
        code = str(body.get("code", "unknown"))
        message = str(body.get("message", body))
        cls = _CODE_MAP.get(code) or _STATUS_MAP.get(status, B2Error)
        return cls(status=status, code=code, message=message, raw=body, retry_after=retry_after)

    cls = _STATUS_MAP.get(status, B2Error)
    return cls(status=status, code="unknown", message=str(body), raw=body, retry_after=retry_after)


def is_success(status: int | None) -> bool:
    return bool(status) and HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES  # type: ignore[operator]


def error_from_response(resp: Response) -> B2Error:
    body: Any
    try:
        body = resp.json()
    except Exception:
        body = resp.text
    return from_response(resp.status_code, body, parse_retry_after(resp.headers.get("Retry-After")))

async def error_from_async_response(resp: Any) -> B2Error:
    body: Any
    try:
        body = await resp.json()
    except Exception:
        try:
            body = await resp.text
        except Exception:
            body = ""
    return from_response(resp.status_code, body, parse_retry_after(resp.headers.get("Retry-After")))


async def raise_if_error(resp: Response) -> None:
    if is_success(resp.status_code):
        return
    raise error_from_response(resp)


async def raise_if_error_async(resp: Any) -> None:
    if is_success(resp.status_code):
        return
    error = await error_from_async_response(resp)
    await resp.close()
    raise error
