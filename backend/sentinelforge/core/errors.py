"""Domain exceptions with stable machine-readable codes."""

from __future__ import annotations


class SentinelForgeError(Exception):
    """Base class for expected, user-facing failures."""

    code = "sentinelforge_error"
    http_status = 400

    def __init__(self, message: str, *, detail: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}

    def to_dict(self) -> dict[str, object]:
        return {"error": {"code": self.code, "message": self.message, "detail": self.detail}}


class ValidationError(SentinelForgeError):
    code = "validation_error"
    http_status = 422


class NotFoundError(SentinelForgeError):
    code = "not_found"
    http_status = 404


class ConflictError(SentinelForgeError):
    code = "conflict"
    http_status = 409


class AuthorizationError(SentinelForgeError):
    code = "authorization_required"
    http_status = 403


class ScopeViolation(SentinelForgeError):
    code = "scope_violation"
    http_status = 403


class BudgetExceeded(SentinelForgeError):
    code = "budget_exceeded"
    http_status = 429


class TargetUnreachable(SentinelForgeError):
    code = "target_unreachable"
    http_status = 502


class ResponseTooLarge(SentinelForgeError):
    code = "response_too_large"
    http_status = 502


class PluginFailure(SentinelForgeError):
    code = "plugin_failure"
    http_status = 500


class AuthenticationError(SentinelForgeError):
    code = "unauthorized"
    http_status = 401
