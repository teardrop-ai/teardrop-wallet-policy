# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Teardrop AI. All rights reserved.
"""Typed policy failures. Callers can branch on these without parsing text."""


class PolicyError(Exception):
    """Base class for policy rejections."""


class InvalidInput(PolicyError):
    """A field failed format or bound validation."""


class SignerMismatch(PolicyError):
    """Recovered signer is not the grant owner."""


class DestinationInvalid(PolicyError):
    """Recipient is not on the grant's destination allowlist."""


class ExceedsPerTxCap(PolicyError):
    """Amount exceeds the grant's per-transaction cap."""


class ExceedsRollingCap(PolicyError):
    """Amount exceeds a grant or global rolling cap."""


class ExpiryInvalid(PolicyError):
    """Validity window is malformed, past, or too far in the future."""


class NonceConflict(PolicyError):
    """Nonce was reused on this chain."""


class GrantUnavailable(PolicyError):
    """Grant is missing, revoked, or expired."""


class GrantRevoked(GrantUnavailable):
    """Grant exists but is no longer active."""


class GrantExpired(GrantUnavailable):
    """Grant validity window has elapsed."""


class AuthorizationExhausted(PolicyError):
    """No unused matching authorization is available."""
