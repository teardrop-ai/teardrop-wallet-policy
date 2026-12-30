# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Teardrop AI. All rights reserved.
"""Validate, reserve, release, and settle bounded authorizations."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import to_checksum_address

from teardrop_wallet_policy.errors import (
    AuthorizationExhausted,
    DestinationInvalid,
    ExceedsPerTxCap,
    ExceedsRollingCap,
    ExpiryInvalid,
    GrantExpired,
    GrantRevoked,
    GrantUnavailable,
    InvalidInput,
    SignerMismatch,
)
from teardrop_wallet_policy.models import Authorization, AuthorizationDraft, Grant
from teardrop_wallet_policy.store import GrantStore

_NONCE_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SIGNATURE_RE = re.compile(r"^0x[0-9a-fA-F]{130}$")
_DAY = timedelta(hours=24)

_DOMAIN_FIELDS = [
    {"name": "name", "type": "string"},
    {"name": "version", "type": "string"},
    {"name": "chainId", "type": "uint256"},
    {"name": "verifyingContract", "type": "address"},
]
_AUTHORIZATION_FIELDS = [
    {"name": "from", "type": "address"},
    {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"},
    {"name": "validAfter", "type": "uint256"},
    {"name": "validBefore", "type": "uint256"},
    {"name": "nonce", "type": "bytes32"},
]


def _checksum(value: object, field: str) -> str:
    try:
        return to_checksum_address(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise InvalidInput(f"{field} must be a valid EVM address") from exc


def _integer(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise InvalidInput(f"{field} must be an integer")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise InvalidInput(f"{field} must be an integer") from exc


class Policy:
    """Pure policy rules over an injected :class:`GrantStore`."""

    def __init__(self, store: GrantStore) -> None:
        self._store = store

    def validate(self, grant: Grant, payload: Mapping[str, Any], *, now: datetime | None = None) -> AuthorizationDraft:
        """Check bounds and recover the EIP-712 signer of a payload."""
        current = now or datetime.now(timezone.utc)
        nonce = payload.get("nonce")
        signature = payload.get("signature")
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            raise InvalidInput("nonce must be 32 bytes of hex (0x-prefixed)")
        if not isinstance(signature, str) or not _SIGNATURE_RE.fullmatch(signature):
            raise SignerMismatch("signature must be a 65-byte 0x-prefixed hex string")

        recipient = _checksum(payload.get("to_address", ""), "to_address")
        if recipient.lower() not in {addr.lower() for addr in grant.destinations}:
            raise DestinationInvalid("Recipient is not on the grant destination allowlist")

        value_usdc = _integer(payload.get("value_usdc"), "value_usdc")
        if value_usdc <= 0 or value_usdc > grant.per_tx_cap_usdc:
            raise ExceedsPerTxCap("Value is outside the grant per-transaction cap")

        valid_after = _integer(payload.get("valid_after"), "valid_after")
        valid_before = _integer(payload.get("valid_before"), "valid_before")
        now_ts = int(current.timestamp())
        max_before = int((current + timedelta(hours=grant.max_validity_hours)).timestamp())
        if valid_after < 0 or valid_before <= now_ts or valid_before > max_before or valid_after >= valid_before:
            raise ExpiryInvalid("Validity window is past, inverted, or beyond the allowed horizon")

        owner = _checksum(grant.owner_address, "owner_address")
        signable = encode_typed_data(
            full_message={
                "types": {
                    "EIP712Domain": _DOMAIN_FIELDS,
                    "TransferWithAuthorization": _AUTHORIZATION_FIELDS,
                },
                "primaryType": "TransferWithAuthorization",
                "domain": {
                    "name": "USD Coin",
                    "version": "2",
                    "chainId": grant.chain_id,
                    "verifyingContract": _checksum(grant.verifying_contract, "verifying_contract"),
                },
                "message": {
                    "from": owner,
                    "to": recipient,
                    "value": value_usdc,
                    "validAfter": valid_after,
                    "validBefore": valid_before,
                    "nonce": nonce.lower(),
                },
            }
        )
        try:
            signer = Account.recover_message(signable, signature=signature)
        except Exception as exc:
            raise SignerMismatch("Authorization signature is malformed") from exc
        if signer.lower() != owner.lower():
            raise SignerMismatch("Authorization signer does not match the grant owner")

        return AuthorizationDraft(
            nonce=nonce.lower(),
            to_address=recipient,
            value_usdc=value_usdc,
            valid_after=valid_after,
            valid_before=valid_before,
            signature=signature,
        )

    async def reserve(
        self,
        grant_id: str,
        to_address: str,
        amount_usdc: int,
        *,
        now: datetime | None = None,
        global_daily_cap_usdc: int | None = None,
    ) -> Authorization:
        """Atomically claim one matching authorization after checking caps."""
        current = now or datetime.now(timezone.utc)
        recipient = _checksum(to_address, "to_address")
        amount = _integer(amount_usdc, "amount_usdc")
        if amount <= 0:
            raise InvalidInput("amount_usdc must be positive")

        since = current - _DAY
        async with self._store.transaction():
            grant = await self._store.get_grant(grant_id)
            if grant is None:
                raise GrantUnavailable("Grant not found")
            if grant.status != "active":
                raise GrantRevoked("Grant is not active")
            if grant.expires_at <= current:
                raise GrantExpired("Grant has expired")
            if amount > grant.per_tx_cap_usdc:
                raise ExceedsPerTxCap("Payment exceeds the grant per-transaction cap")

            spent = await self._store.consumed_usdc_since(grant_id=grant_id, since=since)
            if spent + amount > grant.rolling_24h_cap_usdc:
                raise ExceedsRollingCap("Payment exceeds the grant rolling 24h cap")

            if global_daily_cap_usdc is not None:
                global_spent = await self._store.consumed_usdc_since(grant_id=None, since=since)
                if global_spent + amount > global_daily_cap_usdc:
                    raise ExceedsRollingCap("Payment exceeds the global rolling 24h cap")

            authorization = await self._store.matching_pending(
                grant_id=grant_id,
                to_address=recipient,
                amount_usdc=amount,
                now_ts=int(current.timestamp()),
            )
            if authorization is None:
                raise AuthorizationExhausted("No unused authorization matches the payment")
            if not await self._store.claim(authorization.id, now=current):
                raise AuthorizationExhausted("Authorization was claimed concurrently")
            return replace(authorization, status="consumed", consumed_at=current)

    async def release(self, auth_id: str) -> bool:
        """Release a reservation that never reached the network."""
        return await self._store.release(auth_id)

    async def settle(self, auth_id: str, tx_hash: str) -> None:
        """Record the broadcast transaction against a consumed authorization."""
        await self._store.settle(auth_id, tx_hash)
