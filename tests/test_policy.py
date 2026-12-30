# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Teardrop AI. All rights reserved.
"""Behavioral tests for validation, reservation, release, and settlement."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from fakes import InMemoryGrantStore

from teardrop_wallet_policy import (
    AuthorizationExhausted,
    DestinationInvalid,
    ExceedsPerTxCap,
    ExceedsRollingCap,
    ExpiryInvalid,
    Grant,
    GrantUnavailable,
    Policy,
    SignerMismatch,
)

_KEY = "0x" + "44" * 32
_OTHER_KEY = "0x" + "77" * 32
_OWNER = Account.from_key(_KEY).address
_USDC = "0x" + "11" * 20
_RECIPIENT = "0x" + "22" * 20
_OUTSIDER = "0x" + "33" * 20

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


@pytest.fixture
def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _grant(now: datetime, **overrides: Any) -> Grant:
    defaults: dict[str, Any] = {
        "id": "grant-1",
        "owner_address": _OWNER,
        "chain_id": 8453,
        "verifying_contract": _USDC,
        "destinations": (_RECIPIENT,),
        "per_tx_cap_usdc": 1_000_000,
        "rolling_24h_cap_usdc": 5_000_000,
        "max_validity_hours": 24,
        "expires_at": now + timedelta(hours=1),
    }
    defaults.update(overrides)
    return Grant(**defaults)


def _payload(
    now: datetime,
    *,
    nonce: str = "0x" + "ab" * 32,
    to_address: str = _RECIPIENT,
    value_usdc: int = 100_000,
    valid_after: int | None = None,
    valid_before: int | None = None,
    key: str = _KEY,
) -> dict[str, Any]:
    after = int(now.timestamp()) - 10 if valid_after is None else valid_after
    before = int(now.timestamp()) + 3600 if valid_before is None else valid_before
    signable = encode_typed_data(
        full_message={
            "types": {"EIP712Domain": _DOMAIN_FIELDS, "TransferWithAuthorization": _AUTHORIZATION_FIELDS},
            "primaryType": "TransferWithAuthorization",
            "domain": {"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": _USDC},
            "message": {
                "from": _OWNER,
                "to": to_address,
                "value": value_usdc,
                "validAfter": after,
                "validBefore": before,
                "nonce": nonce,
            },
        }
    )
    signature = Account.from_key(key).sign_message(signable).signature
    return {
        "nonce": nonce,
        "to_address": to_address,
        "value_usdc": value_usdc,
        "valid_after": after,
        "valid_before": before,
        "signature": signature.to_0x_hex(),
    }


class TestValidate:
    def test_accepts_signed_payload(self, now):
        grant = _grant(now)
        draft = Policy(InMemoryGrantStore([grant])).validate(grant, _payload(now))
        assert draft.to_address.lower() == _RECIPIENT.lower()
        assert draft.value_usdc == 100_000

    def test_rejects_wrong_signer(self, now):
        grant = _grant(now)
        with pytest.raises(SignerMismatch):
            Policy(InMemoryGrantStore([grant])).validate(grant, _payload(now, key=_OTHER_KEY))

    def test_rejects_destination_outside_allowlist(self, now):
        grant = _grant(now)
        payload = _payload(now, to_address=_OUTSIDER)
        with pytest.raises(DestinationInvalid):
            Policy(InMemoryGrantStore([grant])).validate(grant, payload)

    def test_rejects_over_cap_and_expired_window(self, now):
        grant = _grant(now)
        policy = Policy(InMemoryGrantStore([grant]))
        with pytest.raises(ExceedsPerTxCap):
            policy.validate(grant, _payload(now, value_usdc=1_000_001))
        with pytest.raises(ExpiryInvalid):
            policy.validate(grant, _payload(now, valid_before=int(now.timestamp()) - 1))


class TestReserve:
    async def test_reserve_claims_and_release_frees_cap(self, now):
        grant = _grant(now)
        store = InMemoryGrantStore([grant])
        policy = Policy(store)
        for nonce in ("0x" + "ab" * 32, "0x" + "cd" * 32):
            await store.add_authorization(grant.id, policy.validate(grant, _payload(now, nonce=nonce)))

        first = await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now)
        assert first.status == "consumed" and first.consumed_at == now
        assert await policy.release(first.id) is True
        second = await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now)
        assert second.nonce == "0x" + "cd" * 32

    async def test_rolling_cap_blocks_second_reservation(self, now):
        grant = _grant(now, rolling_24h_cap_usdc=150_000)
        store = InMemoryGrantStore([grant])
        policy = Policy(store)
        for nonce in ("0x" + "ab" * 32, "0x" + "cd" * 32):
            await store.add_authorization(grant.id, policy.validate(grant, _payload(now, nonce=nonce)))

        await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now)
        with pytest.raises(ExceedsRollingCap):
            await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now)

    async def test_global_cap_is_enforced(self, now):
        grant = _grant(now)
        store = InMemoryGrantStore([grant])
        policy = Policy(store)
        await store.add_authorization(grant.id, policy.validate(grant, _payload(now)))
        with pytest.raises(ExceedsRollingCap):
            await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now, global_daily_cap_usdc=99_999)

    async def test_expired_grant_and_missing_authorization(self, now):
        expired = _grant(now, expires_at=now - timedelta(seconds=1))
        store = InMemoryGrantStore([expired])
        policy = Policy(store)
        with pytest.raises(GrantUnavailable):
            await policy.reserve(expired.id, _RECIPIENT, 100_000, now=now)

        grant = _grant(now)
        store.grants[grant.id] = grant
        with pytest.raises(AuthorizationExhausted):
            await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now)

    async def test_settle_records_tx_hash(self, now):
        grant = _grant(now)
        store = InMemoryGrantStore([grant])
        policy = Policy(store)
        await store.add_authorization(grant.id, policy.validate(grant, _payload(now)))
        authorization = await policy.reserve(grant.id, _RECIPIENT, 100_000, now=now)
        await policy.settle(authorization.id, "0x" + "ef" * 32)
        assert store.authorizations[authorization.id].tx_hash == "0x" + "ef" * 32
