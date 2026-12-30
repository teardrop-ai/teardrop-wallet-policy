# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Teardrop AI. All rights reserved.
"""In-memory GrantStore used to exercise policy rules without a database."""

from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime
from typing import AsyncIterator

from teardrop_wallet_policy.errors import NonceConflict
from teardrop_wallet_policy.models import Authorization, AuthorizationDraft, Grant


class InMemoryGrantStore:
    def __init__(self, grants: list[Grant] | None = None) -> None:
        self.grants = {grant.id: grant for grant in grants or []}
        self.authorizations: dict[str, Authorization] = {}
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        async with self._lock:
            yield

    async def get_grant(self, grant_id: str) -> Grant | None:
        return self.grants.get(grant_id)

    async def add_authorization(self, grant_id: str, draft: AuthorizationDraft) -> Authorization:
        grant = self.grants.get(grant_id)
        if grant is None:
            raise NonceConflict("Grant not found")
        if any(item.grant_id == grant_id and item.nonce == draft.nonce.lower() for item in self.authorizations.values()):
            raise NonceConflict("Nonce already used on this chain")
        authorization = Authorization(
            id=str(uuid.uuid4()),
            grant_id=grant_id,
            nonce=draft.nonce,
            to_address=draft.to_address,
            value_usdc=draft.value_usdc,
            valid_after=draft.valid_after,
            valid_before=draft.valid_before,
            signature=draft.signature,
        )
        self.authorizations[authorization.id] = authorization
        return authorization

    async def consumed_usdc_since(self, *, grant_id: str | None, since: datetime) -> int:
        return sum(
            item.value_usdc
            for item in self.authorizations.values()
            if item.status == "consumed"
            and item.consumed_at is not None
            and item.consumed_at >= since
            and (grant_id is None or item.grant_id == grant_id)
        )

    async def matching_pending(self, *, grant_id: str, to_address: str, amount_usdc: int, now_ts: int) -> Authorization | None:
        return next(
            (
                item
                for item in self.authorizations.values()
                if item.grant_id == grant_id
                and item.to_address.lower() == to_address.lower()
                and item.value_usdc == amount_usdc
                and item.status == "pending"
                and item.valid_after <= now_ts < item.valid_before
            ),
            None,
        )

    async def claim(self, auth_id: str, *, now: datetime) -> bool:
        item = self.authorizations.get(auth_id)
        if item is None or item.status != "pending":
            return False
        self.authorizations[auth_id] = replace(item, status="consumed", consumed_at=now)
        return True

    async def release(self, auth_id: str) -> bool:
        item = self.authorizations.get(auth_id)
        if item is None or item.status != "consumed" or item.tx_hash:
            return False
        self.authorizations[auth_id] = replace(item, status="failed")
        return True

    async def settle(self, auth_id: str, tx_hash: str) -> None:
        item = self.authorizations.get(auth_id)
        if item is not None:
            self.authorizations[auth_id] = replace(item, tx_hash=tx_hash)
