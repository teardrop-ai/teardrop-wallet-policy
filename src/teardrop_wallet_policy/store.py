# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Teardrop AI. All rights reserved.
"""Storage boundary. Adapters own atomicity; the policy owns the rules."""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from datetime import datetime
from typing import Protocol

from teardrop_wallet_policy.models import Authorization, AuthorizationDraft, Grant


class GrantStore(Protocol):
    """Minimal persistence contract required by :class:`Policy`.

    ``transaction`` must serialize concurrent reservations for the same
    grant. ``claim`` must be a conditional, atomic pending-to-consumed
    update so two callers cannot spend one authorization.
    """

    def transaction(self) -> AbstractAsyncContextManager[None]:
        """Open a transaction that serializes cap checks and claims."""
        ...

    async def get_grant(self, grant_id: str) -> Grant | None: ...

    async def add_authorization(self, grant_id: str, draft: AuthorizationDraft) -> Authorization: ...

    async def consumed_usdc_since(self, *, grant_id: str | None, since: datetime) -> int:
        """Return atomic USDC consumed since ``since``; None means all grants."""
        ...

    async def matching_pending(
        self, *, grant_id: str, to_address: str, amount_usdc: int, now_ts: int
    ) -> Authorization | None: ...

    async def claim(self, auth_id: str, *, now: datetime) -> bool:
        """Atomically claim a pending authorization. False means it was taken."""
        ...

    async def release(self, auth_id: str) -> bool:
        """Return a consumed authorization with no tx hash to failed. False if not eligible."""
        ...

    async def settle(self, auth_id: str, tx_hash: str) -> None: ...
