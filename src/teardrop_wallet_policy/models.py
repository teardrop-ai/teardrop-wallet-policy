# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Teardrop AI. All rights reserved.
"""Immutable policy data. All money values are integer atomic USDC units."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Grant:
    """A user-authorized, bounded spending grant."""

    id: str
    owner_address: str
    chain_id: int
    verifying_contract: str
    destinations: tuple[str, ...]
    per_tx_cap_usdc: int
    rolling_24h_cap_usdc: int
    max_validity_hours: int
    expires_at: datetime
    status: str = "active"


@dataclass(frozen=True)
class AuthorizationDraft:
    """Validated payload ready to be stored as a pending authorization."""

    nonce: str
    to_address: str
    value_usdc: int
    valid_after: int
    valid_before: int
    signature: str


@dataclass(frozen=True)
class Authorization:
    """A stored, pre-signed authorization and its lifecycle state."""

    id: str
    grant_id: str
    nonce: str
    to_address: str
    value_usdc: int
    valid_after: int
    valid_before: int
    signature: str
    status: str = "pending"
    tx_hash: str = ""
    consumed_at: datetime | None = None
