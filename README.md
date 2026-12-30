# teardrop-wallet-policy

Storage-agnostic policy engine for non-custodial agent payments.

The package validates user-signed authorizations and reserves them under
bounded grants. It holds no funds, keys, or database connections: storage is
supplied through the `GrantStore` protocol, and signatures are recovered from
the authorization payload itself.

Current scope: validation, atomic reservation, release, and settlement.

```python
from teardrop_wallet_policy import GrantStore, Policy

policy = Policy(store=your_store)
draft = policy.validate(grant, payload)
authorization = await policy.reserve(grant.id, draft.to_address, draft.value_usdc)
```

MIT licensed.
