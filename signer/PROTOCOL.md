# Wire protocol between the signing service and the bridge (v1)

Both sides implement this independently and assert the same fixed vector in their tests (`test/pull.test.ts` here; `src/lib/signer-pull.test.ts` in the bridge).

## Direction

The runtime calls the bridge. The bridge never calls the runtime.

- Production host: the policy file's `bridgeHosts.production`
- Staging host: the policy file's `bridgeHosts.staging`

Hosts are in the reviewed policy file. A deployment cannot name another host. Redirects are refused.

## Authentication of the runtime

Headers on every request:

| Header | Value |
|---|---|
| `x-signer-key-id` | `<application>-prod-signer-identity` or `<application>-staging-signer-identity`, optional `-N` for rotation |
| `x-signer-timestamp` | Unix seconds, ten digits |
| `x-signer-nonce` | 16 random bytes, lowercase hex |
| `x-signer-signature` | ECDSA P-256 over SHA-256 of the canonical string, as 64 bytes `r||s`, lowercase hex |

Canonical string, joined with `\n`:

```
HME-SIGNER-V1
<METHOD>
<path, no query string>
<lowercase hex SHA-256 of the body; of the empty string for GET>
<timestamp>
<nonce>
<key id>
```

Fixed vector: `POST`, `/api/public/signer/v1/results`, body `{"v":1}`, timestamp `1797768000`, nonce `000102030405060708090a0b0c0d0e0f`, key id `tsd-prod-signer-identity` gives body hash `afbf9d0f3560b0fd7795e81c42a0a79ee6b6fc67e064f77826aee642cad28d91`.

The bridge refuses, with status 401 and an empty body: a missing or malformed header, an unknown key id, a timestamp more than 120 seconds from its clock, a bad signature, a nonce it has seen (kept at least ten minutes), a query string, a production key on a host that is not the published site, and a staging key on the published site. The environment is derived from the key id and from nothing else.

## `GET /api/public/signer/v1/work`

Answer `200`: `{ "v": 1, "items": [ ... ] }`, at most five items, each leased to the asking key for two minutes:

```
{ "workId": uuid, "leaseToken": uuid, "environment": "production"|"staging",
  "operation": "usdc-payout"|"txc-gas-topup", "reference": string, "attempt": 1..9,
  "unsignedTx": lowercase hex, "createdAt": instant, "expiresAt": instant, "claim": { ... } }
```

Claim (version 2, not signed): `{ v: 2, app, operation, reference, attempt, issuedAt, expiresAt, facts, retryConfirmation }`. `issuedAt`/`expiresAt` equal the item's `createdAt`/`expiresAt`; lifetime is ten minutes. `retryConfirmation` is `null` or `{ id, confirmedBy, confirmedAt, forAttempt }`. `facts` are as in `src/facts.ts`.

## `POST /api/public/signer/v1/results`

Body: `{ "v": 1, "workId", "leaseToken", "decision": "signed"|"refused"|"would-sign"|"would-refuse", "reason", "signedTx": hex|null, "txId": string|null, "ledgerRef" }`.

`signedTx` is present exactly when the decision is `signed`. It is the unsigned bytes plus the signature and nothing else; the bridge strips the signature, compares the remainder with the bytes it queued, and requires the signer to be the pinned payout or gas address before it keeps it.

Answers: `200` stored; `409` (empty) not leased to this key, already answered, unknown, or of the other environment; `400` (empty) malformed; `401` (empty) not authenticated.
