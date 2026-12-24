# Signer runtime

One code base, deployed once per application and per AWS account. This cut is configured for one application, `tsd` (TSD Bridge), and can evaluate two operations: USDC payouts on Ethereum and Base, and TEXITcoin gas top-ups. Every other operation in the policy table is listed and refused.

**Status: review only.** Nothing here has been deployed, has called AWS or has signed anything. It was moved here from the repository it was first written in; `src/` is byte-identical to that source, and the tests and the example policy differ only in hostnames and limit values.

## How it is reached: it is not

The runtime has no inbound endpoint. A schedule starts it once a minute. Each run must be over within fifty seconds of being invoked, start-up included, and keeps the last ten seconds back to finish the item in hand and report: no pull and no item starts in that reserve. Inside the remaining time it asks the bridge every ten seconds for work, measured on the clock, so a slow pass means fewer passes and never a late one. Each run logs one summary: passes, items pulled, results the bridge acknowledged (and how many of those repeated an earlier decision), posts the bridge refused, posts that failed, items with no decision, items not reached, and failed pulls. It asks over TLS, at one host fixed by the reviewed policy file. Each request is signed with the deployment's identity key (P-256, in KMS). The bridge holds only that key's public half. The bridge never calls the runtime and holds no AWS credential. The wire format is in `PROTOCOL.md`.

## What happens to a work item

1. Both pause switches are read. Anything but two readable `run` values refuses.
2. An item of the other environment, or past its ten minutes, is refused.
3. If this order attempt was already decided, the stored signature is returned again (at most three times) and KMS is not called. Changed bytes are refused. Only a failure between signing and storing allows one re-sign.
4. The operation is looked up in the application's policy table. Unlisted: refuse and alert.
5. The bridge's claim is read with exact field sets and lifetimes. It is the bridge's word, not proof.
6. The unsigned transaction that was actually handed in is decoded in full, or refused.
7. The decode is compared field by field with the claim.
8. The signer's own node reads are checked: the TSD funding for a payout, the spent outputs for a gas top-up.
9. Approval, caps and the attempt rule are checked.
10. A ledger row is written, with the claim and the connection it arrived over. If that fails, nothing is signed.
11. Live mode only: KMS signs the digest, the signature is verified against the pinned public key, the transaction is assembled, and the signed bytes are stored in the ledger before delivery is attempted. Shadow mode stops at step 10 and has no backend for the operating keys.
12. The decision is posted to the bridge. The runtime never broadcasts.

## Layout

| Path | Purpose |
|---|---|
| `src/engine.ts` | The decision flow above |
| `src/config.ts`, `config/` | Per-deployment configuration and the policy file. `config/example.policy.json` holds example hosts and limits; a deployment keeps its own policy privately and passes it to `package.ts` (A1) |
| `src/backends.ts` | Signer backend interface; only `kms-native` exists (A2) |
| `src/ports.ts`, `src/aws/dynamo-ledger.ts`, `src/ledger-memory.ts` | Append-only ledger with the approval record (A3) |
| `src/decoders/` | One decoder per family, full decode or refusal (A4) |
| `src/caps.ts` | Caps by application, operation and optional member (A5) |
| `src/facts.ts` | Facts interface; claims served by the bridge implemented (A6) |
| `src/bridge-client.ts`, `src/https-node.ts` | The signed, host-pinned connection to the bridge |
| `src/poller.ts` | Pull, decide, deliver; nothing kept between passes |
| `src/handler.ts` | Lambda entry, started only by the schedule rule (A7) |
| `src/rpc-evidence.ts` | The signer's own chain reads |
| `src/rlp.ts`, `src/ecdsa.ts`, `src/base58.ts`, `src/bytes.ts` | Encoding and signature handling |
| `test/` | Offline tests; no network, no database, no AWS |
| `package.ts` | Builds the review bundle into a fresh `/tmp` directory |

## Commands

```
bun install --frozen-lockfile
node --test --test-concurrency=2 test/*.test.ts
./node_modules/.bin/tsgo -p tsconfig.json --noEmit
node package.ts /tmp/<fresh-directory> [policy.json]
```

Node 22.18 or later runs the TypeScript sources directly. The bundle in `function/` is plain JavaScript for the `nodejs22.x` Lambda runtime.

## Rules of this folder

- A separate package with its own lockfile, deployed by hand and never with an application.
- Runtime dependencies are the two `@noble` packages and the AWS SDK clients. `ethers` and `bitcoinjs-lib` are test oracles only. Decoders are signer code, reviewed line by line.
- Every refusal writes a ledger row before returning. No adapter may update or delete a row.
- Nothing here holds or accepts key material, an AWS credential or an RPC secret. Tests generate throwaway keys at run time.
- No inbound endpoint. It calls the application at the policy file's host with requests signed by its identity key, and never follows a redirect.
- A stored signature is its own ledger entry and is repeated, never re-made. One re-sign only when the intent says signed and no signature entry exists.
