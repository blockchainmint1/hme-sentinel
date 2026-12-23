# HME Sentinel: design

## Principle

The application decides; Sentinel signs. Sentinel treats everything the application tells it as a claim and checks it independently before any key is used.

## Parts

**Signer.** One code base, deployed once per application into that application's own AWS account, with its own role, keys, ledger, limits and pause switch. It has no inbound endpoint: a schedule starts it, and it calls the application at one fixed host with requests signed by its own identity key. For each proposed transaction it:

1. reads its pause switches and refuses unless both say run;
2. looks the operation up in the application's policy table and refuses anything unlisted;
3. decodes the unsigned transaction in full, or refuses;
4. compares the decode field by field with the application's claim;
5. checks its own chain reads;
6. checks approvals and limits;
7. writes an append-only ledger row, and signs nothing if that write fails;
8. asks KMS to sign, verifies the signature against the pinned public key, and returns it. It never broadcasts.

A stored signature is repeated, never re-made. A retry of an uncertain send needs a person.

**Two signing backends.** Keys that KMS can sign with directly never leave KMS. Keys that must be opened to be used (user keys held as sealed copies, and coins KMS cannot sign) are opened only inside a hardware-isolated enclave whose code measurement is the only thing the wrapping key will decrypt for, used for one ledger entry and wiped.

**Approval collector.** Where users approve their own sends, approvals are collected by a separate internet-facing function that has no key permission of any kind and writes only to the signer's ledger. The application cannot approve on a user's behalf.

**Cutoff.** Described in [`cutoff/README.md`](../cutoff/README.md). Tier one severs: disable the keys, deactivate the caller, set the pause, alert. Tier two destroys, for keys marked for it only: with no all-clear inside the window, schedule the wrapping key for deletion and tell the application to cancel open work and ask users to link again.

## Which keys may be destroyed

Only keys whose owner holds their own copy. Destroying the service's copy of a user's key costs that user their open orders and a re-link. Destroying an operating key that nobody else holds destroys whatever it controls, so those are severed and never deleted by automation.

## What it does not protect against

- Whoever administers the AWS account can change every rule here.
- A proposal that is wrong but consistent with every independent check is signed, up to the limits.
- An intrusion no tripwire sees, or a key already copied out of memory before the cutoff. The enclave is what narrows that for opened keys.
- AWS does not delete a KMS key at once: a key scheduled for deletion is unusable immediately but can be restored by an administrator for at least seven days.
