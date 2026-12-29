# Runtime Lockdown Security Assurance

Status: living document. The contracts are audited and deployed.

Last updated: 2026-12-29.

## Purpose

This file is the operator-facing assurance index for Runtime Lockdown.

It is deliberately not a second audit brief. Keep detailed test counts,
invariant mappings, residual-risk tables, and tool outputs in their canonical
files, then link to them from here. This avoids stale duplicated claims.

Canonical sources:

- `audits/` - the Nethermind Security NM-1060 final report and its checksum.
- `docs/DEPLOYMENTS.md` - deployed addresses, code hashes, and the recipe to
  recompute them from the audited tag.
- `docs/POST_AUDIT_NOTES.md` - known limitations and notes written after the
  final report.
- `AUDIT_BRIEF.md` - audit scope, evidence, accepted residual risks, and
  reviewer questions, as handed to the auditor.
- `specs/SPEC_V1.md` - normative protocol specification and invariants.
- `docs/STATIC_ANALYSIS_TRIAGE.md` - Slither / Aderyn / Semgrep triage.
- `docs/V1_USER_SCENARIOS.md` - lifecycle and incident runbooks.
- `docs/V1_NON_GOALS.md` - explicitly rejected V1 features.
- `docs/PRIOR_ART_SAFERSAFES.md` - comparison with Optimism SaferSafes and
  adopted / rejected lessons.
- `docs/daybreak/RESULTS.md` - focused three-worker adversarial campaign, executable evidence, lead triage, and final dispositions.

## Current Status

Runtime Lockdown v1.0.0 has been audited by Nethermind Security (security
review NM-1060, final report 30 October 2026). The audited final commit is
`bc419b59cf75f066935934d6c6baafc7d170ced3`, tag `v1.0.0-audit-nethermind`. The
report lists 8 findings (1 Medium, 6 Low, 1 Informational): 5 fixed and 3
acknowledged as accepted residual risks. It is published unchanged in `audits/`.

The contracts are deployed on Ethereum mainnet and Sepolia from that exact
commit. No contract code has changed since the audit. `docs/DEPLOYMENTS.md`
lists the addresses and code hashes and shows how to recompute them.

An audit reduces risk; it does not remove it. The audit covers the Solidity
contracts only. It does not cover the scripts and HTML helpers in this
repository, any hosted service that uses the contracts, or the way a particular
Safe is configured and operated. This document is not a substitute for a
signed operator runbook.

## Security Model Reminder

Runtime Lockdown is a Safe v1.5.0 guard system. A protected Safe must have:

1. transaction guard set to the Lockdown singleton;
2. module guard set to the same singleton;
3. fallback handler set to a Lockdown-aware handler bound to the same singleton;
4. per-Safe `initialize(...)` completed after those slots are wired.

Funds remain in the Safe. Runtime Lockdown is an admissibility layer, not a
custodian and not an executor contract.

Timelock mode is Safe-native:

- owners sign the ordinary Safe transaction;
- `scheduleTransaction(...)` records the signed Safe transaction hash without
  consuming the Safe nonce;
- after the delay, the original Safe transaction executes through Safe
  `execTransaction`;
- module transactions use `scheduleModuleTransaction(...)`;
- `bypassTimelock(...)` is an allowlisted owner-path fast lane intended for an
  HSM-backed off-chain reviewer.

## Go / No-Go Before Material Funds

Before putting material assets behind Runtime Lockdown, operators need a dated
go/no-go packet containing:

1. target commit hash and deployed singleton address;
2. `forge test` output for that exact commit;
3. refreshed static-analysis triage for that exact commit;
4. refreshed long-running Echidna or Medusa campaign for that exact commit;
5. Halmos focused checks for that exact commit;
6. browser/lifecycle helper smoke test for that exact commit;
7. the deployed bytecode recomputed from the audited tag (`docs/DEPLOYMENTS.md`)
   and checked against `deploy/manifest.json`;
8. successful `preflight` and `verify` scripts against the target Safe;
9. full low-value drill: install, schedule, execute, trigger lockdown, recover,
   resume, re-enrol panic signers;
10. live monitoring and paging for critical events;
11. written incident runbook signed off by Safe owners;
12. a working disclosure channel (`SECURITY.md`). There is no bug bounty
    program at this time.

## Monitoring Minimum

Watch at least:

- lockdown lifecycle events;
- signer and recovery-owner changes;
- timelock delay / bypasser changes;
- `TransactionScheduled`;
- `ModuleTransactionScheduled`;
- `TicketCancelled`;
- `TicketSwept`;
- `TimelockBypassed`;
- `TimelockConsumed`.

For each owner-path `TransactionScheduled`, monitoring must resolve
`safeTxHash` back to full Safe transaction parameters through Safe Transaction
Service or another trusted indexer. `TimelockBypassed` should page immediately - but note the alert is
FORENSIC, not preventive: `bypassTimelock` sets `executableAt = now`, so a
bypass and its execution can land in the same block and no human or automated
response can cancel in between. Paging still matters for detecting a
compromised bypasser and for cancelling the tickets it wrote but has not yet
used. Pinned by `test/poc/TimelockAccounting.t.sol`.

## Runbook Minimum

Operators need rehearsed procedures for:

- install and verification;
- signer enrolment / rotation / removal;
- independent panic-identity failure domains, including the prohibition on a Lockdown-protected ERC-1271 Safe as the sole identity of another Safe;
- timelock schedule-and-execute flow;
- bypasser approval flow, if configured;
- NEVER_BYPASS admin/disarm policy in the off-chain reviewer;
- lockdown trigger;
- incident communications;
- recovery-owner swap;
- resume and post-resume signer re-enrolment;
- same-singleton reinstall state and pending-ticket reconciliation;
- fallback if Safe Transaction Service is unavailable;
- uninstall / migration.

## Next Assurance Steps

1. Preserve and periodically rerun the completed Daybreak campaign's executable Foundry evidence; its lead-reviewed dispositions are in `docs/daybreak/RESULTS.md`.
2. Keep `docs/POST_AUDIT_NOTES.md` current as reports and observations arrive.
3. Any change to contract code is a new release: a new audit of the changed
   code, a new singleton address, and a new entry in `docs/DEPLOYMENTS.md`.
