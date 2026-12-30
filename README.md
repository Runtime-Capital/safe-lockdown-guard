# Safe Lockdown Guard

[![Audit: Nethermind Security NM-1060](https://img.shields.io/badge/audit-Nethermind%20Security%20NM--1060-blue)](audits/README.md)
[![Licence: MIT and LGPL-3.0-only](https://img.shields.io/badge/licence-MIT%20%2B%20LGPL--3.0--only-green)](LICENSING.md)

**An emergency freeze for Safe multisigs, against kidnapping and coercion.** A
person you choose in advance (or a passkey, a password, a hardware wallet) can
freeze a Safe with one signature. While it is frozen nothing moves value, not
even with every owner signing, and anyone can check the freeze on-chain. The
Safe resumes by itself after a period you set. It is one singleton contract for
Safe v1.5.0, installed by each Safe in one transaction, with no admin, no pauser,
no upgradeability, and no path for anyone, including us, to touch another
party's Safe. Each Safe keeps full custody, sets its own configuration, and can
uninstall at any time outside a freeze.

**Names.** Safe Lockdown Guard is the audited open-source contract suite;
Kidnapping Guard is the hosted product built on it by Runtime Guard,
<https://www.runtime-guard.io>. This repository contains the contracts only.

**Status.** v1.0.0, audited by Nethermind Security (report NM-1060, final
commit `bc419b5`, tag
[`v1.0.0-audit-nethermind`](https://github.com/Runtime-Capital/safe-lockdown-guard/releases/tag/v1.0.0-audit-nethermind)):
8 findings, 1 Medium, 6 Low, 1 Informational; 5 fixed, 3 acknowledged. Deployed
on Ethereum mainnet and Sepolia from that exact commit.

## Audit

| | |
|---|---|
| Report | [`audits/NM_1060_Runtime_FINAL.pdf`](audits/NM_1060_Runtime_FINAL.pdf), published unchanged |
| Report SHA-256 | `7b9cc695c56635f0b829a31829ec0f979a0d8739d2c3e7bc21582bc5315e353a` |
| Auditor | Nethermind Security, security review NM-1060, final report 30 October 2026 |
| Audited commit | `bc419b59cf75f066935934d6c6baafc7d170ced3` (tag `v1.0.0-audit-nethermind`) |
| Scope | 10 Solidity files, 1,086 lines of code |
| Findings | 0 Critical, 0 High, 1 Medium, 6 Low, 1 Informational |
| Outcome | 5 Fixed, 3 Acknowledged (accepted residual risks, see below) |

The findings table and what the audit does not cover are in
[`audits/README.md`](audits/README.md). The audit covers the contracts in this
repository. It does not cover scripts, the HTML helpers, or any hosted service.

## Deployed contracts

Same addresses on Ethereum mainnet (chain 1) and Sepolia (chain 11155111).

| Contract | Address | Runtime code hash |
|---|---|---|
| `LockdownTimelock` (singleton) | `0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943` | mainnet `0x68f321d52dbbdf60086c0ebd82b361e641e82d2b94027202bf20f3102276bf78`, Sepolia `0xf2652fa635677cb13a3e62f16bc050d8c0b0ee5d63fd9a44116b0607ffb3ef3a` |
| `LockdownFallbackHandler` | `0x13B0b381bF70a0bF27259E551fd08730b676b297` | `0x00a955092aa8310ab3d4b5f230183d7711a0e43227b722f888ed0c9230f4ef55` |
| `PasswordVerifier` | `0x34891bA9aCA4D821e4c12BB47a086dd7D75aCF75` | `0xe88a1778ac459aa56ca7b116159d700ad0b04a87a6b8a90cbf3b0b22c8caf70f` |
| `WebAuthnVerifier` | `0xDf87F8917334312ba08A5A8243b414e21354Cd47` | `0x32519c29c0bda93d04c641eeefcb1866c1e5f0168051be6783899f10753fae97` |
| `WebAuthnVerifierNoUV` | `0xe127986375CE4ec7b56e6BEE9AEf0744EB9B7d0d` | `0xf57e2dcde2108f272f43c4620c56a6780eba4e735a41aaac49fcfa249443c1d2` |

The singleton's hash differs per chain because its runtime embeds the chain id.
Constructor arguments, immutables and deployment blocks are in
[`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md); the same data is in
`deploy/manifest.json`.

### Verify the deployed bytecode yourself

Do not take the table on trust. Build the tag and compare:

```bash
git clone https://github.com/Runtime-Capital/safe-lockdown-guard
cd safe-lockdown-guard
git checkout v1.0.0-audit-nethermind
git submodule update --init --recursive   # --recursive is required
forge build src
cast keccak "$(jq -r .deployedBytecode.object out/PasswordVerifier.sol/PasswordVerifier.json)"
cast codehash 0x34891bA9aCA4D821e4c12BB47a086dd7D75aCF75 --rpc-url <your RPC>
```

The two last lines must print the same hash. The singleton and the handler embed
immutables (the constructor argument, the chain id, their own address), so they
need one more step: [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) gives the full
recipe for all five contracts, with the expected output.

## Threat model

**What it defends against.** Physical coercion of the people who hold a Safe's
keys (kidnapping, home invasion, the "wrench attack"): once a registered
lockdown signer triggers the freeze, owner transactions, module transactions
and, for a Safe that enabled them, ERC-1271 signatures are refused until the
lockdown period and the recovery delay have elapsed. Transactions signed under
duress before the freeze cannot execute during it, and the recovery window lets
the owners invalidate them (nonce burn, replacing a compromised owner with a
pre-registered recovery owner). With the optional timelock, a coerced quorum
cannot move funds instantly, so there is a window to freeze.

**What a lockdown signer can do.** Freeze, once: each signer is single-use. It
cannot spend, change owners or change configuration.

**Explicit non-goals.**

- An attacker who already controls the owner quorum when nobody triggers the
  freeze. Without the timelock there is no window to react.
- Recovering or moving funds. The guard only refuses transactions; it never
  holds or moves assets, and there is no emergency unlock, for anyone.
- Bugs in Safe itself, in the assets or protocols the Safe uses, or in a module
  the Safe enabled. An enabled module keeps the authority the Safe gave it
  outside an incident.
- Reviewing what a transaction does. This is not a transaction policy engine.
- Malware or social engineering that makes owners sign willingly.
- Safes older than v1.5.0, and any chain without the canonical Safe v1.5.0
  contracts.
- Hosted services built on these contracts (relayers, frontends, monitoring).
  They are separate software, outside this repository and outside the audit.

The full threat model, the accepted-risk register and the failure-mode matrix
are in `AUDIT_BRIEF.md`; rejected features are in `docs/V1_NON_GOALS.md`.

## Reporting a vulnerability

Email **contact@runtime-guard.io** (subject `safe-lockdown security report`).
Please do not open a public issue. Details are in [`SECURITY.md`](SECURITY.md).
There is no bug bounty program at this time, so we cannot promise a reward.

## Known limitations and post-audit notes

[`docs/POST_AUDIT_NOTES.md`](docs/POST_AUDIT_NOTES.md) lists the limits the
design accepts on purpose (including the three acknowledged audit findings) and
anything learned after the final report. Read it before relying on the guard.

One note so far, about installation. It describes a behaviour that is identified
and expected by design, not a new vulnerability: before `initialize` the owner
path is deliberately fail-open, so the Safe's own owner quorum, and nobody else,
can leave a module timelock ticket that did not wait the delay, at install or
reinstall time only. It does not weaken a freeze, and it leaves an on-chain
event. The practical rule: install the guard and call `initialize` in a single
transaction, and read that batch before signing. The note also explains how to
check a Safe that someone else installed.

## Licences

MIT for everything written for this project (`LICENSE`), except
`src/handlers/LockdownFallbackHandler.sol`, which is LGPL-3.0-only because it is
derived from Safe's fallback handler (`LICENSES/LGPL-3.0-only.txt`). Details and
dependency licences: `LICENSING.md`.

## Two ways to use it

- **Run it yourself.** Everything is in this repository, MIT-licensed: point your
  Safe at the singleton, configure your panic signers, timelock and recovery, and run
  your own trigger and execution.
- **Use Runtime Guard.** [Kidnapping Guard at runtime-guard.io](https://www.runtime-guard.io/kidnapping-guard/)
  sets this guard up on your Safe in one transaction, gives your panic signers
  ready-made triggers (a passkey, a Ledger or Rabby wallet, a Home Assistant button),
  runs the relayers that freeze and execute for you, and publishes the public status
  page that proves a Safe is frozen. Built and used by Runtime Capital. No KYC.

## The problem: the $5 wrench attack

Key management assumes the attacker cannot reach you. Cryptographically a 3-of-5
multisig is unbreakable. Physically it is a small number of findable people, and an
attacker only needs to hold one of them: a signer under duress is leverage over
everyone else who holds a key, and in practice keys sit far closer together than the
threshold suggests. The last two years have seen a steady stream of kidnappings, home
invasions and coercion aimed at people known to hold crypto keys.

Against a physical attacker, quorum is not a defence. If the attacker controls the
people, they control the threshold. Today the victim has no on-chain move at all: the
choice is between hoping the attacker is slow and handing over the funds. This guard
exists to give the victim one move.

## What it does

1. **Register one or more lockdown signers.** A passkey on a phone, a single-use
   password short enough to live behind something as ordinary as a physical panic
   button, a hardware wallet, a software wallet. Any of them can freeze the Safe.
   **None of them can spend from it.**

2. **Trigger the lockdown.** One signature locks the Safe for a chosen period, from a
   few hours to several days. Nothing moves value during that window, not even the
   full owner quorum, not through a module, and not through the ERC-1271 signature
   surface. The only transactions that still execute are a narrow recovery whitelist:
   replace a compromised owner with a pre-registered recovery owner, disable a module,
   burn a nonce.

3. **Show the attacker the lock.** The freeze is on-chain and verifiable by anyone on
   a block explorer. The victim can prove the funds cannot move before the window
   elapses, which is the point: it removes what the coercion is for, and buys time for
   the people involved and for law enforcement.

4. **The Safe resumes on its own.** Purely on elapsed time. No unlock transaction, no
   emergency admin, no pauser.

Well suited to an operational multisig signing many transactions: the guard stays
invisible until the day it is needed.

### The optional timelock

Every owner transaction can additionally be put behind a delay. Owners sign the
ordinary Safe transaction in the normal Safe frontend, anyone can schedule it on-chain
without consuming the Safe nonce, and it becomes executable once the configured delay
has passed. Full Safe frontend compatibility is retained, rather than pushing users
onto a separate governance paradigm.

The delay is also what makes the lockdown reliable: a stolen quorum can no longer move
funds instantly, so there is always a window in which someone can still trigger the
freeze.

## Why it is a public good

- **Open shared infrastructure.** One singleton contract, MIT-licensed, free to
  install and free to fork.
- **It makes self-custody survivable.** The honest answer to a wrench attack today is
  that self-custody has no answer. A credible freeze gives one, and removes an argument
  for moving assets back to custodians.
- **It should move people off single-key EOAs.** Many large holders still sit on one
  EOA because a multisig adds operational cost without addressing the risk they
  actually fear. Making the multisig the setup that survives coercion changes that
  trade-off.
- **It closes a gap Safe leaves open.** Safe v1.5.0 introduced the module guard, which
  is what finally makes a real freeze enforceable across every execution path. Very
  little has been built on it so far.

## Code and test facts

At the audited commit:

| | |
|---|---|
| Solidity | 2,405 physical lines across 11 source files, 1,144 nSLOC |
| Tests | 601 Foundry unit, fuzz, integration and proof-of-behaviour tests |
| Fuzzing | 16 Echidna stateful properties, plus Medusa and sampled mutation testing |
| Integration | Real Safe v1.5.0 deployed through the canonical mainnet `SafeProxyFactory` |
| Static analysis | Slither, Aderyn and Semgrep, triaged in `docs/STATIC_ANALYSIS_TRIAGE.md` |

This repository is self-contained. It does not require any Runtime Capital private
repository to build, test, or review the contract.

## Where to go next

| You are | Start here |
|---|---|
| A security researcher | `audits/README.md`, `docs/DEPLOYMENTS.md`, then `AUDIT_BRIEF.md` and `specs/SPEC_V1.md` |
| Setting up a toolchain | `docs/DEV_ENVIRONMENT.md` |
| Evaluating the design | `docs/DESIGN_DECISIONS.md`, then `docs/PRIOR_ART_SAFERSAFES.md` |
| Assessing residual risk | `SECURITY_ASSURANCE.md` and the accepted-risk register in `AUDIT_BRIEF.md` |
| Checking a deployment | `docs/DEPLOYMENTS.md` |
| Reporting a vulnerability | `SECURITY.md`. Please do not open a public issue. |

---

The rest of this README is written for reviewers and operators.

`LockdownTimelock` is the production dual-interface Safe guard. It inherits the
concrete `Lockdown` base, which provides the no-timelock lockdown/recovery
primitive and is tested directly.

- `ITransactionGuard` protects normal Safe owner transactions.
- `IModuleGuard` protects Safe module transactions introduced in Safe v1.5.0.

The goal is a credible anti-coercion primitive: if a lockdownSigner wallet triggers a
lockdown, funds cannot move through owner or module paths until the configured
lockdown period and recovery delay expire, after which the Safe auto-resumes to
normal operation (purely time-based; there is no explicit resume call and no
`Resumable` state).

## Compatibility and assumptions

These constraints are structural, not roadmap items. State them in any
serious conversation about the product:

1. **Safe v1.5.0 required.** The design depends on the module guard
   (`setModuleGuard`), introduced in Safe v1.5.0. On earlier versions the
   module path can bypass any transaction guard, so neither the lockdown
   freeze nor the timelock can be enforced. The contract cannot protect a
   v1.4.1 Safe.
2. **Launch networks are selected by capability, not by brand.** The
   Solidity contracts are chain-agnostic. A network is eligible for launch
   only when Safe publishes a canonical v1.5.0 deployment and Transaction
   Service support, and Runtime Capital has completed the per-chain manifest,
   bytecode/codehash, source-verification, and end-to-end operator checks.
   The final release manifest is the authoritative supported-network list.
3. **Lockdown installs only on an already-v1.5.0 Safe.** A Safe on v1.4.x
   must be migrated in a separate product flow before Lockdown installation.
   The v1.4.x -> v1.5.0 singleton upgrade is never bundled into the Lockdown
   installation transaction and is outside this repository and its Solidity
   audit scope.
4. **Three install slots per Safe.** Lockdown occupies the transaction-guard
   slot (`setGuard`), the module-guard slot (`setModuleGuard`), AND the
   fallback-handler slot (`setFallbackHandler`, a `LockdownFallbackHandler`
   bound to the singleton. Its ERC-1271 surface is disabled unless the Safe
   opts in with `setErc1271Allowed(true)`, and frozen during an incident
   either way; for an opted-in Safe, signatures and approvals produced BEFORE
   the incident remain valid - see the accepted-risk register in
   `AUDIT_BRIEF.md`).
   `initialize` reverts unless all three are wired to the singleton
   / its handler. Lockdown is therefore mutually exclusive with any other guard
   (Safenet, Fiducia, Policy Engine, Kleidi, Optimism TimelockGuard, a future
   on-chain Safe Shield guard) and with any custom fallback handler. Which
   modules, owner types and extensions can coexist with it is set out in
   `docs/COMPATIBILITY.md`.
5. **The timelock bypasser is a trusted fast lane.** `bypassTimelock` is
   restricted to a per-Safe allowlist. Any service using that authority must
   simulate and policy-check the full transaction off-chain before bypassing;
   such a service is separate from this open-source repository and outside the
   Solidity audit scope. The bypasser
   can fast-track either
   by calling `bypassTimelock` for a specific hash, or by submitting the
   `execTransaction` itself (the guard skips the delay inline when the submitter
   is an allowlisted bypasser); both require the per-Safe allowlist. On-chain,
   the bypasser sees only the hash: HSM compromise equals full owner-path bypass
   authority. The module path has no bypass in any state.

Installation and configuration are deliberately separate governance steps.
The first Safe transaction wires the three slots and calls `initialize`.
Signer provisioning, timelock activation, and bypasser policy are subsequent,
independently reviewed Safe transactions. An installed Safe must not be called
"armed" until the chosen follow-up configuration has executed and been
verified on-chain.

Prior-art comparison with Optimism's audited TimelockGuard/SaferSafes:
`docs/PRIOR_ART_SAFERSAFES.md`.

## Auditor Quick Start

```bash
cd safe-lockdown-guard
forge test          # deps are pinned submodules: OZ + safe-smart-account (src) + forge-std (tests)
scripts/contract-sizes.sh # artifact-derived runtime sizes; forge --sizes omits prod contracts here
```

For the standard local check (recommended before review):

```bash
make audit-check
```

For optional heavy tooling, if installed:

```bash
make audit-check-full
```

`make audit-check-full` runs Foundry tests/build/coverage, artifact-derived
runtime sizes, Sourcify rehearsal, Slither, Aderyn, Semgrep, Halmos, browser
smoke, Echidna, Medusa, and the mutation campaign. Current static analysis
output is triaged in `docs/STATIC_ANALYSIS_TRIAGE.md`: there are zero actionable
high/medium findings after triage. Aderyn's raw output contains one high
reentrancy detector class, documented as a false positive because all three
reported calls use the pinned Safe interface's `view`/`STATICCALL` surface.

The Safe integration suite (`test/integration/SafeIntegration.t.sol`, part of
`forge test`) deploys a real Safe v1.5.0 through the canonical Ethereum
mainnet `SafeProxyFactory`, installs `Lockdown` as both transaction guard and
module guard, then checks recovery refund denial and both Safe module entrypoints:
`execTransactionFromModule` and `execTransactionFromModuleReturnData`.

For optional targeted mutation testing:

```bash
make mutation-gambit
```

This requires a local Gambit install. See `docs/GAMBIT_MUTATION_PLAN.md`.

For build reproducibility:

```bash
make build-info
make sourcify-rehearsal
```

This is documented in `docs/BUILD_REPRODUCIBILITY.md`.

For optional Medusa and Semgrep passes:

```bash
make medusa
make semgrep
```

See `docs/MEDUSA.md` and `docs/SEMGREP.md`.

For lifecycle UI, open `deploy/lockdown-lifecycle.html` locally. The UI contains no private
defaults, diagnoses existing Safes, and exports Safe Transaction Builder JSON
for Safe{Wallet}.

## Tooling Requirements

Required:

- Foundry (`forge`, `cast`)

Optional:

- Slither (`slither`)
- Aderyn (`aderyn`)
- Gambit (`gambit`)
- Medusa (`medusa`)
- Semgrep (`semgrep`, or `uvx semgrep`)
- Docker (for Echidna via `trailofbits/echidna`)
- Node.js (for deployment HTML bytecode consistency checks)

No npm, pnpm, or yarn installation is required. The contract's external Solidity
dependencies are the pinned OpenZeppelin Contracts submodule (MIT) and the pinned
safe-smart-account submodule (LGPL-3.0, used for the Safe v1.5.0 interfaces,
`Enum`, `MultiSendCallOnly`, and the Safe-derived fallback-handler surface).
The test suite additionally uses `forge-std` (MIT OR Apache-2.0). All are
vendored as git submodules.

This repository uses a mixed-license model: Runtime Capital original code is MIT,
while `src/handlers/LockdownFallbackHandler.sol` is LGPL-3.0-only because it is
derived from Safe's LGPL fallback handler. See `LICENSING.md`.

The compiler profile is pinned in `foundry.toml`:

- Solidity `0.8.35`
- EVM `prague`
- optimizer enabled, `200` runs
- `via_ir = true`

## Design summary

- Lockdown is triggered by a 1-of-N registered ERC-7913 `bytes` lockdown signer
  (a 20-byte EOA/ERC-1271 address, or `verifier || key`).
- A Lockdown-protected Safe must not be the sole ERC-1271 panic identity of another Safe: its own incident handler intentionally freezes ERC-1271, creating a correlated liveness dependency. Keep an independent panic identity.
- Lockdown blocks Safe executions whose pre-hook begins after the incident transition; it cannot interrupt later instructions in the same atomic EVM call tree that invokes `triggerLockdown` after its pre-hook.
- Lockdown duration is configured at deployment and can be changed later by Safe
  quorum only while the guard is in normal mode.
- Recovery stays active after expiry and for the configured `resumeDelay`,
  after which the Safe auto-resumes to normal (time-based; no resume call).
- Safe modules are blocked during lockdown and recovery.
- Module `DelegateCall` is allowed only to canonical `MultiSendCallOnly`,
  parsed with the same recursive check as the owner path but with
  guard-configuration calls disabled, so any call targeting the singleton is
  denied at every depth (a module can never administer the guard); any other
  `DelegateCall` is denied.
- Owner-path arbitrary `DelegateCall` is denied.
- Owner-path canonical `MultiSendCallOnly` is allowed in normal mode. The
  parser recurses into nested `MultiSendCallOnly` delegatecalls, rejects any
  delegatecall to a non-canonical target, and enforces the
  `setFallbackHandler` binding check at every depth. Inner `CALL`s to the
  Safe, the singleton, or `address(0)` (normalised to the Safe) are
  intentionally allowed; they remain Safe-quorum-gated and timelocked by the
  scheduled outer `safeTxHash`.
- During recovery, the owner path is intentionally narrow: empty Safe self-call
  nonce burns, `swapOwner` toward a pre-registered `recoveryOwnerAllowlist`
  address, `disableModule`, and `removeLockdownSigner`. `addOwner`,
  `removeOwner`, `changeThreshold`, and lockdown signer additions/rotations are
  rejected during recovery. Safe refund
  fields must also be zero during recovery, so value cannot leak through Safe
  gas refunds.

## Files

- `AUDIT_BRIEF.md` - the brief handed to the auditor: scope, threat model,
  invariants and the accepted-risk register. Its "audit candidate" wording
  describes the code at the audited commit.
- `audits/` - the Nethermind NM-1060 final report and its checksum.
- `docs/DEPLOYMENTS.md` - deployed addresses, code hashes and the recipe to
  recompute them.
- `docs/DESIGN_DECISIONS.md` - concise record of deliberate choices and
  accepted v1.0.0 limitations.
- `SECURITY_ASSURANCE.md` - assurance index, and the checks an operator should
  complete before putting material funds behind the guard.
- `src/LockdownTimelock.sol` - the deployed singleton, with optional timelock.
- `src/Lockdown.sol` - concrete lockdown-only base inherited by
  `LockdownTimelock`.
- `test/Lockdown.t.sol` - Foundry tests.
- `test/LockdownTimelock.t.sol` - V1 timelock, bypass, sweep, and stale-ticket
  tests.
- `test/verifiers/*.t.sol` - verifier unit tests for Password and WebAuthn;
  the native EOA / secp256k1 identity path is tested in `test/Lockdown.t.sol`.
- `test/echidna/EchidnaLockdown.sol` - Echidna stateful property harness.
- `specs/SPEC_V1.md` - current implementation brief and invariants.
- `docs/V1_REVIEW_PROMPT.md` - brief for an independent reviewer.
- `docs/STATIC_ANALYSIS_TRIAGE.md` - per-finding Slither/Aderyn triage.
- `docs/V1_HARDWARE_WALLET_UX.md` - recovery signing risks and operator
  verification checklist.
- `docs/V1_USER_SCENARIOS.md` - who-does-what during supported lifecycle
  scenarios.
- `docs/BUILD_REPRODUCIBILITY.md` - build-info and Sourcify verification gate.
- `docs/clear-signing/` - ERC-7730 v2 calldata and EIP-712 descriptor templates.
- `docs/GAMBIT_MUTATION_PLAN.md` - optional targeted mutation-testing plan.
- `docs/PRIOR_ART_SAFERSAFES.md` - deep comparison with Optimism's audited
  TimelockGuard/SaferSafes, borrowed patterns, and Spearbit-finding triage.
- `docs/MEDUSA.md` - optional Medusa fuzzing workflow.
- `docs/SEMGREP.md` - optional Semgrep registry + custom rules workflow.
- `config/wallet-addresses.template.json` - public schema for local deployment
  addresses. Real addresses belong in `config/wallet-addresses.local.json`,
  which is gitignored.
- `deploy/lockdown-lifecycle.html` - public static lifecycle helper.
- `scripts/audit-check.sh` - one-command local verification.
- `scripts/preflight-install-v1.sh` - read-only on-chain pre-install verifier;
  run before signing `setGuard + setModuleGuard + setFallbackHandler`.
  `--snapshot-out <file>` records owners, threshold and enabled modules.
- `scripts/verify-install-v1.sh` - read-only on-chain post-install verifier.
  `--snapshot <file>` FAILs if the install changed owners, threshold or
  modules; a dormant install (no signers) FAILs unless `--allow-dormant`.
- `scripts/operator-e2e-anvil.sh` (`make operator-e2e`) - runs both scripts
  end to end against real Safe v1.5.0 + Lockdown bytecode on a local anvil.
- `scripts/package-audit.sh` - optional utility to produce a clean source snapshot (excludes generated artifacts and local-only files).

Deployment helper frontends under `deploy/*.local.*` are intentionally ignored
because they can contain environment-specific wallet labels, Safe addresses,
salts, and calldata. `deploy/README.md` documents the convention.

The git repository itself is the audit handoff. A `scripts/package-audit.sh` utility
exists for anyone who wants a clean filesystem snapshot without the `.git` directory
or local ignored files; it is not required for review.
