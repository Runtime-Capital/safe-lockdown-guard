# Known limitations and post-audit notes

This page lists what a user or a researcher should know beyond the audit report:
the limits the design accepts on purpose, and what was learned after the final
report of 30 October 2026. It is updated when there is something to add.

The deployed contracts are built from the audited final commit
(`bc419b59cf75f066935934d6c6baafc7d170ced3`, tag `v1.0.0-audit-nethermind`). No
contract code has changed since the audit. The contracts cannot be upgraded: a
code change would be a new singleton at a new address, announced as a new
release, and each Safe would choose whether to move to it.

## Limits accepted by design

These are stated in full in the accepted-risk register of `AUDIT_BRIEF.md` and
in `docs/V1_NON_GOALS.md`. The ones that matter most in practice:

- **A quorum that is already hostile before any freeze is out of scope.** The
  guard gives a coerced party one move, the freeze. It does not protect a Safe
  whose owner quorum is controlled by an attacker and where nobody triggers the
  freeze.
- **Without a timelock there is no reaction window.** With `timelockDelay = 0` a
  coerced quorum can move funds in one transaction, before anyone freezes. The
  timelock is what guarantees a window.
- **An enabled module keeps the authority the Safe gave it** (audit finding 6.2,
  acknowledged). A module is frozen during an incident and can never administer
  the guard directly, but outside an incident it can change the owner set, and
  an owner it adds has owner powers. Enable only modules you trust, and prefer a
  timelock when a module can rotate owners.
- **Module tickets scheduled before an incident are executable again after it**
  (finding 6.5, acknowledged). During recovery, disable the module or let the
  ticket expire.
- **A Lockdown-protected Safe must not be the only panic signer of another
  Safe** (finding 6.3, acknowledged): its own incident freezes its signatures.
- **ERC-1271 signatures are off by default** (finding 6.1, fixed). A Safe that
  turns them on while using a timelock accepts that an off-chain signature
  (permit, order, typed message) settles without the timelock window.
- **The timelock bypasser is fully trusted.** An allowlisted bypasser can release
  any owner transaction without delay. The contract sees only a hash.
- **Installation is checked at `initialize`, not continuously.** If the owners
  later remove one of the three slots, the guard no longer protects that path.
  `scripts/verify-install-v1.sh` checks the slots of a given Safe.
- **A freeze cannot interrupt the transaction it is triggered in.** It blocks
  Safe executions that start after it.
- **Safe v1.5.0 only.** Earlier Safe versions have no module guard.

## Post-audit note 1: install the guard and call `initialize` in one transaction

Published: 2026-12-30. Applies to: the audited and deployed code.

This note is written by the project team. It is not a statement by the auditor
and it does not report a new vulnerability. Finding 6.6 of the audit report is
fixed as the report states, and nothing here changes that.

**Summary.** The behaviour described below is identified and expected. It
follows from a deliberate design choice: before `initialize`, the owner path is
fail-open so that an install cannot brick a Safe. It cannot be used by an
outsider, nor by a coercer who arrives after the Safe is installed and
initialised, and it does not weaken a freeze. Only the Safe's own owner quorum
can use it, at install or reinstall time, when that quorum is choosing the
configuration anyway.

**The rule.** Install the guard and call `initialize` in a single transaction,
and read that batch before signing. The batch should contain the three slot
calls (`setGuard`, `setModuleGuard`, `setFallbackHandler`), `initialize`,
optionally `setErc1271Allowed` and `setTimelockDelay`, and nothing addressed to
the singleton's guard hooks. A Safe installed that way, and whose guard stays
installed, cannot hold the kind of ticket described below: for zero risk, do
everything in that one transaction. The install flow of Kidnapping Guard, the
hosted product built on these contracts, builds that single batch. The install
batch built by `deploy/lockdown-lifecycle.html` has that shape. This is the same
obligation as for finding 6.2: never leave a Safe uninitialised with the guard
set, and treat the install transaction as the root of trust for everything that
follows.

The rest of this note gives the exact mechanism and a check. It is mainly for
readers who rely on a Safe that someone else installed.

**What the code does.** The module post-hook `checkAfterModuleExecution`
(`src/LockdownTimelock.sol:343-347`) gives a module timelock ticket back when a
module call fails, so that the call can be retried without waiting again (this
is part of the fix for finding 6.6). The hook writes only to the entry of the
Safe that calls it, and only while that Safe's timelock is active. It is meant
to be called by the Safe's own module execution and by nothing else, as the
comment above it in the audited source says.

**What enforces that.** Once a Safe is initialised and has the guard installed,
the Safe cannot call the hook as a transaction target: the owner path rejects it
at every MultiSend depth (`GuardHookSelfCallDenied`, `src/Lockdown.sol:449`),
the module path cannot call the singleton at all (`ModuleCallToSingletonDenied`,
`src/Lockdown.sol:458`), and no other account can write to that Safe's entry.

**Where it does not apply.** That rejection is made by the transaction guard, so
it does not apply to a transaction executed while the guard is not checking the
owner path:

- before `initialize`, where the owner path is deliberately fail-open so that an
  install cannot brick a Safe (`src/Lockdown.sol:334-335`), which includes the
  install transaction itself;
- while the Safe's transaction guard slot is empty, for example after an
  uninstall and before a reinstall.

In those two situations the Safe's own owner quorum can call the hook directly
and leave a module ticket that is executable without the delay.

**Who can do this, and what it gives.** Only the Safe's owner quorum, at the
Safe's threshold, and only in a situation where that quorum is not constrained
by the guard anyway: it is choosing the configuration, and could as well set no
timelock, enable any module or move the funds. An outsider, another Safe, a
module or a panic signer cannot. A coercer who arrives after the Safe is
installed and initialised has no route to it. It does not weaken a freeze: the
module path is closed during lockdown and recovery whatever tickets exist
(`src/Lockdown.sol:380-384`).

What it does affect is one assumption a later reader might make: "on this Safe,
every module transaction waited the delay". A Safe whose install or reinstall
transaction was built to include such a call can hold a ticket for one exact
module transaction (module, target, value, data, operation) that the Safe's
module can execute once in Normal state without waiting. This matters to
someone who relies on a Safe that other people installed.

**How to check a Safe.** Every such write emits
`TicketRestored(safe, ticketKey, executableAt)` on the singleton. A legitimate
`TicketRestored` always sits in a transaction where the same Safe also emitted
`ExecutionFromModuleFailure`. A `TicketRestored` for your Safe without that,
in particular inside the install or reinstall transaction, is a ticket that did
not wait the delay. The module transaction hash is in the calldata of the call
that created it, and the owners can remove the ticket with
`cancelModuleTransaction(hash)`.

**Status.** Accepted as outside the supported threat model, which starts from a
Safe installed by its own honest quorum. A hardening that ties the hook to the
module execution that precedes it has been written and reviewed internally. It
is not part of the audited release and is not deployed; it would ship only with
a future singleton version, after an audit of that version.

## Reporting

If you think any statement on this page is wrong or incomplete, see
`SECURITY.md`. There is no bug bounty program at this time.
