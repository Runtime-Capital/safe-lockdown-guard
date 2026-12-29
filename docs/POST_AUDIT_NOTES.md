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

## Post-audit notes

None at this time.

## Reporting

If you think any statement on this page is wrong or incomplete, see
`SECURITY.md`. There is no bug bounty program at this time.
