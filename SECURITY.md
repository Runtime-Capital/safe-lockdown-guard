# Security Policy

## Supported version

The supported release is `v1.0.0`: the audited commit
`bc419b59cf75f066935934d6c6baafc7d170ced3` (tag `v1.0.0-audit-nethermind`) and
the contracts deployed from it, listed in `docs/DEPLOYMENTS.md`. Earlier tags
and commits are not supported releases.

The deployed contracts cannot be upgraded. A fix to contract code would be
published as a new release with a new singleton address, and each Safe would
choose whether to move to it.

## Reporting a vulnerability

Email `contact@runtime-guard.io` with the subject `safe-lockdown security
report`. Do not open a public issue or disclose the report publicly until a
coordinated disclosure date has been agreed.

Please include:

- the affected commit, tag, contract, and function, or the deployed address;
- impact and realistic preconditions;
- reproducible steps or a minimal proof of concept;
- any suggested mitigation;
- a safe way to contact you for follow-up.

We will acknowledge receipt, validate the report, and coordinate remediation
and disclosure. Never include live private keys, seed phrases, credentials, or
production secrets in a report.

## Bug bounty

There is no bug bounty program at this time. We cannot promise a reward for a
report.

## Scope

In scope: the Solidity contracts under `src/` at the supported release, and the
contracts deployed from it.

Before reporting, please check the audit report (`audits/`), the accepted-risk
register in `AUDIT_BRIEF.md` and `docs/POST_AUDIT_NOTES.md`: a behaviour listed
there is known. A new way to reach it, or a reason it is worse than described,
is still worth a report.

Hosted services that use these contracts, such as the Kidnapping Guard product
at <https://www.runtime-guard.io>, are separate software. Report issues in them
to the same address; they are not covered by the contract audit.
