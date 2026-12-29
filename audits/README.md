# Audits

## Nethermind Security, NM-1060 (final report, 30 October 2026)

| | |
|---|---|
| File | [`NM_1060_Runtime_FINAL.pdf`](NM_1060_Runtime_FINAL.pdf), published unchanged |
| SHA-256 | `7b9cc695c56635f0b829a31829ec0f979a0d8739d2c3e7bc21582bc5315e353a` |
| Auditor | Nethermind Security |
| Type | Security review, manual analysis plus automated tools |
| Initial report | 19 October 2026, initial commit `8dbdb0c` (tag `v1.0.0-audit-candidate.3`) |
| Final report | 30 October 2026, final commit `bc419b59cf75f066935934d6c6baafc7d170ced3` (tag `v1.0.0-audit-nethermind`) |
| Scope | 10 Solidity files, 1,086 lines of code (report section 2) |
| Findings | 8: 0 Critical, 0 High, 1 Medium, 6 Low, 1 Informational |
| Status | 5 Fixed, 3 Acknowledged, 0 Unresolved |

Check the file you downloaded:

```bash
sha256sum audits/NM_1060_Runtime_FINAL.pdf
```

### Findings

| # | Finding | Severity | Status |
|---|---|---|---|
| 6.1 | A coerced owner quorum can bypass the timelock through ERC-1271 signatures | Medium | Fixed |
| 6.2 | An enabled module can disable the lockdown guard by adding itself as an owner | Low | Acknowledged |
| 6.3 | A locked guardian Safe cannot sign triggers for the Safes it protects | Low | Acknowledged |
| 6.4 | Drill signatures produced with `testSigner(...)` remain valid triggers | Low | Fixed |
| 6.5 | Module tickets scheduled before an incident remain executable after recovery | Low | Acknowledged |
| 6.6 | Module tickets used at zero delay are not consumed and can be executed again | Low | Fixed |
| 6.7 | Trigger signatures can be replayed against a second identity that wraps the same key | Low | Fixed |
| 6.8 | The documented worst-case freeze bound does not account for re-triggers during Recovering | Info | Fixed |

The three acknowledged findings are accepted residual risks with operator
obligations. They are described in the report and in the accepted-risk register
of [`AUDIT_BRIEF.md`](../AUDIT_BRIEF.md).

### What the audit covers, and what it does not

- The audit covers the Solidity contracts under `src/` at the final commit. The
  report's file table lists 10 files. `src/base/Erc1271Policy.sol` (39 lines,
  the per-Safe ERC-1271 opt-in flag) is absent from the initial commit and
  present in the final commit; it is not a row of that table.
- The deployed contracts are built from the final commit. See
  [`docs/DEPLOYMENTS.md`](../docs/DEPLOYMENTS.md) for the addresses, the code
  hashes and a recipe to recompute them.
- Scripts, the HTML helpers under `deploy/`, documentation, and any hosted
  service that uses these contracts are outside the audit scope.
- Notes written after the final report are in
  [`docs/POST_AUDIT_NOTES.md`](../docs/POST_AUDIT_NOTES.md).
