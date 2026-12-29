# Deployments

The contracts below are the public deployment of the audited release, tag
`v1.0.0-audit-nethermind`, commit `bc419b59cf75f066935934d6c6baafc7d170ced3`.
The same five contracts sit at the same addresses on Ethereum mainnet and on
Sepolia. `deploy/manifest.json` carries the same data in machine-readable form.

The `main` branch differs from that tag only in documentation and in
`deploy/manifest.json`. No contract, test, script or build setting has changed:

```bash
git diff --stat v1.0.0-audit-nethermind origin/main -- src test script lib foundry.toml remappings.txt .gitmodules
```

prints nothing.

Nobody holds a privileged role on any of them: there is no owner, admin, pauser,
proxy or upgrade path, and the deployer account has no power after deployment.
A new version would be a new singleton at a new address, adopted Safe by Safe
through the Safe's own `setGuard`.

## Ethereum mainnet (chain 1)

| Contract | Address | Runtime code hash (`EXTCODEHASH`) |
|---|---|---|
| `LockdownTimelock` (the singleton) | `0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943` | `0x68f321d52dbbdf60086c0ebd82b361e641e82d2b94027202bf20f3102276bf78` |
| `LockdownFallbackHandler` | `0x13B0b381bF70a0bF27259E551fd08730b676b297` | `0x00a955092aa8310ab3d4b5f230183d7711a0e43227b722f888ed0c9230f4ef55` |
| `PasswordVerifier` | `0x34891bA9aCA4D821e4c12BB47a086dd7D75aCF75` | `0xe88a1778ac459aa56ca7b116159d700ad0b04a87a6b8a90cbf3b0b22c8caf70f` |
| `WebAuthnVerifier` (user verification required) | `0xDf87F8917334312ba08A5A8243b414e21354Cd47` | `0x32519c29c0bda93d04c641eeefcb1866c1e5f0168051be6783899f10753fae97` |
| `WebAuthnVerifierNoUV` (user presence only) | `0xe127986375CE4ec7b56e6BEE9AEf0744EB9B7d0d` | `0xf57e2dcde2108f272f43c4620c56a6780eba4e735a41aaac49fcfa249443c1d2` |

Singleton and handler deployed at block 26430276.

## Sepolia (chain 11155111, test network)

| Contract | Address | Runtime code hash (`EXTCODEHASH`) |
|---|---|---|
| `LockdownTimelock` (the singleton) | `0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943` | `0xf2652fa635677cb13a3e62f16bc050d8c0b0ee5d63fd9a44116b0607ffb3ef3a` |
| `LockdownFallbackHandler` | `0x13B0b381bF70a0bF27259E551fd08730b676b297` | `0x00a955092aa8310ab3d4b5f230183d7711a0e43227b722f888ed0c9230f4ef55` |
| `PasswordVerifier` | `0x34891bA9aCA4D821e4c12BB47a086dd7D75aCF75` | `0xe88a1778ac459aa56ca7b116159d700ad0b04a87a6b8a90cbf3b0b22c8caf70f` |
| `WebAuthnVerifier` (user verification required) | `0xDf87F8917334312ba08A5A8243b414e21354Cd47` | `0x32519c29c0bda93d04c641eeefcb1866c1e5f0168051be6783899f10753fae97` |
| `WebAuthnVerifierNoUV` (user presence only) | `0xe127986375CE4ec7b56e6BEE9AEf0744EB9B7d0d` | `0xf57e2dcde2108f272f43c4620c56a6780eba4e735a41aaac49fcfa249443c1d2` |

Singleton and handler deployed at block 12245180.

The singleton's code hash differs between the two chains because its runtime
embeds the chain id (see "Immutables" below). Every other hash is identical on
both chains.

## Canonical Safe v1.5.0 contracts these depend on

Same addresses and code hashes on both chains.

| Contract | Address | Runtime code hash |
|---|---|---|
| `MultiSendCallOnly` (constructor argument of the singleton) | `0xA83c336B20401Af773B6219BA5027174338D1836` | `0xcdbdcec38d2f1c7d961b0029ff8416b7e86e9974d6f0e9c9580c7d17fcfb6663` |
| `Safe` singleton v1.5.0 | `0xFf51A5898e281Db6DfC7855790607438dF2ca44b` | `0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2` |

## Constructor arguments and immutables

| Contract | Constructor | Argument used |
|---|---|---|
| `LockdownTimelock` | `constructor(address multiSendCallOnly)` | `0xA83c336B20401Af773B6219BA5027174338D1836` |
| `LockdownFallbackHandler` | `constructor(StateMachine lockdown)` | `0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943` (the singleton) |
| `PasswordVerifier`, `WebAuthnVerifier`, `WebAuthnVerifierNoUV` | none | none |

The three verifiers have no constructor, no immutable and no storage. Their
deployed code is exactly the build artifact, on every chain.

The singleton and the handler store immutables in their runtime code, so their
deployed code is the build artifact with those values written in:

- `LockdownTimelock`, eight immutables: `MULTI_SEND_CALL_ONLY`, and the seven of
  OpenZeppelin `EIP712("RuntimeLockdown", "1.0.0")`: the cached domain
  separator, the cached chain id, the cached contract address, the hashed name,
  the hashed version, the name and the version. The domain separator, chain id
  and contract address depend on where the contract is deployed, which is why
  the mainnet and Sepolia hashes differ.
- `LockdownFallbackHandler`, one immutable: `LOCKDOWN`, the singleton address.

## Verify the deployed bytecode yourself

You need [Foundry](https://getfoundry.sh) (`forge`, `cast`, `anvil`) and `jq`.
The recipe does not rely on a block explorer's "verified" mark or on any
service run by us. It was last run with forge 1.7.1; the compiler (solc 0.8.35)
and its settings are pinned in `foundry.toml`.

### 1. Build the audited commit

```bash
git clone https://github.com/Runtime-Capital/safe-lockdown-guard
cd safe-lockdown-guard
git checkout v1.0.0-audit-nethermind
git rev-parse HEAD   # bc419b59cf75f066935934d6c6baafc7d170ced3
git submodule update --init --recursive
forge build src
```

`--recursive` is required. Foundry derives import remappings from every
directory under `lib/`, nested submodules included, and the remappings are part
of the metadata hash appended to the bytecode. A build without the nested
submodules compiles the same logic but ends with a different metadata hash, so
none of the hashes below would match.

Expected submodule commits:

| Path | Commit |
|---|---|
| `lib/forge-std` | `620536fa5277db4e3fd46772d5cbc1ea0696fb43` |
| `lib/openzeppelin-contracts` | `cab19933c33c2ad1d4c7a84864a3601dddfd16f3` |
| `lib/safe-smart-account` | `dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be` |

### 2. Verifiers: hash the artifact

```bash
cast keccak "$(jq -r .deployedBytecode.object out/PasswordVerifier.sol/PasswordVerifier.json)"
cast keccak "$(jq -r .deployedBytecode.object out/WebAuthnVerifier.sol/WebAuthnVerifier.json)"
cast keccak "$(jq -r .deployedBytecode.object out/WebAuthnVerifier.sol/WebAuthnVerifierNoUV.json)"
```

Expected: `0xe88a1778...caf70f`, `0x32519c29...3fae97`, `0xf57e2dcd...43c1d2`
(the full values are in the tables above).

### 3. Singleton and handler: run the constructor locally

The immutables depend on the chain id and on the contract's own address. The
simplest exact reproduction is to run the creation code at the deployed address
on a local chain with the right chain id: the call returns the runtime code that
a real deployment stores. Nothing is sent to a public network.

```bash
CHAIN_ID=1   # use 11155111 for Sepolia
SINGLETON=0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943
HANDLER=0x13B0b381bF70a0bF27259E551fd08730b676b297
MULTI_SEND_CALL_ONLY=0xA83c336B20401Af773B6219BA5027174338D1836
LOCAL=http://127.0.0.1:8546

anvil --chain-id "$CHAIN_ID" --port 8546 --silent &
ANVIL_PID=$!
sleep 2

SINGLETON_INIT="$(jq -r .bytecode.object out/LockdownTimelock.sol/LockdownTimelock.json)$(cast abi-encode 'c(address)' "$MULTI_SEND_CALL_ONLY" | cut -c3-)"
HANDLER_INIT="$(jq -r .bytecode.object out/LockdownFallbackHandler.sol/LockdownFallbackHandler.json)$(cast abi-encode 'c(address)' "$SINGLETON" | cut -c3-)"

cast rpc --rpc-url "$LOCAL" anvil_setCode "$SINGLETON" "$SINGLETON_INIT" > /dev/null
cast rpc --rpc-url "$LOCAL" anvil_setCode "$HANDLER" "$HANDLER_INIT" > /dev/null

echo "singleton $(cast keccak "$(cast call --rpc-url "$LOCAL" "$SINGLETON" 0x)")"
echo "handler   $(cast keccak "$(cast call --rpc-url "$LOCAL" "$HANDLER" 0x)")"

kill "$ANVIL_PID"
```

Expected with `CHAIN_ID=1`:

```text
singleton 0x68f321d52dbbdf60086c0ebd82b361e641e82d2b94027202bf20f3102276bf78
handler   0x00a955092aa8310ab3d4b5f230183d7711a0e43227b722f888ed0c9230f4ef55
```

Expected with `CHAIN_ID=11155111`:

```text
singleton 0xf2652fa635677cb13a3e62f16bc050d8c0b0ee5d63fd9a44116b0607ffb3ef3a
handler   0x00a955092aa8310ab3d4b5f230183d7711a0e43227b722f888ed0c9230f4ef55
```

### 4. Compare with the chain

Use an RPC endpoint you trust.

```bash
RPC=https://ethereum-rpc.publicnode.com   # or your own node
for a in 0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943 0x13B0b381bF70a0bF27259E551fd08730b676b297 0x34891bA9aCA4D821e4c12BB47a086dd7D75aCF75 0xDf87F8917334312ba08A5A8243b414e21354Cd47 0xe127986375CE4ec7b56e6BEE9AEf0744EB9B7d0d; do
  echo "$a $(cast codehash "$a" --rpc-url "$RPC")"
done
cast call 0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943 'MULTI_SEND_CALL_ONLY()(address)' --rpc-url "$RPC"
cast call 0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943 'VERSION()(string)' --rpc-url "$RPC"
cast call 0x13B0b381bF70a0bF27259E551fd08730b676b297 'LOCKDOWN()(address)' --rpc-url "$RPC"
```

Each hash printed by the chain must equal the hash you computed in steps 2 and
3. If one differs, do not use that address and please report it (see
`SECURITY.md`).

### Recorded result

On 2026-12-29 this recipe was run from a fresh clone of the tag with forge 1.7.1.
The build reproduced all five code hashes for both chains, and `cast codehash`
against public mainnet and Sepolia RPC endpoints returned the same values, along
with `VERSION() = "1.0.0"`, `MULTI_SEND_CALL_ONLY() = 0xA83c...1836` and
`LOCKDOWN() = 0x2fb4...A943`.

## Check a Safe that uses these contracts

`scripts/preflight-install-v1.sh` (before installing) and
`scripts/verify-install-v1.sh` (after) are read-only and bind every address to
its code hash through `deploy/manifest.json`:

```bash
scripts/verify-install-v1.sh --safe <safe> --singleton 0x2fb401E3Ec050aCa378f7F1aB4542B3A7198A943 \
  --rpc <rpc> --manifest deploy/manifest.json
```
