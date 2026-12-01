# AGENTS.md

Instructions for coding agents working in this repository or integrating Mnemoward into another project.

## What this is

Mnemoward is a protocol and a reference implementation in plain Node.js (no dependencies). An AI agent gets the key to a personal record only after its signed read request is in an append-only Merkle log cosigned by witnesses. Keys are split 2-of-3 across guardians. Forgetting a record punctures each guardian's key tree and logs a signed statement (a forget receipt).

Spec: `SPEC.md`. Site: https://mnemoward.org. Live dev log: https://mnemoward.org/log/dev/checkpoint.

## Layout

- `src/merkle.js` RFC 9162 tree and proofs. `src/note.js` C2SP signed notes, checkpoints, cosignatures.
- `src/keytree.js` puncturable GGM key tree. `src/shamir.js` Shamir over GF(256).
- `src/parties.js` log, witness, guardian, threshold gate, agent, auditor, receipt verification.
- `src/remote.js` client for a remote Tessera log.
- `mcp/server.js` MCP server (stdio). `mcp/cli.js` owner CLI. `mcp/vault.js` persistent state.
- `bin/` npm entry points (`mnemoward-mcp`, `mnemoward`).

## Commands

```
node demo.js            # 16 protocol scenarios, exit 0 when all behave as expected
node test.js            # Merkle proofs
node test_keytree.js    # key tree
node test_c2sp.js       # C2SP formats, RFC 6962 vectors
node mcp/test_mcp.js    # MCP server end to end
npm test                # all of the above
```

Run the full set before any commit. Node 20 or later. Do not add npm dependencies.

## Invariants you must not break

1. No key, share or plaintext leaves a guardian before the request is included in the log under a checkpoint the guardian verified. In strict mode the checkpoint carries k witness cosignatures. Refusals are logged too.
2. Policy (grant, scope, expiry, quota) is checked after log inclusion, never before, so that refused attempts stay visible.
3. Before any release in threshold mode a guardian applies all forget statements from other guardians found in the log. This closes the attack Tamarin found (SPEC section 7). Do not remove or reorder it.
4. A forgotten leaf can never be derived again. `KeyTree.puncture` removes the covering node and keeps only siblings; leaf indexes are never reused.
5. Log entries contain hashes and data encrypted to the owner's audit key. Never put titles, record text or purposes in clear into the log.
6. Receipts must verify with public keys only (`trust.json`), without access to the vault.
7. The agent side of the MCP server exposes only `vault_list` and `vault_read`. Grant, revoke, forget and the feed stay in the owner CLI.

## Integrating Mnemoward in front of your own data

1. `npx -p mnemoward-mcp mnemoward init` then `mnemoward import <folder> --tag <tag>`.
2. `mnemoward grant <agent-name> --scopes <tags> --max N --days D`.
3. Register the server with your MCP client, for example `claude mcp add mnemoward -- npx -y mnemoward-mcp`. Set `MNEMOWARD_AGENT` to the granted agent name.
4. The owner checks `mnemoward feed` and verifies receipts with `mnemoward verify <receipt.json> --trust <trust.json>`.

## What not to claim

Do not describe forget receipts as proof that data no longer exists anywhere. They show that guardians following the protocol destroyed their key material. A purpose in a request is the agent's signed statement, not proof of use. The project is experimental and not audited.
