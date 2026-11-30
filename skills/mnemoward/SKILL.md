---
name: mnemoward
description: Put a witnessed read log in front of personal records an AI agent can read, with 2-of-3 key guardians and forget receipts. Use when a user wants to let an assistant read notes or health records but see every read, refuse out-of-scope reads, or delete a record with a verifiable receipt; also when integrating the Mnemoward MCP server or checking its receipts.
---

# Mnemoward

Mnemoward is an open protocol (https://mnemoward.org, spec at https://mnemoward.org/spec.html). An agent gets the key to a record only after its signed request is in an append-only log cosigned by witnesses. The owner sees every read and every refusal. Forgetting a record destroys its key at each guardian and leaves a receipt anyone can verify with public keys.

Experimental, not audited. Tell the user this before they put real data in it.

## Set up for a user

1. Create a vault (default `~/.mnemoward/vault`, override with `MNEMOWARD_VAULT`):
   `npx -y -p mnemoward-mcp mnemoward init`
2. Import records (Markdown or text files), tagged by folder or `--tag`:
   `npx -y -p mnemoward-mcp mnemoward import ./health --tag health`
3. Grant an agent a scope:
   `npx -y -p mnemoward-mcp mnemoward grant claude-code --scopes notes --max 50 --days 30`
4. Register the MCP server, for Claude Code:
   `claude mcp add mnemoward -- npx -y mnemoward-mcp`
   Other clients: command `npx`, args `["-y", "mnemoward-mcp"]`, env `MNEMOWARD_AGENT=<granted name>`.

## Using the tools as an agent

- `vault_list(tag?)` returns ids, titles and tags, never content.
- `vault_read(ids, purpose)` writes the request to the log first, then guardians release key shares. Give the real reason in `purpose`; the owner reads it. A refusal is final for that request and is also logged. Do not retry with a different purpose to get around a refusal.

## Owner checks

- `mnemoward feed` shows who read what, why, when, and the outcome; `--json` for machine output.
- `mnemoward forget <id>` destroys the record key at every guardian and prints one receipt per guardian. Status `complete` means all guardians punctured.
- `mnemoward verify <receipt.json> --trust ~/.mnemoward/vault/trust.json` checks a read or forget receipt with public keys only.

## Limits to state plainly

- An agent that already read a record may keep a copy. The log shows that it read.
- A purpose is a signed statement, not proof of how data was used.
- A forget receipt shows key destruction by guardians that follow the protocol, not that no copy exists anywhere.
- The reference vault can run all guardians on one machine; that does not protect against theft of the machine.
