# Mnemoward v0.3: witnessed reads and verifiable key destruction for personal data

Status: draft, December 2026. Experimental. Not reviewed. Do not use for real data yet.

## 1. Problem

AI agents increasingly read personal memory: notes, diaries, medical records, messages. Today a person cannot check which agent read what, why, or whether a deleted record can still be opened. Where an access log exists, the service that reads the data also keeps the log, and it can edit it.

Mnemoward makes the decryption key for a record available only after the read request is in an append-only log that independent witnesses cosign and only the owner can fully read. Deletion ("forget") destroys the key and leaves a signed receipt in the same log.

Prior art: accountable decryption (Ryan 2017, [formalisation 2023](https://eprint.iacr.org/2023/1519)), Certificate Transparency ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)), puncturable encryption and GGM trees. The contribution here is the assembly, the formats and the placement in front of AI agents, not new primitives.

## 2. Properties

- **S1, no read without a trace.** If anyone recovers a record key, an earlier read request for that record, signed by some agent, is held by an honest witness. The owner's auditor will see it, or will obtain a transferable proof that the log equivocated.
- **T, threshold.** With n guardians and threshold t, fewer than t compromised guardians cannot release a key without a witnessed request.
- **F, forget.** After a forget is in the log, no request logged later opens the record while fewer than t guardians are compromised. The precise statement and its limit are in section 7.
- **Non-repudiation.** Every read and denied attempt is signed by the agent and logged.
- **Public verification.** Anyone can check read and forget receipts with public keys only.

Not provided: proof of how data was used (the purpose is signed and visible to the owner, but it is a statement, not evidence of what the agent did with the data); preventing an agent from copying what it already read (copying is attributed, not prevented); control over plaintext once it enters a model's context; real-time detection (the auditor syncs periodically, as in CT); hiding which record IDs are requested from the storage operator (planned: private information retrieval).

## 3. Parties

| Role | What it is | Trust |
|---|---|---|
| Owner | the person whose data it is | trusts itself |
| Guardian (Gate) | key holder; v0.3 uses n=3, t=2 (for example laptop, phone, server) | fewer than t are dishonest |
| Store | holds ciphertext (cloud, disk) | untrusted, sees only ciphertext |
| Log | append-only Merkle log operator | untrusted, may hide entries or equivocate |
| Witness | independent cosigners of checkpoints | fewer than k collude |
| Agent | the reader: AI agent, app, clinician | untrusted |
| Auditor | the owner's client that follows the log | trusts itself |

## 4. Data formats

All signed objects are canonical JSON (keys sorted recursively, close to RFC 8785). Binary values are base64url unless a C2SP format says otherwise. Wire identifiers keep the legacy `rm` prefix in v0.3.

### 4.1 Records and keys

- Each guardian i holds a puncturable key tree of depth 32 (section 6). A record gets a leaf number `leaf` (never reused).
- Record key DK is 32 random bytes. The record is `AES-256-GCM(DK, text, aad = id)`.
- DK is split with Shamir t-of-n over GF(256) (polynomial 0x11b). Share i is stored as `AES-256-GCM(K_i, share_i, aad = id + "#s" + i)` where `K_i = HKDF-SHA256(leaf_seed_i, "rec:" + id)`.
- The owner's device erases DK and the shares after writing. No party holds DK at rest.

### 4.2 Grant

`{agent_pub, enc_pub, scopes[], max_reads, expires}`, held by each guardian.

### 4.3 Read request and log entry

```
ReadRequest = {v: "rm0.1/read", agent, name, ids[], purpose, ts, nonce, log}
reqSig      = Sign(agent_key, canon(ReadRequest))
inner       = canon({request, reqSig})
Entry       = {v: "rm0.1/entry",
               rc:  SHA-256(inner),                                  // public commitment
               box: Seal(owner_audit_pub, inner, "readmark/v0.1/audit")}  // owner only
```

`Seal` is X25519 ephemeral-static, HKDF-SHA256 (salt = ephemeral public key, info as given), AES-256-GCM. Witnesses and third parties see only hashes and ciphertext.

### 4.4 Forget statement and entry

```
ForgetStatement = {v: "rm0.2/forget", gate, name, id, leaf, reason, ts,
                   before, after, frontier}
```

`before` and `after` are hashes of the sorted node identifiers of the guardian's key-tree frontier (never the seeds); `frontier` is its size. The guardian signs the statement and logs `{v: "rm0.2/forget", rc, box}` with info `readmark/v0.2/forget`.

### 4.5 Checkpoint (C2SP)

The log publishes a [C2SP signed note](https://c2sp.org/signed-note) checkpoint ([tlog-checkpoint](https://c2sp.org/tlog-checkpoint)):

```
mnemoward.org/log/dev
<tree size>
<root hash, standard base64>

— <log key name> <base64(keyID || Ed25519 signature)>
— <witness name> <base64(keyID || timestamp || signature)>
```

Witness cosignatures follow [tlog-cosignature](https://c2sp.org/tlog-cosignature) (`cosignature/v1`, type 0x04 Ed25519; type 0x06 ML-DSA-44 supported). Witnesses are fed via the [tlog-witness](https://c2sp.org/tlog-witness) `add-checkpoint` protocol with consistency proofs. Freshness is taken from cosignature timestamps: a verifier needs k cosignatures no older than `maxAge` (default 30 s). The log publishes at most one checkpoint every 10 s; a request logged between checkpoints is completed once the next checkpoint appears. Tiles are served per [tlog-tiles](https://c2sp.org/tlog-tiles).

Merkle tree: RFC 9162 (`leaf = SHA-256(0x00 || entry)`, `node = SHA-256(0x01 || L || R)`), inclusion and consistency proofs per sections 2.1.3 and 2.1.4. The implementation passes the transparency-dev/merkle test vectors and interoperates with golang.org/x/mod/sumdb/note and transparency-dev/formats.

### 4.6 Receipt

```
Receipt = {request | statement, sig, index, entry, checkpoint, inclusion[]}
```

A verifier checks: the signature on the request or statement; that `entry.rc` commits to it; inclusion of `entry` at `index` under the checkpoint root; the log signature; and a quorum of fresh witness cosignatures.

## 5. Read protocol

1. The agent builds and signs a ReadRequest, builds the Entry and submits it to the log.
2. The log appends it; witnesses cosign the next checkpoint only if it is consistent with what they saw before. On conflict they keep both signed checkpoints as evidence.
3. The agent obtains the checkpoint and inclusion proof and sends the receipt to each guardian.
4. Each guardian checks, in this fixed order: agent signature, timestamp freshness, nonce uniqueness; checkpoint signature and witness quorum; inclusion; that `rc` matches; that `box` decrypts under the owner audit key and equals the request; consistency with its previous view of the log; it applies peer forgets from the log (section 7); only then policy: grant, revocation, expiry, scopes, quota, and whether the record was forgotten.
5. If all pass, guardian i decrypts its share and seals it to the agent: `Seal(enc_pub, share_i, "readmark/v0.1/wrap:" + id + ":" + i)`.
6. The agent combines t shares into DK and decrypts the record.

Because the request is logged before policy is evaluated, denied attempts are also visible to the owner.

### 5.1 Read modes: strict and fast

Guardians run in one of two modes, chosen by the owner.

- **strict** (default). A guardian releases its share only on a checkpoint with k fresh witness cosignatures. Witnesses are asked to cosign at most once per 10 s (the rate agreed with the Witness Network), so a burst of reads waits for the next cosigning round.
- **fast**. A guardian also accepts a checkpoint signed by the log alone, as long as the request is included in it and every other check passes. It records the release (log index, checkpoint size and root) as *unwitnessed*. The owner's auditor later fetches the witnessed view and, for every unwitnessed release, checks a consistency proof from the release checkpoint to a witnessed checkpoint that covers it. A consistent one confirms the release; an inconsistent one is an alarm (the log showed the guardian a split view); no witnessed checkpoint within a grace period (60 s by default) is a warning.

Trade-off. Strict prevents a read that witnesses never saw. Fast only detects it afterwards: a log operator that equivocates can get a key released for a request the public log never shows, and the owner learns this at the next audit, together with transferable evidence (two log-signed checkpoints that are not consistent). Fast never weakens policy, forget or the threshold: scopes, revocation and forgotten records are checked the same way, and fewer than t compromised guardians still cannot release anything. A fast receipt carries a log-only checkpoint; it becomes verifiable by third parties once `witnessReceipt` swaps in a witnessed checkpoint.

Measured against the live log (Tessera in Frankfurt, client in Cyprus, median of 5 reads, 1 December 2026):

| Reads | strict | fast |
|---|---|---|
| 12 s apart | 1.35 s | 1.27 s |
| every 2 s | 8.2 s | 1.27 s |

Most of the remaining 1.3 s is the log's own sequencing (it integrates new entries once a second) and one round trip. Before this change the client opened a new process and TLS connection per HTTP request and the log published once per 10 s; reads then took 2.8 s when spaced and 9.6 s in bursts.

## 6. Forget module

- Key tree: GGM. A node seed s has children `HMAC-SHA256(s, "L")` and `HMAC-SHA256(s, "R")`. Depth 32 (about 4 billion records).
- A guardian stores a frontier: a set of node seeds whose subtrees cover every live leaf. To forget a leaf it removes the covering node and inserts the siblings along the path down to that leaf. No stored seed then derives the forgotten leaf without inverting HMAC; every other leaf derives exactly the same key as before.
- Cost: frontier size at most (punctures × depth). Measured: 1000 forgets out of 5000 records give 1774 seeds (55 KB); a puncture takes about 8 µs and a key derivation about 4 µs.
- Each guardian punctures its own tree, deletes its share blob, and logs a signed ForgetStatement. The owner receives one receipt per guardian.
- A forget is **complete** only when all n guardians have punctured; while any guardian is offline it is **pending**.
- The promise is "the key no longer exists at honest guardians". Erasure of bits on disk cannot be proven, and an agent that read the record earlier may hold a copy; the log proves that it read.

## 7. Threshold forget: attack found by Tamarin and fix

The first design claimed: "forget holds once n-t+1 guardians have punctured". Tamarin falsified it (`F_forget`) and found an attack with no compromised party at all (`F_attack_no_compromise`):

1. An agent makes a normal, witnessed read request but collects only guardian 1's share.
2. The owner forgets the record at guardians 1 and 2; guardian 3 is offline.
3. The agent makes a second witnessed request to guardian 3, gets its share, and combines two shares into DK.

With static shares, a share released earlier stays useful forever.

**Fix (v0.3).** Before any release, a guardian scans the log from its last synced position, verifies inclusion of every forget entry, and applies every forget signed by one of its peers to its own tree. A forget is complete only at n of n. The attack is reproduced in `demo.js` scenario 15: without the fix the record opens; with it guardian 3 refuses.

**Precise guarantee.** After a forget is in the log, no request logged later opens the record while fewer than t guardians are compromised. The remaining case is inherent to t = 2: a share obtained before the forget plus one compromised guardian yields DK. This is equivalent to "the agent started reading before the forget", and its request is in the owner's feed. A model of the fixed protocol is in `tamarin/readmark_threshold_fix.spthy`; its proof run is in progress.

Other Tamarin results: S1 and T are verified for unbounded records, agents, witnesses and sessions. In the single-Gate model, "the reading agent is in the log" is false because an agent can forward DK; S1 is therefore stated as "a request for that record by some agent is logged".

## 8. Owner audit

The auditor fetches the latest checkpoint from witnesses, not from the log, requests a consistency proof from its previous view, fetches new entries with inclusion proofs, decrypts the `box` of entries addressed to it and counts the others. It shows a feed: who, which record, purpose, time, outcome, forgets. It raises an alarm when witnesses see different roots for the same size, when the log cannot serve a cosigned entry, or when history is rewritten; it raises a warning when anyone requests a forgotten record. Two log-signed checkpoints with the same size and different roots are a transferable proof of equivocation.

## 9. MCP binding

`mnemoward-mcp` exposes two tools to an agent: `vault_list(tag?)` returns IDs, titles and tags without content; `vault_read(ids, purpose)` runs the read protocol above and returns the text, the log index and a receipt summary. Forget, grants and the feed exist only in the owner CLI.

## 10. Post-quantum

Signatures of the log, witnesses, agents and guardians can be switched to ML-DSA-44 (FIPS 204). A JSON receipt grows from about 1.7 KB to about 31 KB; end-to-end read time stays under 1 ms in process. The threshold and forget layers use only Shamir, HMAC and AES, so they are not affected by quantum attacks. Key wrapping to the agent is still X25519; a hybrid with ML-KEM-768 is planned.

## 11. Modules and roadmap

| Code | Module | Question | Status |
|---|---|---|---|
| R | Read | who read what | working |
| F | Forget | what can no longer be read | working |
| T | Threshold | no single key holder | working |
| C | Consent seal | who approved the exact request | designed |
| B | Blind recall | storage does not learn what was fetched (lattice PIR) | planned |
| X | Embedding bridge | search survives a model change (optimal transport) | planned |
| Q | Recall certificate | bounded miss rate for retrieval | planned |
| M | Model receipt | which model answered (randomised matrix checks) | planned |

Next: v0.3.1 VRF pseudonyms for record IDs (RFC 9381), hybrid X25519 + ML-KEM-768 wrapping, binary receipt format, external witnesses. v0.4: blind recall. Later: an Internet-Draft profiling these receipts for IETF SCITT ([RFC 9943](https://datatracker.ietf.org/doc/rfc9943/)).

## 12. Security considerations

- Titles returned by `vault_list` can leak content; use neutral titles until pseudonyms land.
- In the reference vault all guardians may run on one machine; the threshold then protects the protocol logic, not against theft of that machine.
- Until the log is on the Witness Network, its checkpoints are cosigned by local test witnesses and independence is not yet real.
- The read outcome shown in the feed comes from guardian notes; signed outcomes in the log are planned.
