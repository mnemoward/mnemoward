# Mnemoward v0.3: witnessed reads and verifiable key destruction for personal data

Status: draft, December 2026. Experimental. Not reviewed. Do not use for real data yet.

## 1. Problem

AI agents increasingly read personal memory: notes, diaries, medical records, messages. Today a person cannot check which agent read what, why, or whether a deleted record can still be opened. Where an access log exists, the service that reads the data also keeps the log, and it can edit it.

Mnemoward makes the decryption key for a record available only after the read request is in an append-only log that independent witnesses cosign and only the owner can fully read. Deletion ("forget") destroys the key and leaves a signed receipt in the same log.

Prior art: accountable decryption (Ryan 2017, [formalisation 2023](https://eprint.iacr.org/2023/1519)), Certificate Transparency ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)), puncturable encryption and GGM trees. The contribution here is the assembly, the formats and the placement in front of AI agents, not new primitives.

## 2. Properties

- **S1, no read without a trace.** If anyone recovers a record key, an earlier read request for that record, signed by some agent, is held by an honest witness. The owner's auditor will see it, or will obtain a transferable proof that the log equivocated.
- **T, threshold.** With n guardians and threshold t, fewer than t compromised guardians cannot release a key without a witnessed request.
- **F, forget.** After a forget is complete (all n guardians punctured and all n witnesses cosigned it), no request logged later opens the record while at most one witness and at most one guardian are compromised (n = 3). The precise statement, the quorum rule and the limits are in section 7.
- **Non-repudiation.** Every read and denied attempt is signed by the agent and logged.
- **Public verification.** Anyone can check read and forget receipts with public keys only.

Not provided: proof of how data was used (the purpose is signed and visible to the owner, but it is a statement, not evidence of what the agent did with the data); preventing an agent from copying what it already read (copying is attributed, not prevented); control over plaintext once it enters a model's context; real-time detection (the auditor syncs periodically, as in CT); hiding which record IDs are requested from the storage operator (planned: private information retrieval).

## 3. Parties

| Role | What it is | Trust |
|---|---|---|
| Owner | the person whose data it is | trusts itself |
| Guardian (Gate) | key holder; v0.3 uses n=3, t=2, each guardian a separate server (laptop, cloud servers) with its own key tree, shares and log reader; owner writes are signed by the owner key | fewer than t are dishonest |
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

`{agent_pub, enc_pub, scopes[], max_reads, expires, audit_pub}`, held by each guardian. `audit_pub` (since v0.3.2) is the owner's audit public key; the audit copy check in section 5 uses it.

### 4.3 Read request and log entry

```
ReadRequest = {v: "rm0.1/read", agent, name, ids[], purpose, ts, nonce, log}
reqSig      = Sign(agent_key, canon(ReadRequest))
inner       = canon({request, reqSig})
Entry       = {v: "rm0.1/entry",
               rc:  SHA-256(inner),                                  // public commitment
               box: Seal(owner_audit_pub, inner, "readmark/v0.1/audit"),  // owner only
               bs:  Sign(agent_key, canon({v: "mnemoward/audit-copy", rc, h: SHA-256(canon(box))}))}
```

`Seal` is X25519 ephemeral-static, HKDF-SHA256 (salt = the ASCII bytes of the base64url encoding of the ephemeral public key, info as given), AES-256-GCM. Witnesses, guardians and third parties see only hashes and ciphertext. `bs` (since v0.3.1) is the agent's signature binding the audit copy to the request. Since v0.3.2 the agent also sends each guardian `ao`, the X25519 ephemeral secret of `box`, outside the log. `ao` opens this one box and nothing else; the guardian uses it to check that `box` is the request sealed to the owner's audit key (section 8). `ao` is never logged and is dropped from receipts.

### 4.4 Forget statement and entry

```
ForgetStatement = {v: "rm0.3/forget", gate, name, id, leaf, ts,
                   before, after, frontier}
Entry           = {v: "rm0.3/forget", statement, sig}            // public
```

`before` and `after` are hashes of the sorted node identifiers of the guardian's key-tree frontier (never the seeds); `frontier` is its size. Since v0.3.1 the signed statement is logged in the clear so that peer guardians can apply it without the owner's audit key. It contains no reason text; `id` is an opaque record identifier. Version 0.3.0 logged `{v: "rm0.2/forget", rc, box}` sealed to the owner with info `readmark/v0.2/forget`; readers still accept it when they hold the owner key.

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
Read:   {request, reqSig, index, entry, checkpoint, inclusion[]}
Forget: {statement, sig, index, entry, checkpoint, inclusion[]}
```

A verifier checks: the signature on the request or statement; that the entry commits to it (for a read, `entry.rc` is the hash of `{request, reqSig}`; for a forget since v0.3.1, the entry carries the statement and signature themselves); inclusion of `entry` at `index` under the checkpoint root; the log signature; and a quorum of fresh witness cosignatures.

## 5. Read protocol

1. The agent builds and signs a ReadRequest, builds the Entry and submits it to the log.
2. The log appends it; witnesses cosign the next checkpoint only if it is consistent with what they saw before. On conflict they keep both signed checkpoints as evidence.
3. The agent obtains the checkpoint and inclusion proof and sends the receipt to each guardian. The reference client sends it to all guardians at once and continues as soon as t of them released, so a slow or unreachable guardian does not delay a read.
4. Each guardian checks, in this fixed order: agent signature, timestamp freshness, nonce uniqueness; checkpoint signature and witness quorum; inclusion; that `rc` matches; that the entry carries an audit copy `box` and that `bs` is the requesting agent's valid signature over `rc` and the hash of `box`; it applies peer forgets from the log (section 7); consistency with its previous view of the log; only then policy: grant, revocation, expiry; the audit copy check (since v0.3.2: `ao` must match `box.epk`, `box` must open under `ao` and the owner's audit public key named in the owner-signed grant, and the plaintext must equal `canon({request, reqSig})`); then per record whether it was forgotten, whether it is known, and whether its tags are within the grant's scopes; quota last.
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
- Each guardian punctures its own tree, deletes its share blob, and signs a ForgetStatement. A guardian with no log write access (remote guardians) returns the statement to the owner's device, which logs it. The owner receives one receipt per guardian.
- A forget is **complete** only when all n guardians have punctured and all n witnesses have cosigned a checkpoint that contains every forget statement (section 7); until then it is **pending** (a guardian is missing) or **guardians_done** (witness cosignatures are missing). `confirmForget` finishes it later, and the owner's auditor warns about forgets that stay incomplete.
- The promise is "the key no longer exists at honest guardians". Erasure of bits on disk cannot be proven, and an agent that read the record earlier may hold a copy; the log proves that it read.

### 6.1 Owner commands to remote guardians

A guardian server accepts writes only as `{req: {op, args, guardian, ts, nonce}, sig}`, signed by the owner key it was set up with. It refuses a command for another guardian key, one whose `ts` is more than 120 s off its clock, and a repeated nonce. Operations: `putShare` (the share arrives as `Seal(guardian_enc_pub, share_i, "mnemoward/v0.3/share:" + id + ":" + i)`), `grant`, `revoke`, `setPeers`, `forget` (returns the signed statement for the owner to log). `release` needs no owner signature: it needs a logged, witnessed request (section 5).

### 6.2 Replacing a guardian

A share cannot be taken back from a guardian that leaves: it may keep a copy. So replacing guardian i moves every live record to a new key. The owner reads each record through the log like any agent (a temporary grant, purpose "move guardian i to a new guardian", visible in the owner feed), stores it again under a new record id with a fresh key and fresh shares for the new set, and forgets the old id on the old set. Once two old guardians have punctured the old leaf, the leaving guardian's share opens nothing, whatever it kept. Peers are reset so that every guardian applies the others' forgets, and live grants are given again to all guardians. Nothing changes until every read succeeded. Reference: `cli.js guardians-setup` and `guardians-replace`.

## 7. Threshold forget: attacks found by Tamarin and fixes

**Attack 1: a share kept from before the forget.** The first design claimed: "forget holds once n-t+1 guardians have punctured". Tamarin falsified it (`F_forget`) and found an attack with no compromised party at all (`F_attack_no_compromise`):

1. An agent makes a normal, witnessed read request but collects only guardian 1's share.
2. The owner forgets the record at guardians 1 and 2; guardian 3 is offline.
3. The agent makes a second witnessed request to guardian 3, gets its share, and combines two shares into DK.

With static shares, a share released earlier stays useful forever.

**Fix (v0.3).** Before any release, a guardian scans the log from its last synced position, verifies inclusion of every forget entry, and applies every forget signed by one of its peers to its own tree. A forget is complete only at n of n. The attack is reproduced in `demo.js` scenario 15: without the fix the record opens; with it guardian 3 refuses.

**Precise guarantee (verified in Tamarin with stated model bounds).** With 3 witnesses and 3 guardians, after a forget is in the log, no request logged later opens the record if either (a) the forget entry is cosigned by all n witnesses, while at most one witness and at most one guardian are compromised (`F_fix_all_witnesses`), or (b) all witnesses are honest, the forget is cosigned by a quorum, and at most one guardian is compromised (`F_fix_quorum_honest_witnesses`). Without any compromise the original attack is closed (`F_fix_no_compromise`).

Two limits remain. First, a share obtained before the forget plus one compromised guardian yields DK (`F_fix_boundary_prior_share`, expected); this is equivalent to "the agent started reading before the forget", and its request is in the owner's feed. Second, a forget cosigned by only a 2-of-3 quorum is not enough when one of those witnesses is compromised (attack 2 below).

**Attack 2: forget quorum meets read quorum in a compromised witness (`F_fix_quorum`, falsified, 27-step trace).**

1. The forget is cosigned by W1 and W2; W1 is compromised; W3 and guardian 3 are offline.
2. The log operator shows W3 a fork of the log without the forget. W3 and a fake W1 cosignature certify a new read request on that fork.
3. Guardian 3 comes back, syncs forgets from the fork it is shown, finds none, and releases its share. Compromised guardian 1 supplies its old share. DK is recovered.

The forget quorum {W1, W2} and the read quorum {W1, W3} meet only in the compromised W1. The general condition is

    q_forget + q_read - n > f

where n is the number of witnesses, q_read the read quorum (`trust.k`), q_forget the forget quorum (`trust.kForget`, default n) and f the number of compromised witnesses tolerated (`trust.f`, default 1). Implementations must reject a configuration that violates it (`quorumError`). With n = 3, q_read = 2, f = 1 this forces q_forget = 3: a forget is **complete** only when all n guardians have punctured **and** the checkpoint containing every forget statement is cosigned by all n witnesses. With more witnesses a smaller forget quorum works, e.g. n = 4, q_read = 3, q_forget = 3, f = 1. The attack is reproduced in `demo.js` scenario 16: with the old rule the record opens; with the new rule the forget stays pending until W3 has cosigned it, after which W3 refuses the fork and guardian 3 sees only one cosignature.

**Tamarin results** (fixed model, one lemma per run, outputs in `tamarin/out/`):

| Lemma | Result |
|---|---|
| executable, executable_forget_then_read_other | verified |
| S1_no_read_without_trace, S1_honest_agent | verified |
| T_one_guardian_not_enough | verified |
| T_two_guardians_suffice | trace exists (expected) |
| F_fix_no_compromise | verified |
| F_fix_quorum_honest_witnesses | verified |
| F_fix_all_witnesses | verified |
| F_fix_quorum (2-of-3 forget quorum, 1 witness + 1 guardian compromised) | falsified (attack 2) |
| F_fix_one_witness | falsified |
| F_fix_boundary_prior_share | trace exists (expected boundary) |

In the single-Gate model, "the reading agent is in the log" is false because an agent can forward DK; S1 is therefore stated as "a request for that record by some agent is logged". Model bounds: exactly 3 witnesses and 3 guardians; the Merkle log is abstracted as each honest witness keeping one linear view; puncturing and Shamir are idealised.

## 8. Owner audit

What guardians can and cannot see (v0.3.1). A guardian sees the requests it is asked to serve, because it enforces the grant: agent, record IDs, purpose, time. It does not hold the owner's audit key, so it cannot read the log's audit copies: not the requests served by other guardians, not refused attempts it never received, not the owner's own feed. Up to v0.3.0 every guardian held that key.

What changed in the guarantee. Up to v0.3.0 a guardian decrypted the audit copy with the owner's key, so a release implied a copy readable by the owner. In v0.3.1 guardians lost that key and could only check that the agent signed the copy; an agent could log a copy the owner cannot read and still get keys (the auditor named the agent afterwards). v0.3.2 closes this without giving the key back. The owner's grant names the owner's audit public key. The agent hands each guardian `ao`, the ephemeral secret of the copy. With it the guardian re-opens the copy as the sender would and compares it with the request it already holds. It learns nothing it did not have: `ao` opens only this copy, and the copy is exactly that request. A guardian that leaks `ao` reveals only a request it could leak anyway. So again: every released read has an audit copy the owner can read. The auditor's warning for unreadable copies stays, for refused entries an agent logs anyway. Grants issued before v0.3.2 carry no audit key; guardians refuse reads under them until the owner grants again.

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
- Guardians can run as separate servers (`guardian/server.js`). The development deployment runs guardian 1 on the owner's laptop, guardian 2 on the log's server and guardian 3 on a second cloud server. All three still belong to one person and two of them to one cloud provider, so this protects against theft or compromise of one machine, not against collusion. The next step is a guardian run by an independent party. Since v0.3.1 guardians do not hold the owner's audit key; each still sees the requests it serves (section 8). The development vault rotated its audit key when this changed; entries logged before that are readable to anyone who kept the old guardian state.
- Forget statements are public: anyone can see that guardian G destroyed the key of opaque record ID X at time T, and link the guardians of one owner.
- Owner commands (grant, revoke) to a guardian that is offline wait on the owner's device and are delivered in order by the next command or by `retry`. Until then that guardian enforces the old grant; with t = 2, a revoke delivered to two guardians already stops reads.
- Until the log is on the Witness Network, its checkpoints are cosigned by local test witnesses and independence is not yet real.
- The read outcome shown in the feed comes from guardian notes; signed outcomes in the log are planned.
