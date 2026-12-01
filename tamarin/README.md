# Tamarin models

Symbolic models of the Mnemoward read and forget protocols, checked with Tamarin 1.12.0 and Maude 3.5.1. File names keep the earlier working name (readmark).

Run: `./run.sh [seconds]` (default limit 600 s per file or per lemma). The two base models are proved whole (about 62 s and 1 s); the fixed model is proved one lemma per run into `out/`.

## Files

- `readmark_threshold.spthy`: main model, v0.3, three guardians with 2-of-3 Shamir shares.
- `readmark_gate.spthy`: earlier model with a single Gate.
- `readmark_threshold_fix.spthy`: the threshold model with the forget fix (guardians apply each other's forgets from the log before any release). Results below; per-lemma outputs in `out/`.
- `*.out`: full `tamarin-prover --prove` output.

## What is modelled

1. The owner creates a record: key DK and three shares `sh1(DK)`, `sh2(DK)`, `sh3(DK)`, one per guardian.
2. An agent signs `<'read', agent, id, nonce>`.
3. Witnesses (any number, each with its own key) sign the log entry `e = h(request, sig)` and store it.
4. The owner's auditor reads entries from witnesses, not from the log.
5. A guardian checks the agent signature and two signatures from distinct witnesses over `e`, then releases its share encrypted to the agent.
6. An honest agent combines two shares into DK.
7. Forget: a guardian punctures its share; afterwards it never releases it, even if compromised later.
8. Compromise: Reveal rules for the owner, each witness, each agent and each guardian. The log operator and the network are the adversary.

## Abstractions

- Merkle proofs, consistency and split-view detection are not modelled. A witness signs the entry itself, so "the owner will see it" means "an honest witness holds it". The code and tests cover the Merkle part.
- The log entry is only `rc = h(request, sig)`. The owner copy, timestamps, nonce uniqueness and policy (grants, scopes, quotas) are not modelled, so the results hold even without policy.
- Shamir is an equational theory: any two distinct shares recover DK, one share gives nothing.
- Puncturing is a restriction that forbids using a share after `Forgot`.
- Unbounded records, agents, witnesses and sessions.

## Results: threshold model

| Lemma | Meaning | Result |
|---|---|---|
| `executable` | a normal read is possible | verified |
| `executable_forget_then_read_other` | after one forget, other records still read | verified |
| `S1_no_read_without_trace` | if the adversary knows DK, an honest witness stored a signed request for that record earlier (unless 2 witnesses, 2 guardians or the owner are compromised) | verified |
| `S1_honest_agent` | same for an honest agent that read the record | verified |
| `T_one_guardian_not_enough` | one fully compromised guardian does not yield DK without a witnessed entry | verified |
| `T_two_guardians_suffice` | sanity check: two compromised guardians do yield DK | verified (expected attack) |
| `F_forget` | forget at two honest guardians makes DK unreachable | **falsified** |
| `F_attack_no_compromise` | the same attack with no compromise at all | verified (attack exists) |
| `F_forget_no_prior_release` | forget holds if the forgetting guardians never released a share of that record | verified |
| `F_forget_all_three` | forget holds if all three guardians forgot | verified |

## Results: single-Gate model

| Lemma | Result |
|---|---|
| `executable` | verified |
| `S1_no_read_without_trace` | verified |
| `S1_honest_agent` | verified |
| `S1_agent_bound` (the reading agent itself is in the log) | **falsified**: an agent can forward DK to another agent; copying cannot be prevented, only attributed |
| `gate_alone_breaks_S1` | verified (expected: one compromised Gate breaks S1, which is why the threshold exists) |
| `F_forget` | verified |

## Results: fixed threshold model (1 December 2026)

Each lemma was proved in its own run (`tamarin-prover --prove=<lemma> readmark_threshold_fix.spthy`); the whole file does not finish in 50 minutes.

| Lemma | Result | Time |
|---|---|---|
| executable | verified (9 steps) | 394 s |
| executable_forget_then_read_other | verified (11) | 239 s |
| wsaw_in_trust_set, gserve_in_trust_set, cosig_auth [reuse] | verified | 11-137 s |
| S1_no_read_without_trace | verified (1539) | 216 s |
| S1_honest_agent | verified (6557) | 942 s |
| T_one_guardian_not_enough | verified (6136) | 839 s |
| T_two_guardians_suffice | trace exists (expected) | 15 s |
| F_fix_no_compromise | **verified** (182) | 8 s |
| F_fix_quorum_honest_witnesses | **verified** (5594) | 142 s |
| F_fix_all_witnesses | **verified** (995) | 47 s |
| F_fix_quorum | **falsified** (27) | 679 s |
| F_fix_one_witness | falsified (24) | 811 s |
| F_fix_boundary_prior_share | trace exists (expected boundary) | 791 s |

The original attack is closed. A new one was found: if the forget is cosigned by a 2-of-3 witness quorum and one of those witnesses is compromised, the log operator shows the third witness a fork without the forget, so the forget quorum {W1, W2} and a read quorum {W1, W3} meet only in the compromised W1. With one compromised guardian supplying the second share, the forgotten record opens. The forget property holds when the forget is cosigned by all three witnesses (tolerating one compromised witness and one compromised guardian) or when all witnesses are honest. General condition: q_forget + q_read - n > f.

Model bounds: exactly 3 witnesses and 3 guardians; the Merkle log is abstracted as each honest witness keeping one linear view; puncturing and Shamir are idealised.

## The forget attack

Trace `F_attack_no_compromise`, 19 steps:
1. The agent makes a normal, witnessed request but collects only one share, from guardian 1. It does not have DK yet.
2. The owner forgets the record at guardians 1 and 2.
3. The agent makes a second witnessed request to guardian 3, which was offline during the forget, gets `sh3(DK)` and recovers DK.

The first design claimed "forget holds once n-t+1 guardians punctured". With static shares that is false: a share released earlier stays useful forever.

Fix in code (v0.3): before any release a guardian scans the log and applies every forget signed by its peers; a forget counts as complete only when all n guardians punctured, otherwise it is "pending". The attack is reproduced and closed in `demo.js`, scenario 15. The remaining boundary is inherent to 2-of-3: a share obtained before the forget plus one compromised guardian still yields DK. That case is equivalent to "the agent started reading before the forget", and its request is in the owner's feed.

## Not covered

- Merkle proofs, split view, consistency checks.
- That the owner can decrypt the owner copy (`box`).
- Policy, freshness, nonce replay.
- Forget receipts in the log and their verification by the auditor.
- Timing: "the owner will see" does not mean "in time".
- Real field arithmetic, the GGM tree and HMAC are idealised.
- Post-quantum primitives: in a symbolic model signatures and encryption are ideal anyway.

## v0.3.1 note: guardians without the owner's audit key

v0.3.1 removes the owner's audit key from guardians: a guardian checks the agent's signature binding the audit copy to `rc` instead of opening the copy, and forget statements are logged in the clear. Neither change touches a modelled step. The models never included the owner-readable box (a guardian releases on a valid witnessed request, see the abstractions in `readmark_threshold_fix.spthy`), and they already treat forget statements as signed messages that peer guardians can read. The results in the table above therefore carry over unchanged; no lemma was re-run for this change.
