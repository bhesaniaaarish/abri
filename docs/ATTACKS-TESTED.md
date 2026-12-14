<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Aarish Bhesania -->
# Attacks tested

This file lists every attack Abri has been run against, what the attacker held, where the test lives, and what happened on the final build. It also lists what is argued but not executed, and what Abri does not survive.

Three kinds of evidence are used. A red team row is a live attack run by `abri redteam` against the real code with real ML-KEM-768, FrodoKEM-976, HQC-3 and P-384 (no stand-in strands). A test is a named Rust test in this repository. A TLA+ config is a model-checking run in `docs/formal`. Run the red team with `cargo build --release -p abri-cli && target/release/abri redteam`; add `--only S06,T10` to run single rows. It prints a table and exits non-zero if a survival row fails or a broken-by-design row stops being broken.

## Results on the final build

| Run | Count |
|---|---|
| Red team rows (`abri redteam`, release) | 60 rows: 56 survived, 4 broken by design as documented, 0 unexpected, 7.9 s |
| Workspace tests (`cargo test --workspace --all-features --no-fail-fast`, dev profile, which the test-only features need) | 672 passed, 0 failed, 1 ignored. Per crate: abri 172 (45 unit, 126 integration, 1 doc), abri-canary 47, abri-cli 26, abri-core 75, abri-envelope 83 (1 ignored), abri-ffi 25, abri-kel 70, abri-ops 21, abri-policy 55, abri-sig 64, abri-strands 34 |
| Tests referenced in this file | 62 named tests, all passed |
| Mutation matrix (`cargo test -p abri-cli --features mutants mutation_matrix`) | 6 mutants, red team wins against each, loses against the real build (1 test, passed) |
| TLA+ configs (TLC) | 3 configs complete with no error, 5 counter-example configs report the expected violation (Section 8) |
| Reference check (`python3 scripts/check_attacks.py`) | every `path::name`, red team id and config in this file resolves |

## 1. The red team table

Every row is one attack. "broken by design" rows are controls: they show that the test can win, and mark the documented limits (Section 5). A broken-by-design row that stops being broken fails the run, so a fix or a regression in the claim is noticed.

| Attack | Attacker had | Test, red team row or TLA+ config | Result on the final build | Mechanism |
|---|---|---|---|---|
| One strand's shared secret handed over: ML-KEM-768 | Default record; the ML-KEM-768 shared secret; public data | `redteam::S01`<br>`crates/abri-core/src/dual.rs::weave_binds_every_byte_of_every_ss_ct_and_ekd` | survives | weave key is a dual PRF of the 512-bit secret pair and every strand output (Theorem 1) |
| One strand's shared secret handed over: FrodoKEM-976 | the FrodoKEM-976 shared secret | `redteam::S02` | survives | as S01 |
| One strand's shared secret handed over: HQC-3 | the HQC-3 shared secret | `redteam::S03` | survives | as S01 |
| One strand's shared secret handed over: P-384 | the P-384 shared secret | `redteam::S04` | survives | as S01 |
| Every public-key strand broken, no relationship secret | all four shared secrets; zero and random secret guesses | `redteam::S05`<br>`crates/abri-envelope/src/tests.rs::an_independent_pad_secret_is_needed_to_unmask` | survives | the weave key still needs the secret pair; the pad needs a second secret (Theorem 1, Corollary 1) |
| Every public-key strand broken plus the relationship secret | all four shared secrets and the relationship secret, not the pad secret | `redteam::S06`<br>`crates/abri-envelope/src/tests.rs::an_independent_pad_secret_is_needed_to_unmask`<br>`crates/abri-envelope/src/tests.rs::the_pad_is_bound_to_the_record_identifier_and_epoch` | survives | the data key is masked by the independent pad: D = mu XOR pi (R1, Theorem 1a) |
| Secret, pad secret and every strand together | all four shared secrets, relationship secret, pad secret | `redteam::S07` | **broken by design** | Corollary 1: nothing is left that is not recoverable; proves the test can win |
| The relationship secret alone | relationship secret only; every strand unbroken | `redteam::S08` | survives | strand IND-CCA security still hides the shared secrets (Theorem 2) |
| Both secrets, every strand unbroken | relationship secret and pad secret; no strand output | `redteam::S09` | survives | at least one strand must hold (Theorem 2) |
| The decapsulation keys alone | every decapsulation key; no secret | `redteam::S10` | survives | decapsulation keys give the strand outputs and nothing more (as S05) |
| The pad key alone (2-of-2) | the independent pad secret only | `redteam::S11` | survives | the pad masks D but the wrap key needs the secret and a strand |
| Pad secret plus every strand, no relationship secret | pad secret and all four shared secrets | `redteam::S12` | survives | the weave key needs the relationship secret (2-of-2 in the other direction) |
| Both secrets plus all strands but one | both secrets and three of four shared secrets (each strand left out in turn) | `redteam::S13` | survives | one unbroken strand keeps the weave key unknown (Theorem 2) |
| Derived pad: relationship secret plus every strand | relationship secret and all four shared secrets; pad derived from the secret (kind 1) | `redteam::S14` | **broken by design** | documented limit: with no independent pad the secret and all strands open the record (Corollary 1) |
| Derived pad: relationship secret plus all strands but one | relationship secret and three of four shared secrets (each left out in turn) | `redteam::S15` | survives | one unbroken strand still protects the weave key |
| First contact: every strand broken | all four shared secrets; no secret exists | `redteam::S16`<br>`crates/abri-envelope/src/tests.rs::first_contact_is_flagged_and_uses_zero_secret` | **broken by design** | documented limit: first contact rests on the strands alone and is flagged no_pad (Theorem 1b) |
| First contact: all strands but one broken | three of four shared secrets (each left out in turn) | `redteam::S17` | survives | the weave needs every strand output; one unbroken family suffices |
| Compact with the secret strand: both strands broken, no secret | ML-KEM-768 and P-384 shared secrets | `redteam::S18` | survives | the secret strand carries the weave even in Compact |
| Compact with the secret strand: strands and relationship secret | both shared secrets and the relationship secret; pad guessed | `redteam::S19`<br>`crates/abri-envelope/src/tests.rs::an_independent_pad_secret_is_needed_to_unmask` | survives | independent pad (R1) |
| Custody failure: decapsulation keys with the relationship secret | every decapsulation key and the relationship secret; no pad secret | `redteam::S20` | survives | the independent pad secret is in separate custody (R1, R2) |
| Bit flips across the record | an envelope; an active network position | `redteam::T01`<br>`crates/abri-envelope/src/tests.rs::every_bit_flip_in_a_single_recipient_record_is_rejected` | survives | header and wrap are in the wrap associated data; body chunks carry AEAD tags (every layer) |
| Truncation at every stride and at the end | an envelope | `redteam::T02`<br>`crates/abri-envelope/src/tests.rs::truncation_and_extension_of_a_record_are_rejected`<br>`crates/abri/tests/streaming.rs::truncated_and_damaged_envelopes_never_open` | survives | length-prefixed framing, wrap associated data over the body digest |
| Reorder: chunks swapped, wraps swapped | an envelope | `redteam::T03`<br>`crates/abri-envelope/src/tests.rs::wraps_cannot_be_stripped_added_or_moved` | survives | the chunk nonce carries the position; the recipient set digest is ordered |
| Duplicate a chunk, duplicate a wrap | an envelope | `redteam::T04`<br>`crates/abri-envelope/src/tests.rs::stream_truncation_reordering_duplication_rejected` | survives | position in the nonce; duplicate recipients refused at parse |
| Drop the final chunk, append chunks, empty body | an envelope | `redteam::T05`<br>`crates/abri-envelope/src/tests.rs::chunk_level_truncation_of_a_record_body_is_rejected` | survives | the final flag is in the nonce; the body digest is in the wrap associated data |
| Splice a wrap from another record | two records to the same recipient | `redteam::T06`<br>`crates/abri-envelope/src/tests.rs::wraps_cannot_be_stripped_added_or_moved` | survives | the weave binds header_core and the wrap associated data binds the body digest |
| Splice the key commitment (or header) from another record | two records to the same recipient | `redteam::T07` | survives | the commitment is inside header_core, which every wrap binds |
| Splice the body of another record | two records to the same recipient | `redteam::T08` | survives | the wrap associated data binds the body digest |
| Wrap count and recipient set changed | a two-recipient record; remove a wrap and correct the count, or raise the count | `redteam::T09`<br>`crates/abri-envelope/src/tests.rs::the_wrap_count_is_authenticated`<br>`crates/abri/tests/presets.rs::envelope_length_and_wrap_count_are_bounded` | survives | wrap_count and the ordered recipient digest are in every wrap's associated data (R12) |
| Mailbox misdirection: recipient_id relabelled | a record sealed to one mailbox; a second mailbox with the same strand keys | `redteam::T10`<br>`crates/abri-envelope/src/tests.rs::a_wrap_is_bound_to_the_keys_of_the_recipient_it_names` | survives | recipient_id is in the wrap prefix, the recipient digest and the key digest (R11) |
| Profile, cascade_layers, intent and seal time rewritten | an envelope; a header editor | `redteam::T11`<br>`crates/abri/tests/presets.rs::tampering_wrong_identity_and_aad_are_refused` | survives | every header byte is inside header_core and so inside wrap_core and the wrap associated data |
| no_pad flag stripped from a first-contact record, or added to a masked one | an envelope | `redteam::T12`<br>`crates/abri-envelope/src/tests.rs::the_no_pad_flag_is_set_only_at_first_contact_and_is_authenticated` | survives | the flag is authenticated by the header; a first-contact wrap needs it at parse (R3) |
| Locator forgery: random, tag flipped, epoch flipped | an envelope | `redteam::T13`<br>`crates/abri/tests/regression_selection.rs::fa4_forged_locators_are_cheap_to_refuse` | survives | 128-bit locator tag, keyed hint; a forged locator is refused before any strand work (R8) |
| Replay of a captured record, and of a single-use payment record | a captured envelope, no keys | `redteam::F01`<br>`crates/abri/tests/presets.rs::handshake_replay_does_not_reset_the_replay_window` | survives | record identifier store: one open per identifier (A-02); payment-otp is single use |
| Stream messages replayed, duplicated, damaged, truncated, wrong associated data | captured session messages | `redteam::F02`<br>`crates/abri-envelope/src/tests.rs::stream_replay_is_rejected_and_forgery_does_not_burn_a_sequence`<br>`crates/abri-envelope/src/tests.rs::shared_and_persisted_replay_store_rejects_replays_across_workers` | survives | per-window replay window with a store, sequence in the nonce, AEAD tag |
| Streamed envelope truncated, frames reordered, duplicated, dropped, extended, bit-flipped | a streamed envelope | `redteam::F03`<br>`crates/abri-envelope/src/tests.rs::stream_truncation_reordering_duplication_rejected` | survives | STREAM nonce (counter and final flag), body digest in the trailer tags, nothing released before the trailer verifies |
| Mailbox misdirection: a record for one mailbox given to another identity | an envelope for alice; bob's identity | `redteam::F04`<br>`crates/abri/tests/regression_ext.rs::the_locator_search_is_scoped_to_the_addressed_mailbox` | survives | no wrap addressed to the identity; weave under keys the identity lacks |
| First-contact downgrade: seal with the public bundle only to an established relationship | the recipient's public bundle | `redteam::F05`<br>`crates/abri/tests/presets.rs::receiver_pins_the_intent_and_refuses_first_contact_downgrade`<br>`crates/abri/tests/presets.rs::stream_accept_refuses_first_contact_unless_allowed` | survives | first contact refused unless the receiver allows it, and reported as first_contact when allowed |
| no_pad (first contact) on payment-otp from a rogue sender | a rogue sender with a weaker policy and a valid signing key | `redteam::F06`<br>`crates/abri/tests/phase2.rs::payment_otp_refuses_first_contact_and_no_pad` | survives | the receiver's intent forbids first contact; the honest engine refuses to seal it (R3) |
| Profile downgrade and migration-mode floor bypass | a rogue sender that seals a Maximum intent as Compact | `redteam::F07`<br>`crates/abri/tests/regression_ext.rs::migration_mode_keeps_the_floor`<br>`crates/abri/tests/presets.rs::hop_rewrap_refuses_compromised_strands_but_migration_opens_them`<br>`docs/formal/Policy.cfg` | survives | the receiver's floor for the intent applies in open and in open_for_migration (A-01) |
| Secrecy-horizon expiry | an envelope opened 91 days after sealing under a 90 day horizon | `redteam::F08`<br>`crates/abri/tests/regression_ext.rs::the_secrecy_horizon_is_enforced_at_open`<br>`crates/abri/tests/presets.rs::horizon_is_an_error_not_a_flag` | survives | the horizon is enforced at open (strict intent), an error and not a flag |
| Epoch jump: a seal beyond the epoch window ahead | the relationship secret ratcheted past MAX_EPOCH_AHEAD | `redteam::F09`<br>`crates/abri/tests/presets.rs::forged_far_epoch_is_refused_before_any_secret_work`<br>`crates/abri/tests/regression_ext.rs::a_sender_cannot_step_beyond_what_the_receiver_holds` | survives | MAX_EPOCH_AHEAD is checked before any ratchet work |
| Stale epoch: a stolen old epoch secret after the receiver moved on | the epoch-0 secret; receiver at epoch 40; retention configured to the maximum | `redteam::F10`<br>`crates/abri-envelope/src/tests.rs::old_epoch_secret_cannot_open_new_epoch_record`<br>`crates/abri/tests/regression_ext.rs::retained_epochs_are_erased_only_outside_the_window_and_past_the_deadline` | survives | retention never exceeds MAX_EPOCH_BEHIND and the hint window ends there (R22) |
| Handshake flood from one sender | 300 handshakes from a sender with a valid secret | `redteam::F11`<br>`crates/abri/tests/regression_ext.rs::the_handshake_acceptor_is_bounded_and_rate_limited` | survives | per-sender rate and a bounded acceptor; other senders are unaffected |
| Forged advisory: rogue quorum and damaged signature | three rogue officer keys; an honest advisory with a flipped signature byte | `redteam::F12`<br>`crates/abri/tests/anchor.rs::b07_advisories_need_authority_issuers_delegated_in_the_certified_log` | survives | issuer keys are the receiver's, quorum of valid signatures required |
| Forged advisory against an anchored engine | three rogue officer keys; the honest keys with a rogue signature set | `redteam::K01`<br>`crates/abri/tests/anchor.rs::b07_advisories_need_authority_issuers_delegated_in_the_certified_log`<br>`docs/formal/KelAdv.cfg` | survives | issuers are the keys delegated in the certified log; a quorum of valid signatures is required |
| Stolen authority key delegates its own issuers and signs an advisory | the authority key; three fresh issuer keys; the controller escapes inside the delay | `redteam::K02`<br>`crates/abri-kel/src/tests.rs::primary_escape_revokes_all_earlier_delegations_and_issuers`<br>`crates/abri/tests/anchor.rs::fa3_duplicate_and_thief_issuers_never_count`<br>`docs/formal/KelFA3.cfg` | survives | new issuers take effect after the reserve delay; a primary escape voids every delegation |
| Revoke-all issuers with a stolen authority key | the authority key; revocation of every advisory issuer | `redteam::K03`<br>`crates/abri-kel/src/tests.rs::revoke_all_issuers_attack_is_delayed_and_an_escape_cancels_it`<br>`crates/abri/tests/anchor.rs::revoke_all_issuers_attack_leaves_the_anchored_quorum_in_place`<br>`crates/abri-kel/src/tests.rs::revoke_down_to_one_issuer_does_not_lower_the_quorum`<br>`docs/formal/KelAdv.cfg` | survives | revocation below the issuer floor is delayed and alerted; the threshold keeps its basis (no one-key quorum) |
| Competing reserve escape: authority actions while one is pending | the authority key while a reserve escape is pending | `redteam::K04`<br>`crates/abri-kel/src/tests.rs::a_pending_reserve_escape_blocks_a_second_one`<br>`crates/abri-kel/src/tests.rs::thief_cannot_outrun_a_pending_reserve_escape`<br>`docs/formal/Kel.cfg` | survives | a pending escape freezes a second escape, new issuers and revocations; only a primary escape supersedes (R28) |
| Banked canary claim fired later, forged head, head from the future | a solved keyless canary claim and an old checkpoint head | `redteam::K05`<br>`crates/abri/tests/anchor.rs::rb12_canary_claims_drive_the_response_ladder`<br>`crates/abri-policy/src/detector.rs::canary_presentations_and_weak_claims_only_alarm`<br>`docs/formal/KelFA1.cfg` | survives | a claim acts only when bound to a recent certified checkpoint head |
| Worst-case mode: seal without the secret strand after every public-key family fell | an advisory that marks every KEM and signature family Compromised; the recipient's public bundle | `redteam::C1`<br>`crates/abri/tests/anchor.rs::b07_worst_case_refuses_operational_signatures_and_keeps_authority_and_pairwise_paths`<br>`crates/abri-policy/src/policy.rs::secret_strand_rules_decision_13` | survives | policy: the secret strand is required in worst-case mode, an error and not a fallback (check 1) |
| Key-half isolation: one key half moved, the other half's output observed | the ability to flip one half of a key pair | `redteam::C2`<br>`crates/abri-core/src/dual.rs::dkdf_with_one_half_zeroed_differs_from_the_other_construction_alone` | survives | dkdf_pair feeds k only to KMAC256 and h only to HMAC-SHA-512 (check 2) |
| Epoch erasure: a strict ratchet step, then the old epoch | the epoch-0 pair, then a receiver that advanced | `redteam::C3`<br>`crates/abri/tests/regression_ext.rs::retained_epochs_are_erased_only_outside_the_window_and_past_the_deadline`<br>`crates/abri/tests/keystore.rs::ratchet_persistence_keeps_no_earlier_epoch` | survives | the window is erased by a strict step; the ratchet is one way (check 3) |
| Re-wrap independence: every old key and secret against the new wrap | all decapsulation keys, relationship secret and pad of the old recipient | `redteam::C4`<br>`crates/abri-envelope/src/tests.rs::rewrap_carries_mu_and_remask_moves_it_to_a_new_relationship`<br>`crates/abri-ops/tests/ops.rs::rewrap_to_several_recipients_and_first_contact` | survives | the new wrap is woven to new strands under a new secret and pad (check 4) |
| Re-wrap keeps the data key: the old data key against the re-wrapped body | the data key of the old record | `redteam::C4b` | **broken by design** | documented limit: a re-wrap changes who can unwrap, not D; use re-encryption after a key leak |
| Re-encryption: the old data key against the re-encrypted record | the data key of the old record | `redteam::C4c` | survives | re-encryption seals fresh data under a fresh data key |
| Cascade independence: every layer key but one | all layer keys but one, for two and three layers | `redteam::C5`<br>`crates/abri-envelope/src/tests.rs::cascade_layer_keys_are_independent_and_label_separated` | survives | each layer authenticates under its own derived key; one missing key blocks the open (check 5) |
| Commitment split: one key half flipped, the commitment halves compared | the ability to flip one half of a key pair | `redteam::C6`<br>`crates/abri-core/src/dual.rs::dcommit_halves_see_only_their_own_key_half` | survives | dcommit computes each half from its own key half alone (check 6) |
| Hold safety: a Hold placed by automation, acceptance compared | forged twin and decapsulation signals driving the detector | `redteam::C7`<br>`crates/abri-policy/tests/regression_policy.rs::b10_hold_never_reweaves_a_compromised_strand`<br>`crates/abri-policy/tests/regression_policy.rs::b10_hold_stops_counting_or_flags`<br>`docs/formal/Policy.cfg`<br>`docs/formal/PolicyFlags.cfg` | survives | automation may add protection or alarm; it cannot change acceptance (check 7) |
| First-contact gate: an old first-contact record opened in worst-case mode | a record sealed before the break; the opt-in to first contact | `redteam::C8`<br>`crates/abri-policy/src/policy.rs::secret_strand_rules_decision_13` | survives | worst-case policy refuses to open without a secret strand: an error, not a flag (check 8) |

### What each result means

- survives: the attacker did not obtain the plaintext, a forged record was refused, or the forbidden action was refused. The row passes only if the honest control opens in the same fixture.
- broken by design: the attacker wins, and the paper says so (Section 5).

## 2. The sixteen assembled-record attacks

These are the sixteen attacks an outside review ran against a model of the assembled record (nominal KEMs). Each is re-run here on real KEMs and the real code. The replay row now shows refused (finding A-02, closed by the record replay store); in that review it was accepted every time.

| Attack | Attacker had | Test, red team row or TLA+ config | Result on the final build | Mechanism |
|---|---|---|---|---|
| One bit flipped in the body | active network position | `redteam::T01` | survives | outer-layer AEAD tag |
| Header intent rewritten | header editor | `redteam::T11` | survives | header is inside the wrap associated data |
| Header chunk size rewritten | header editor | `redteam::T11` | survives | as above |
| Chunks 1 and 2 swapped | network position | `redteam::T03` | survives | the nonce carries the position |
| Final chunk dropped | network position | `redteam::T05` | survives | the final flag is in the nonce |
| A chunk duplicated in another position | network position | `redteam::T04` | survives | position in the nonce |
| Caller AAD changed | network position | `redteam::F03`<br>`crates/abri/tests/presets.rs::tampering_wrong_identity_and_aad_are_refused` | survives | the chunk AAD binds it |
| Wrap spliced in from another record | two records to one recipient | `redteam::T06` | survives | the weave binds header_core |
| Commitment replaced from another record | two records to one recipient | `redteam::T07` | survives | the commitment is inside header_core, checked before any chunk is decrypted |
| Envelope given to a different mailbox | a second mailbox | `redteam::T10`<br>`redteam::F04` | survives | recipient_id bound four ways (R11) |
| Woven under the zero secret, flag says otherwise | envelope editor | `redteam::T12` | survives | no_pad is authenticated; a first-contact wrap needs it at parse (R3) |
| Body rewritten under a key the attacker knows | envelope editor | `redteam::T08` | survives | the wrap associated data binds the body digest |
| Honest first contact | a public bundle | `redteam::F05` | accepted as designed | policy decides; reported as first_contact, refused unless the receiver allows it |
| Replay of the whole envelope | a captured envelope, no keys | `redteam::F01` | **refused** (A-02) | record identifier store; one open per identifier (was accepted before A-02) |
| Every strand broken, no secret (Default) | all four shared secrets | `redteam::S05` | survives | weave key needs the secret pair (Theorem 1) |
| Every strand broken, no secret (Compact, first contact) | both shared secrets, no secret exists | `redteam::S16` | **broken by design** | Theorem 1b: a Compact first-contact wrap has no secret strand to add |

Thirteen of the sixteen are rejected outright, and the other three behave as designed: honest first contact opens because that is what first contact is for, replay is refused by the store, and the Compact first-contact row is a documented limit.

## 3. The six executed check categories (primitives and assembly)

An outside review executed these against the constructions in a separate implementation. They are re-run here by our own tests in the repository.

| Attack | Attacker had | Test, red team row or TLA+ config | Result on the final build | Mechanism |
|---|---|---|---|---|
| KMAC256 is not SP 800-185 | independent implementation | `crates/abri-core/src/dual/kat_tests.rs::kmac256_sp800_185_sample_set`<br>`crates/abri-core/src/dual/kat_tests.rs::acvp_kmac256_vectors` | survives | NIST samples 4 to 6 and ACVP vectors match |
| HMAC-SHA-512 is not RFC 4231 | independent implementation | `crates/abri-core/src/dual/kat_tests.rs::rfc4231_all_test_cases`<br>`crates/abri-core/src/dual/kat_tests.rs::wycheproof_hmac_sha512` | survives | RFC 4231 and Wycheproof vectors match |
| Label collision | registry, derived pair labels | `crates/abri-core/src/labels.rs::the_whole_registry_is_prefix_free`<br>`crates/abri-core/src/labels.rs::derived_pair_labels_never_collide_with_registered_labels` | survives | prefix-free registry, no derived label equals a registered label |
| Transcript ambiguity | reorder, drop, duplicate, swap, shift fields | `crates/abri-core/src/dual.rs::weave_length_prefixes_keep_fields_apart`<br>`crates/abri-core/src/dual.rs::weave_binds_every_byte_of_every_ss_ct_and_ekd`<br>`crates/abri-core/src/dual.rs::digest2_separates_labels_and_part_boundaries` | survives | length-prefixed fields, fixed 64-byte header digest |
| Dual-PRF separation | distinct labels and inputs | `crates/abri-core/src/dual.rs::dkdf_with_one_half_zeroed_differs_from_the_other_construction_alone`<br>`redteam::C2` | survives | each half sees only its own key half |
| Downgrade: seal Compact, claim Default | sender claims a higher profile | `crates/abri/tests/presets.rs::receiver_pins_the_intent_and_refuses_first_contact_downgrade`<br>`redteam::F07` | survives | profile derived from the strands present; the claim kept apart (profile_diverges) |
| Strip FrodoKEM and HQC from a Default wrap | wrap editor | `redteam::T11`<br>`redteam::F07` | survives | FloorNotMet at the receiver floor |
| Strip the secret strand, set first contact | wrap editor | `redteam::T12`<br>`redteam::F06` | survives | SecretStrandRequired or FirstContactRestricted |
| Composite signature downgrade | one component forged | `crates/abri-sig/tests/composites.rs::operational_every_component_must_verify` | survives | every component must verify |

The sixth category of that review (quantum cost of the primitives) is an estimate, not a test; see Section 4.

## 4. Argued in the paper, not executed

These claims rest on a proof or an argument. No test attacks them, because the attack would be a cryptanalytic break of a primitive.

| Claim | Where argued | Why it is not executed |
|---|---|---|
| The weave key is a PRF if either KMAC256 or HMAC-SHA-512 is (dual PRF) | Lemma 1, Lemma 2 and Theorem 1 (with pad: 1a; first contact: 1b) | reduction to the primitives; the tests check separability and vectors, not pseudo-randomness |
| A record is safe unless the secret and every strand are broken | Corollary 1 and Theorem 2 | a break of ML-KEM, FrodoKEM, HQC or P-384 is not available to run; the red team simulates it by handing over the shared secret |
| The data key stays hidden if either cascade AEAD family holds | Proposition 5 (cascade AEAD) | requires breaking AES-256-GCM, ChaCha20-Poly1305 or Ascon-AEAD128 |
| The commitment is binding unless the stated number of hash families fail, and hiding if either PRF holds | Proposition 4 | requires a collision in SHA3-256, SHA-512/256, BLAKE3 or TurboSHAKE256 |
| Quantum cost: 2^128 for 256-bit keys, 2^96 for the FrodoKEM-976 secret, Shor on P-384 | cost table in the paper | an estimate of the best known generic attack, not a test |
| A forged locator matches with probability 2^-32 (hint) and 2^-128 (tag) per attempt | locator, Section 3.4 | a probabilistic bound; forged locators are tested for cost and refusal (`redteam::T13`) |
| Witness safety holds for up to f faulty witnesses | Theorem 8 and Proposition 9 | the test and the model check f = 1; larger f is argued |
| Ratchet one-wayness and forward secrecy | Proposition 6 | a break of KMAC256 |

Theorem numbers refer to the paper (`docs/WHITEPAPER.md`).

### Compact: secret-bearing wraps versus first-contact wraps

Two different things share the Compact name, and they are covered by different theorems.

- A Compact wrap that carries the secret strand (an established relationship) is woven under the 512-bit relationship secret, and the data key is masked by the pad. It is covered by Theorem 1a. Breaking both its public-key strands does not open it (`redteam::S18`), and adding the relationship secret still does not, because the independent pad is missing (`redteam::S19`).
- A Compact wrap at first contact has no secret and no pad (flag no_pad). It is covered by Theorem 1b, which needs one unbroken strand. With both strands broken it is open (`redteam::S16`, broken by design). First-contact Compact is limited to short payloads by policy and refused for payment-otp (`redteam::F06`).

## 5. Known limits (what Abri does not survive)

| Limit | What the attacker needs | Evidence |
|---|---|---|
| Secret plus every strand plus the independent pad | the relationship secret, the pad secret and all four shared secrets | `redteam::S07` (Corollary 1) |
| Derived pad (kind 1) with the secret and every strand | the relationship secret and all four shared secrets; no independent pad exists | `redteam::S14`; use an independent pad (kind 2) for long-lived data |
| First contact with every strand broken | all shared secrets of the record; there is no secret at first contact | `redteam::S16` (Theorem 1b); the record is flagged and policy can refuse it |
| A re-wrap keeps the data key | the data key of the old record | `redteam::C4b`; after a key leak use re-encryption (`redteam::C4c`) |
| Custody failure | the secret stored next to the decapsulation keys, or one person who can read both | `redteam::S20` shows the independent pad survives it; the secret and pad together do not |
| A fault shared by both twin engines | a specification error, a shared reference bug or a miscompilation that hits both | stated in the paper; independent lineage, formal verification of the KEM libraries where available, fuzzing |
| Witness collusion beyond f, or coercion | more than f witnesses, or the controller and the reserve chain | stated in the paper; witnesses in separate organisations and jurisdictions |
| Size and profile leakage | a passive observer sees the profile byte, wrap count and padded length | stated in the threat model; body padding (R39) hides the exact length |
| KEL rows use a fast two-component test scheme | the red team KEL fixture signs with an ECDSA-based test scheme that declares an SLH-DSA component | the logic, quorum, delay and escape rules are the real ones; the signature primitives are tested separately in `abri-sig` |
| No human third-party audit | not applicable | see Section 7 |

## 6. Mutation matrix

Each mutant is a test-only change that removes one protection. The red team must win against the mutant and lose against the real build. Mutants exist only under the `mutants` feature of `abri-core`, which does not compile in release (`compile_error!` unless debug assertions are on), and nothing in the default build can reach them.

| Mutant | Protection removed | Row the attacker wins | Real build |
|---|---|---|---|
| R1 | the pad (`D = mu`) | `redteam::S06`, `redteam::S19`, `redteam::S20` | all survive |
| R3 | the first-contact gate (engine and policy) | `redteam::F06` | survives |
| R11 | recipient_id bound into the wrap | `redteam::T03`, `redteam::T10` | survive |
| R12 | wrap_count and recipient set authenticated | `redteam::T03`, `redteam::T09` | survive |
| R22 | MAX_EPOCH_BEHIND | `redteam::F10` | survives |
| R28 | pending reserve escape freezes the key | `redteam::K04` | survives |

The test is `crates/abri-cli/src/redteam/mutants.rs::mutation_matrix`. Run it with `cargo test -p abri-cli --features mutants --offline mutation_matrix`. It asserts the real build has no unexpected row, that the targeted row is won under each mutant, and that no fixture errors.

## 7. Assessments

Assessed by several different large-parameter open AI models, run outside the development process, each attacking the release under worst-case assumptions (simulated classical, quantum and AI-assisted attacks, compromised authority key, stolen secrets, hostile peers and operators); every finding triaged and incorporated.

This is not a human third-party audit. None has been done yet. The assessments are evidence that a set of automated adversaries did not find a break after the findings below were fixed; they are not a substitute for a human audit and a fuzzing campaign on the release commit.

### Traceability: finding, disposition, where

The full finding list is in [TRACEABILITY.md](TRACEABILITY.md). The rows below are the findings that an executed attack here covers.

| Finding | Disposition | Where |
|---|---|---|
| A-01 migration mode skipped the floor, the secret-strand rule and the first-contact restriction | fixed: `open_for_migration` keeps the floor | `crates/abri/tests/regression_ext.rs::migration_mode_keeps_the_floor`, `redteam::F07` |
| A-02 no record replay store; a captured envelope opened every time | fixed: record identifier store, one open per identifier | `redteam::F01` |
| A-03 seal time skew and horizon enforced only as a flag | fixed: horizon is an error at open | `crates/abri/tests/regression_ext.rs::the_secrecy_horizon_is_enforced_at_open`, `redteam::F08` |
| W1 replay of a payment record | fixed (A-02); payment-otp is single use | `redteam::F01` |
| W2 migration bypass | fixed (A-01) | `redteam::F07` |
| W3 secret plus every strand | accepted limit (Corollary 1); custody guidance and an independent pad | `redteam::S07`, `redteam::S14`, `redteam::S20` |
| W4 a fault shared by both engines | accepted limit; stated in the paper | Section 5 |
| W5 witness collusion beyond f | accepted limit; stated in the paper | Section 5 |
| Compact with every strand broken and no secret | documented: Compact without the secret strand is first-contact only | `redteam::S16`, `redteam::S18` |
| Worst-case check 1: refusal without the secret strand | verified | `redteam::C1` |
| Worst-case check 2: key-half isolation | verified | `redteam::C2` |
| Worst-case check 3: epoch erasure | verified | `redteam::C3` |
| Worst-case check 4: re-wrap independence | verified; the data-key limit documented | `redteam::C4`, `redteam::C4b`, `redteam::C4c` |
| Worst-case check 5: cascade independence | verified | `redteam::C5` |
| Worst-case check 6: commitment split | verified | `redteam::C6` |
| Worst-case check 7: hold safety | verified | `redteam::C7` |
| Worst-case check 8: first-contact gate is an error | verified | `redteam::C8` |
| Recipient identifier not bound to its keys (report 1 item 10) | fixed: bound four ways | `redteam::T10`, `crates/abri-envelope/src/tests.rs::a_wrap_is_bound_to_the_keys_of_the_recipient_it_names` |
| Wrap count and frame length not authenticated (report 1 item 11) | fixed | `redteam::T09` |
| Locator search work (report 3 E1) | fixed: search scoped per mailbox | `redteam::F04` |
| Advisory and delegation attacks (reports 1 and 3, items H1 to H5, H8) | fixed in `abri-kel`; model checked | `redteam::K01`, `redteam::K02`, `redteam::K03`, `redteam::K05` |
| Pending reserve escape (report 3 H4) | fixed; mutant R28 shows the test bites | `redteam::K04` |

## 8. TLA+ configurations

TLC was run on every config on the final tree. A "no error" result means the whole bounded state space was explored. A "violation (expected)" result is the point of the config: it reverts one fix, or checks that a property is not vacuous, and TLC must find the defect.

| Config | Checks | TLC result |
|---|---|---|
| `docs/formal/Kel.cfg` | reserve escape, witness rotation, delay, thief heads, with the fixes on | no error, 1,552,258 distinct states |
| `docs/formal/KelAdv.cfg` | advisory heads and issuers: thief issuers cancelled by an escape, heads voided | no error, 49,783,351 distinct states |
| `docs/formal/KelFA1.cfg` | advisory heads with the head fix reverted | violation (expected): NoThiefHeadAfterEscape |
| `docs/formal/KelFA3.cfg` | advisory issuers with the issuer fix reverted | violation (expected): EscapeInTimeCancelsIssuer |
| `docs/formal/KelRB01.cfg` | witness rotation with the rotation fix reverted | violation (expected): ReserveKeepsItsWitnesses |
| `docs/formal/KelRB06.cfg` | witness liveness with the guard fix reverted | violation (expected): WitnessLiveness |
| `docs/formal/Policy.cfg` | policy is forward only, holds keep acceptance, automation never refuses | no error, 159,969 distinct states |
| `docs/formal/PolicyFlags.cfg` | non-vacuity: a Hold step must be able to change a flag | violation (expected): HoldStepsNeverChangeFlags |

Run one with `java -cp tla2tools.jar tlc2.TLC -config docs/formal/Kel.cfg docs/formal/Kel.tla` (the Policy configs use `Policy.tla`). KelAdv.cfg takes about 11 minutes on two cores.
