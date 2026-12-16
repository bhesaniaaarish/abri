# Assessment traceability

Abri was assessed by several different large-parameter open AI models, run outside the development process. Each was given the release package and asked to attack it under worst-case assumptions: simulated classical, quantum and AI-assisted attacks, a compromised authority key, stolen secrets, and hostile peers and operators. Earlier, separate independent reviewer passes ran internal adversarial reviews during development (white paper, Section 7.4). These were AI-model assessments, not a human third-party audit: no independent human audit has been performed yet, and one is recommended. Several assessors could not compile or run the code; the attacks they executed against reconstructions are reproduced in the test suite, and the suite is what demonstrates that they fail.

Every finding is listed once, with its disposition: **Fixed** (code or paper changed), **Documented** (stated as a limit or a deployment duty), **Phase 2** (a design change scheduled before release), **Roadmap** (considered, with its cost, white paper Section 9.2) or **Not valid** (with the reason). "WP" is docs/WHITEPAPER.md; "As x" points to the row that carries the same finding.

## Report 1 (adversarial design review)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 1.1 | Ratchet has no lag bound or resynchronization | Fixed (signed resynchronization event on the roadmap) | `crates/abri/src/epoch.rs` retained window, sender cadence, commit rate; WP 3.8, 9.2 |
| 1.2 | Authority-key theft can revoke issuers down to zero | Mitigated (delay and alerts; a residual halt after the delay without an escape is documented) | Issuer floor with delayed revocation; threshold basis raised on every revocation and never lowered until an escape; a revocation that would leave fewer issuers than the threshold is delayed like a below-floor one (abri-kel, FIX-M2); WP 3.10 |
| 1.3 | A forged Compromised advisory is permanent | Fixed | Erratum event, `Engine::apply_erratum`; WP 3.10 |
| 1.4 | Stream sequence numbers can jump the window unboundedly | Fixed | `MAX_SEQ_AHEAD` = 2^16, `WindowLimits::max_seq_ahead`; WP 3.7 |
| 1.5 | Accepted-handshake state grows without bound | Fixed | `StreamAcceptor` capacity 65,536 and per-sender rate; WP 3.7 |
| 1.6 | Label prefix-freeness assumed, not enforced | Fixed | abri-core registry test `the_whole_registry_is_prefix_free`; WP 3.1, 6.5 |
| 1.7 | dkdf and dcommit inputs can coincide for suffixed labels | Fixed | Reserved derivation labels refused in every build; WP 3.1 |
| 1.8 | Commitment non-binding under a one-hash break breaks non-repudiation | Fixed (phase 2): plaintext commitment in the signed header; the key commitment keeps hiding | `pt_commit` in `header_core`, `PlaintextCommitment`, test `signed_record_plaintext_commitment`; WP 3.6, Proposition 4(g), Table 16 |
| 1.9 | Corollary 1 overstated for mixed envelopes | Fixed (paper) | WP Corollary 1, Table 4, Table 18 |
| 1.10 | recipient_id not bound to the keys it names | Fixed | `recipient_keys` in a_w; WP 3.3, Proposition 4(c) |
| 1.11 | wrap_count and frame length unauthenticated | Fixed | a_w covers be32(wrap_count); frame AAD carries be32(len); WP 3.3, 3.4 |
| 1.12 | sealed_at sender-asserted with no skew check | Fixed | 300 s future skew and secrecy horizon checked at open; WP 3.4 |
| 1.13 | Content signature optional in the OTP example | Fixed | `payment-otp` is signed and single use; `payment-notice` added; WP 3.4, 8.6 |
| 1.14 | Pre-authentication work priced as a filter, not a work factor | Documented | WP 3.8 (Amplification), Section 10 item 18 |
| 1.15 | First contact sits exactly on the floor | Documented (deliberate, justified) | WP 3.13 |
| 1.16 | A 1,024-wrap envelope forces a full parse before the locator | Fixed | 64 KiB recipient-identifier cap; identifiers digested after the locator resolves; WP 3.4 |
| 1.17 | FrodoKEM, HQC and DHKEM lineages least verified | Documented; roadmap | WP 6.5, 9.2 items 3 and 4 |
| 1.18 | IND-KS carries Theorem 2(b) without evidence | Documented | WP 4.2, Table 13, Section 10 item 2 |
| 1.19 | Theorem 7(b) lacks a quantum clause | Fixed (paper) | WP Theorem 7(b) |
| 1.20 | StreamDigest2 undefined | Fixed (paper) | WP 3.1, Table 13, Proposition 4(a) |
| 1.21 | Escape cannot change the authority algorithm set | Documented (scheme migration governance) | WP 3.11, Section 10 item 24 |
| 1.22 | A single host can originate an irreversible global change | Documented (governance controls) | WP 3.12, Section 10 item 25 |
| 1.23 | Vendor freeze against expected implementation faults | Documented (revendor and advisory process) | WP 6.4, SECURITY.md |
| 1.24 | Two-step lifeboat ceremony is unresumable | Documented (one-process requirement, crash consequence) | WP 3.11, Section 10 item 23; RUNBOOK section 4 |
| 1.25 | Per-customer keys, relationship caps and bundle storage not reconciled | Documented | WP 8.7 step 4; USE-CASES section 3 |
| 1.26 | Advisory-key denial of service not priced | Documented | WP 3.13 (Pricing an authority-key theft), Section 10 item 19 |
| 1.27 | Anchor bootstrap is slow | Documented | WP 3.10 (Cost of the anchor) |
| 1.28 | Streamed opens need 2x disk and O_TMPFILE | Documented | WP 6.2, Section 10 item 22; USE-CASES section 8 |
| 1.29 | 2·window_id + dir unchecked | Fixed | Checked arithmetic, `MAX_WINDOW_ID`; WP 3.7 |
| 1.30 | Two-pass open TOCTOU | Fixed | One descriptor; fingerprints keyed by a per-open secret salt; WP 3.4 |
| 1.31 | Review history not of the released version | Documented | WP 7.4, document control; README; SECURITY.md |
| 1.32 | Table and section structure | Fixed (paper) | WP Tables 12, 15, 23; Sections 6 and 9 subsections; Theorem 8 clause order |

## Report 2 (pre-release test and code review)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 2.F-01 | .cargo/config.toml lacks the SPDX header | Assigned to the release process | `.cargo/config.toml` header in the release package |
| 2.F-02 | Audit history not evidenced | Documented | WP 7.4; this file; README; SECURITY.md |
| 2.F-03 | 'AI attack' undefined | Documented | WP 2.6 (definition, Table 8, tagline traced) |
| 2.F-04 | Testing strands have no compile-time guard | Fixed | `compile_error!` without debug assertions; policy rule 6; WP 6.3 |
| 2.F-05 | Release-candidate crate in the default build | Documented | WP 6.4; CHANGELOG release notes; README; SECURITY.md |
| 2.F-06 | Benchmark size does not reproduce; units mixed | Fixed (units); benchmark re-run by the release process | WP Table 23 in ms |
| 2.F-07 | Missing relationship secret reported as an AEAD failure | Fixed | `Error::NoSecret` in the failure log; WP 3.4 |

## Report 3 (layer-by-layer attack surface)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 3.A1 | Locator amplification not quantified | Documented | WP 3.8 (Amplification) |
| 3.A2 | Epoch ratchet jump by a peer | Fixed | As 1.1 |
| 3.A3 | Locator timing oracle | Documented | WP 3.8 (What the timing of a refusal reveals) |
| 3.A4 | Handshake-state flooding | Fixed | As 1.5 |
| 3.A5 | Envelope-size parse DoS | Fixed | As 1.16 |
| 3.A6 | Argon2 memory per concurrent attempt | Documented | WP 6.3, 8.3; USE-CASES section 5 |
| 3.B1 | wrap_count unauthenticated | Fixed | As 1.11 |
| 3.B2 | Frame len unauthenticated | Fixed | As 1.11; StreamDigest2 also covers it (WP 3.1) |
| 3.B3 | recipient_id not bound to ek | Fixed | As 1.10 |
| 3.B4 | Chunk size can make a valid but unopenable stream | Fixed; not valid as stated (fingerprints are grouped, not refused) | 64 MiB group bound at seal and open; WP 3.4 |
| 3.B5 | Prefix layout depends on a 64-byte recipient_id | Not valid: the identifier is length-prefixed (1 to 255 bytes) | WP 3.4 |
| 3.B6 | Flag bits 1 to 7 must be zero | Documented (deliberate strictness) | WP 3.4 |
| 3.B7 | sealed_at unauthenticated and returned | Fixed | As 1.12 |
| 3.C1 | dkdf/dcommit input collision | Fixed | As 1.7 |
| 3.C2 | Non-binding breaks non-repudiation | Documented; design change in phase 2 | As 1.8 |
| 3.C3 | Corollary 1 and Table 4 false for first contact | Fixed (paper) | As 1.9 |
| 3.C4 | Proposition 4(b) is ROM-only | Fixed (paper) | WP Proposition 4(b), Table 12 |
| 3.C5 | IND-KS unbacked | Documented | As 1.18 |
| 3.C6 | No key validation on bundle import | Fixed | `PeerBundle::check_keys`, `KemStrand::check_ek`; WP 4.5 |
| 3.C7 | No public-key validation before encapsulation | Fixed | As C6 |
| 3.D1 | No lag bound, no resynchronization | Fixed | As 1.1 |
| 3.D2 | Ratchet cadence unspecified | Fixed | Sender steps at most once per 24 h on the first seal after the period; WP 3.8 |
| 3.D3 | Ratchet and KCV need the joined secret | Documented | WP 3.8 (Dual control) |
| 3.D4 | Forward secrecy scoped to epochs only | Documented | WP Proposition 6, Table 6, 3.8, Section 10 item 8 |
| 3.D5 | 2·window_id + dir unchecked | Fixed | As 1.29 |
| 3.E1 | Locator search is store-wide | Not valid: the search is per addressed mailbox; regression test added | WP 3.8; test `the_locator_search_is_scoped_to_the_addressed_mailbox` |
| 3.E2 | R is a permanent linkability escrow | Documented; per-epoch hint keys in phase 2 | WP 3.8 |
| 3.E3 | Hint brute force by an R-holder | Documented (an R-holder computes hints directly) | WP 3.8, Table 9 |
| 3.E4 | Blind-index limits on low-entropy and Unicode fields | Documented; 8-byte minimum in phase 2 | WP 8.7 step 2; USE-CASES section 3 |
| 3.E5 | Shredding leaves metadata | Documented | WP 8.7 (What shredding leaves); USE-CASES section 3 |
| 3.E6 | Store-wide theft | Documented | WP 8.7 step 5 |
| 3.F1 | Unbounded sequence jump | Fixed | As 1.4 |
| 3.F2 | 2^20 messages per day is about 12 per second | Documented | WP 3.7 (Window limits at volume); USE-CASES section 8 |
| 3.F3 | Per-message overhead is 81 bytes, not 2.6 | Fixed wording; not valid as stated (2.6 bytes was the handshake amortization) | WP 7.1 |
| 3.F4 | Pipe open buffers everything; iOS | Documented; not applicable (no mobile bindings; longer streams are refused) | WP 6.2 |
| 3.F5 | Two-pass TOCTOU | Fixed | As 1.30 |
| 3.F6 | StreamDigest2 undefined | Fixed (paper) | As 1.20 |
| 3.G1 | First contact on the floor | Documented | As 1.15 |
| 3.G2 | First-contact stream as a disk bomb | Documented | WP 6.2; USE-CASES section 8 |
| 3.G3 | A single weak wrap halts the envelope | Documented | WP 3.4 |
| 3.G4 | Sender picks the intent and hence the floor | Documented | WP 3.4 (Open-time checks) |
| 3.G5 | Content signature optional in the OTP example | Fixed | As 1.13 |
| 3.H1 | Revoke-all halts the fleet | Mitigated | As 1.2 |
| 3.H2 | Revoke to N = 1 | Mitigated | As 1.2 |
| 3.H3 | Thief replaces the witness set after D·P | Fixed (delay existed; alerts added) | `KelAlert` witness-set alerts; WP 3.10 |
| 3.H4 | Thief outruns a reserve escape | Fixed | Pending reserve escape freezes revocations, witness changes, issuers and later reserve escapes; WP 3.10 |
| 3.H5 | Forged Compromised is permanent | Fixed | As 1.3 |
| 3.H6 | Label prefix-freeness | Fixed | As 1.6 |
| 3.H7 | Single host originates an irreversible change | Documented | As 1.22 |
| 3.H8 | Keyless canary claims not freshness-bound | Fixed | `BoundClaim`, `observe_bound_canary_claim`; WP 3.12 |
| 3.H9 | All time sources wrong together | Fixed | `TrustAnchor::observe_time`, `Error::TimeAnomaly`; WP 3.10 |
| 3.H10 | Fast fleet clock shortens D·P | Documented; corrected (the loss is a constant, not per checkpoint) | WP 3.10 |
| 3.H11 | Advisory-key DoS not priced | Documented | As 1.26 |
| 3.H12 | Log bloat | Documented | WP 3.10 (Cost of the anchor) |
| 3.H13 | Escape cannot change the algorithm set | Documented | As 1.21 |
| 3.H14 | A broken successor family still succeeds, flagged | Documented; partly not valid (Compromised successors are refused) | WP 3.11 |
| 3.H15 | Trust ends in a local pin | Documented; roadmap | WP 3.10, 9.2 item 6, Section 10 item 28 |
| 3.I1 | One-off precomputation indistinguishable from a break | Documented | WP 3.12 (What a canary claim proves) |
| 3.I2 | HQC decapsulation failures as attack surface | Documented | WP 3.12 (HQC decapsulation) |
| 3.I3 | Pepper is not a second factor against store compromise | Documented | WP 8.3; USE-CASES section 5 |
| 3.I4 | Identity-file Argon2 parameters unauthenticated until Argon2 runs | Documented (minimum refused before work) | WP 6.3 |
| 3.I5 | Operator weakenings are silent | Fixed | `Engine::weak_settings` warnings through the failure log; WP 6.3 |
| 3.J1 | Both components on one medium | Documented | WP 3.8 (Dual control) |
| 3.J2 | A custodian choosing a component | Documented | WP 3.8 (Dual control) |
| 3.J3 | Replacement needs a full join for the KCV | Documented; not valid as stated (the installed HSM computes it) | WP 3.8 (Dual control) |
| 3.J4 | Decapsulation keys per relationship; per-customer cap | Documented; partly not valid (decapsulation keys are per identity) | WP 8.7 step 4 |
| 3.K1 | FrodoKEM decapsulation side channel, untwinned | Documented; roadmap | WP 6.5, 9.2 items 3 and 4 |
| 3.K2 | Locator search leaks the matched relationship to a co-resident observer | Documented (outside the claims) | WP 3.8 |
| 3.K3 | FFI signatures unversioned | Fixed | `abri_abi_version`, `scripts/abi_hash.py`; WP 6.1 |
| 3.K4 | Caller-ignored return codes | Documented in the C header contract | docs/FFI.md |
| 3.K5 | Vec reallocation defeats zeroize | Documented; not valid for the staging sink (it zeroizes on growth) | WP 6.3 (Residual copies) |
| 3.K6 | Opened file permissions on mobile | Not applicable (no mobile bindings); files are 0600 | WP 6.2 |
| 3.K7 | O_TMPFILE unsupported on network file systems | Documented | As 1.28 |
| 3.K8 | Vendored dependencies receive no upstream fixes | Documented | As 1.23 |
| 3.K9 | P-384 cross-check is the same lineage | Documented | WP 6.1, 6.5 |
| 3.K10 | libcrux proofs trust F* models; one compiler | Documented | WP 3.12 |
| 3.K11 | Ceremony unresumable | Documented | As 1.24 |

## Report 4 (quantum and AI attack surface)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 4.Q1 | Locator tag and hint lack post-quantum margin | Not valid as stated (no search with R; online without R); tag widening in phase 2 | WP Table 9; phase 2 item 3 |
| 4.Q2 | record_id term not quantum-true | Documented (statistical term over honest draws) | WP Theorem 1, Table 9 |
| 4.Q3 | Hiding argument is classical-oracle only | Documented; pad in phase 2 | WP Lemma 1 scope; phase 2 item 1 |
| 4.Q4 | P-384 in four places; witness quorum | Documented (reference witnesses are three-way); custom schemes in phase 2 | WP 2.7; phase 2 item 4 |
| 4.A1 | ML side channel on FrodoKEM | Documented; roadmap | WP 6.5, 9.2 |
| 4.A2 | Metadata linkage by size and cadence | Documented; padding in phase 2 | WP 2.1, 3.8; phase 2 item 5 |
| 4.A3 | Protocol-model inference | Fixed parser edges (1.4, 1.11, B4); fuzzing in phase 2 | phase 2 item 6 |
| 4.A4 | ML code audit of the FFI | Fixed (versioned ABI); a human audit of the C boundary is recommended | As 3.K3; WP 7.4 |
| 4.A5 | Provisioning social engineering | Documented; signed transcript in phase 2 | WP 3.8; phase 2 item 6 |
| 4.A6 | Password-grammar attacks on identity files | Documented | WP Table 8, 6.3 |
| 4.A7 | Agentic incident exploitation | Fixed | As 1.2, 1.3, 3.H3, 3.H4 |
| 4.Fix 1 | Secret-masked data key (pad) | Fixed (phase 2) | `mu = D XOR pi`, pad kinds 0, 1, 2, tests `mu_is_not_d`, `independent_pad_secret_needed`, `pad_bound_to_record_id_and_epoch`; WP 3.3, Theorem 1, Corollary 1, Table 18 |
| 4.Fix 2 | Commitment binding under a one-hash break | Fixed (phase 2): hiding kept, non-repudiation moved to a signed plaintext commitment | `dcommit` kept; `pt_commit = digest2("ABRI-ENV-PLAINTEXT-v1", [salt, plaintext])`; WP 3.6, Proposition 4(d) and 4(g) |
| 4.Fix 3 | n-of-n weave, third cipher layer | Roadmap | WP 9.2 item 1 |
| 4.Fix 4 | Fourth counted family; independent twins | Roadmap | WP 9.2 items 2 and 3 |
| 4.Fix 5 | Recovery edges in the state machine | Fixed (resynchronization event on the roadmap) | As 1.1, 1.2, 1.3, 3.H4 |
| 4.Fix 6 | Replace the pin as root of trust | Roadmap | WP 9.2 item 6 |
| 4.Fix 7 | Binding and parser edges | Fixed | As 1.6, 1.7, 1.10, 1.11, 1.20, B4 |
| 4.Fix 8 | Metadata hardening | Fixed (phase 2: padding, 8-byte index minimum, per-period hints); entropy warning not built | `PadMode`, `FLAG_PADDED`, `MIN_INDEX_LEN` = 8, `HintKey`; WP 3.4, 3.8, 8.7 |
| 4.Fix 9 | AI-specific engineering | Phase 2 (differential tests, fuzzing, signed transcript); masking on roadmap | phase 2 item 6; WP 9.2 item 4 |

## Report 5 (consolidated hardening program)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 5.R1 | Pad the data key (2-of-2) | Fixed (phase 2); the 2-of-2 property holds for an independent pad secret only | Pad kinds, `wrap_core`, `rewrap_remask`; WP 3.3, Theorem 1 |
| 5.R2 | Pad secret as first-class secret | Fixed (phase 2) | `PadSecret`, `PeerBundle::with_pad_secret`, `Identity::install_pad_secret`; WP 3.3 |
| 5.R3 | no_pad as declared downgrade | Fixed (phase 2) | `FLAG_NO_PAD` 0x02, three parse rules, `payment-otp` refuses first contact; WP 3.3, 3.4, Table 18 |
| 5.R4 | Three-of-four commitment | Evaluated; not adopted as proposed: no BLAKE3, dual-hash plaintext commitment instead | Black-box trade-off, Proposition 4(f); `digest2` plaintext commitment; WP 3.6 |
| 5.R5 | Six-of-six weave | Roadmap | WP 9.2 item 1 |
| 5.R6 | Three-layer cascade | Fixed (phase 2) for Maximum and `payment-otp` only: +195.4 percent at 1 MiB against a 25 percent threshold | Ascon-AEAD128 third layer, `cascade_layers`, test `any_single_layer_key_protects_integrity`; WP 3.5, Proposition 5 |
| 5.R7 | Fourth counted KEM family | Roadmap | WP 9.2 item 2 |
| 5.R8 | Locator widened | Fixed (phase 2): 128-bit tag | Locator 44 bytes; test `locator_tag_128_and_hints_per_period`; WP 3.4, 3.8 |
| 5.R9 | record_id term classical | Documented | WP Theorem 1, Table 9 |
| 5.R10 | No reliance on the commitment for hiding | Fixed (phase 2) | Theorem 1(a) uses no commitment property; WP 4.3 |
| 5.R11 | recipient_id bound to keys | Fixed | As 1.10 |
| 5.R12 | wrap_count authenticated | Fixed (in a_w, not header_core) | As 1.11 |
| 5.R13 | Frame len in A_j | Fixed | As 1.11 |
| 5.R14 | chunk_size validated at seal | Fixed | As 3.B4 |
| 5.R15 | sealed_at skew-checked | Fixed (future skew and horizon; the seal time stays a sender claim) | As 1.12 |
| 5.R16 | Content signature mandatory for payment-otp | Fixed | As 1.13 |
| 5.R17 | Prefix layout fixed | Not valid: length-prefixed identifier | As 3.B5 |
| 5.R18 | Registry prefix-free | Fixed (label not length-prefixed, to keep the format) | As 1.6 |
| 5.R19 | dkdf/dcommit reserved class | Fixed | As 1.7 |
| 5.R20 | StreamDigest2 defined | Fixed (paper) | As 1.20 |
| 5.R21 | Versioned flags | Fixed (phase 2): `known_flags(version)` | `FLAG_SIGNED`, `FLAG_NO_PAD`, `FLAG_PADDED`; WP 3.4 |
| 5.R22 | MAX_EPOCH_BEHIND and retained epochs | Fixed (retained window, `MAX_EPOCH_BEHIND` = 32; persisted in identity file version 4) | As 1.1; test `retained_epochs_and_pad_secrets_survive_a_restart`; WP 3.8 |
| 5.R23 | Resync event | Roadmap | WP 9.2 item 5 |
| 5.R24 | Ratchet cadence specified | Fixed | As 3.D2 |
| 5.R25 | MAX_SEQ_AHEAD | Fixed | As 1.4 |
| 5.R26 | Handshake store capped | Fixed | As 1.5 |
| 5.R27 | Revocation floor | Fixed (floor of three, delayed revocation) | As 1.2 |
| 5.R28 | Pending escape blocks further escapes | Fixed | As 3.H4 |
| 5.R29 | Erratum | Fixed | As 1.3 |
| 5.R30 | Witness-set changes audited | Fixed (alerts) | As 3.H3 |
| 5.R31 | Escape may change the algorithm set | Documented (scheme migration through a new controller) | WP 3.11 |
| 5.R32 | Compiled-in root | Roadmap | WP 9.2 item 6 |
| 5.R33 | Three anchors | Roadmap | WP 9.2 item 6 |
| 5.R34 | Signed freshness beacon | Roadmap | WP 9.2 item 6 |
| 5.R35 | Bounds audited at pin | Fixed (phase 2): bounds outside their compiled range are refused at anchor pin | `bounds.toml`, `bounds::check_pin`, `scripts/check_bounds.py`; WP 6.3 |
| 5.R36 | Absolute time check | Fixed against the local monotonic clock; beacon on the roadmap | As 3.H9; WP 9.2 item 6 |
| 5.R37 | Three-way witness cosignature | Fixed (phase 2): a post-quantum component is required in every witness scheme | `KelError::WitnessNotPostQuantum`, `has_post_quantum_component`; WP 3.10, 2.7 |
| 5.R38 | Reserve escape as stopgap | Fixed | As 3.H4 |
| 5.R39 | Body padding | Fixed (phase 2) | `PadMode` Chunk, Buckets, None; `Engine::set_padding`; WP 3.4 |
| 5.R40 | Per-epoch hint keys | Fixed (phase 2) | `HintKey` per period of 16 epochs; WP 3.4, 3.8 |
| 5.R41 | Blind index 8-byte minimum | Fixed (phase 2) | `MIN_INDEX_LEN` = 8; `BlindIndex::from_hex` refuses shorter; WP 8.7 |
| 5.R42 | Optional batch and delay | Not adopted; documented as visible metadata | WP 2.1 |
| 5.R43 | Receiver-only storage relationships | Partly: receiver-only is a provisioning rule, not a cryptographic separation | `storage_secret` crate-private, one reader (`BlindIndexKey::for_column`); a receiver-held seed is on the roadmap; WP 3.8, 9.2 item 7 |
| 5.R44 | Verified or hardware twins | Roadmap | WP 9.2 item 3 |
| 5.R45 | Masked decapsulation | Roadmap | WP 9.2 item 4 |
| 5.R46 | Constant-time audit | Recommended for the human audit | WP 6.5, 7.4 |
| 5.R47 | Formal parser model | Not adopted in 0.1.0; fuzzing in phase 2 | phase 2 item 6 |
| 5.R48 | Twin diff-fuzzer and adversarial corpus | Phase 2 | phase 2 item 6 |
| 5.R49 | FFI signatures versioned | Fixed | As 3.K3 |
| 5.R50 | Revendor SLA | Documented (process) | WP 6.4; SECURITY.md |
| 5.R51 | Endpoint attestation surfaced | Not adopted (endpoints outside every claim) | WP 2.1 |
| 5.R52 | Channels differ in medium | Documented | WP 3.8 |
| 5.R53 | Signed provisioning transcript | Phase 2 | phase 2 item 6 |
| 5.R54 | Pad secret on its own channel | Fixed (phase 2): an independent pad secret, installed out of band | `install_pad_secret`; no ratchet; WP 3.3 |
| 5.R55 | Desync runbook step | Documented | docs/RUNBOOK-BREAK-DAY.md section 3 |
| 5.R56 | Startup report of weakened bounds | Fixed (phase 2) | `AnchorPin::startup_report`, `Engine::startup_report`; WP 6.3 |

## Report 6 (attacks executed, quantum exposure)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 6.A-01 | Migration open skips the floor and secret rules | Fixed | `Policy::may_open` keeps the floor in migration mode; WP 3.15 |
| 6.A-02 | No record-level replay defence | Fixed | `abri::replay`, `Expect::record_unseen`, single-use intents; WP 3.4 (Record replay) |
| 6.A-03 | Secrecy horizon not enforced at open | Fixed | As 1.12 |
| 6.A-04 | Missing secret reported as an AEAD failure | Fixed | As 2.F-07 |
| 6.P2a | Compact sits outside Theorem 1 | Documented | WP abstract, Table 10, 3.2, 5.5; USE-CASES 1.2 |
| 6.P2b | Default's third family rests on a Candidate | Not valid: HQC is a Candidate and counts toward no floor; Default's third family is the symmetric family, and FrodoKEM is the counted non-module lattice strand | WP 3.2, 6.5 |
| 6.P2c | FrodoKEM-976 Grover cost 2^96 | Documented | WP Table 9 |
| 6.P2d | Practical record_id limit | Documented | WP Theorem 1 |
| 6.P2e | Per-relationship epoch floor against old-wrap replay | Not adopted: conflicts with the retained-epoch window; record replay store adopted instead | As 6.A-02 |

## Report 7 (worst-case survival)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 7.W1 | Record replay | Fixed | As 6.A-02 |
| 7.W2 | Migration bypass | Fixed | As 6.A-01 |
| 7.W3 | Secret plus every strand | Documented (the only total failure) | WP Corollary 1, Table 18 |
| 7.W4 | Fault shared by both engines | Documented | WP 3.12, 6.5 |
| 7.W5 | Witness collusion beyond f, coercion | Documented (outside every claim) | WP 2.1 |
| 7.S1 | Envelope sizes leak profile and length | Documented; padding in phase 2 | WP 2.1; USE-CASES 1.2; phase 2 item 5 |
| 7.S2 | Profile doctrine by data lifetime | Documented | WP 5.6; USE-CASES 1.2 |
| 7.S3 | Break-day runbook and four alert signals | Documented | docs/RUNBOOK-BREAK-DAY.md |
| 7.S4 | Hand-built KMAC and LMS layer | Not valid for KMAC (SP 800-185 composition on cSHAKE256, cross-checked); LMS layer named for the human audit | WP 6.5, 7.4 |
| 7.S5 | No fuzzing | Phase 2 | phase 2 item 6 |
| 7.S6 | No reproducible build or signed artefact | Documented (reproducibility notes); signing on the release process | BUILD.md |
| 7.S7 | One host holds the authority key | Documented; threshold signing not adopted | WP 3.11 (custody), RUNBOOK section 4 |
| 7.S8 | No published audit | Documented | WP 7.4; README |

## Pre-push verification audit (rows PP)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| PP.H-1 | Hop-by-hop re-wrap fails for relationship-derived pads; the payment one-time password example exits 1 | Fixed | `rewrap` refuses a relationship pad with `PadNotCarriable` and works for an independent pad secret and first contact; key rotation uses `rewrap_remask`; example, benchmark and USE-CASES provision a `PadSecret`; tests `rewrap_then_open_for_every_pad_kind_and_profile`, `rewrap_of_a_first_contact_record_opens`, `documented_key_rotation_preserves_data`; WP 3.6, 3.8, 8.6, 8.7 |
| PP.H-2 | Tracked files name the build environment and internal tooling | Fixed | Internal briefs, interface notes, rename notes and bytecode removed; `.gitignore` covers `__pycache__/` and `*.pyc`; the whole tree searched for tooling and environment references |
| PP.M-1 | Paper overclaims the ingress commitment check and the relationship pad re-wrap | Fixed | WP 3.6 and 3.8 restate the re-wrap per pad kind; the ingress cannot detect a corrupted carried payload, the final recipient verifies |
| PP.M-2 | Paper sizes do not match the code | Fixed | Default body padding is a 256-byte granule, fixed buckets stay for `payment-otp`, configurable per intent; Tables 1, 22 and 23 and the payment-otp example size re-measured; `abri bench` labels print sizes computed from the code and checked against the sealed record; test `padding_default_is_small_and_configurable_per_intent` |
| PP.M-3 | No rollback detection for the identity file | Documented, mitigated | `Identity::epoch_checkpoint` and `Identity::check_not_rolled_back` against an external anchor; the limit is stated in SECURITY.md and WP 3.8; test `identity_rollback_is_detected_against_a_checkpoint` |
| PP.M-4 | Key store drops the retained-epoch window | Fixed | A key store persists the window next to the 152-byte secret; test `key_store_persists_the_retained_epoch_window` |
| PP.M-5 | Receiver never enforces the cascade layer count | Fixed | `precheck_parsed` refuses fewer layers than the policy needs; a streamed head with any count but two is refused; test `receiver_refuses_a_cascade_downgrade` |
| PP.M-6 | Test count only partly reproduced | Fixed | Per-crate counts and the exact command in docs/ATTACKS-TESTED.md |
| PP.L-1 | `redteam` reaches libabri_ffi through feature unification | Documented | SECURITY.md, WP 7.6: build release libraries per package |
| PP.L-2 | `mutants` and `testing` guards key off debug assertions | Documented | SECURITY.md |
| PP.L-3 | FFI and CLI cannot provision pad secrets | Documented | docs/FFI.md, docs/CLI.md, SECURITY.md |
| PP.L-4 | Issuer floor (1.2) described as fixed | Fixed | 1.2, 3.H1 and 3.H2 now say Mitigated |
| PP.L-5 | Public test seams for the clock | Documented | SECURITY.md |
| PP.I-1 | epoch.rs header stale | Fixed | Module documentation updated |
| PP.I-2 | CHANGELOG says header version 5 for streams and cites a missing change log | Fixed | Version 7; reference removed |
| PP.I-3 | BUILD.md refers to vendor files absent from the tree | Fixed | BUILD.md states that the release step writes them |
| PP.I-4, 13.I-7 | Release test impossible by design; trust_anchor usage exit | Not valid | By design (fail closed; usage text) |
| PP.I-5 | AI-assessment disclosure text | Documented | Disclosure, kept; the wording no longer names review tooling |
| PP.I-6 | payment-otp example used kind-1 secrets only | Fixed | As 13.H-1 |

## Reports 8 to 11 (positioning, design proposal, worst-case check, verdict)

| ID | Finding | Disposition | Where |
|---|---|---|---|
| 8 | Positioning against classical, PQC-only and hybrid designs | Documented | WP Abri at a glance (Table 1); README |
| 9 | CO-004: speed, profile ladder and two-tier re-wrap for a later version | CO-004: speed items evaluated; see the CO rows below | WP 7.2, 7.7 |
| 9.CO-401 | Profile in `wrap_core` | Fixed (phase 2) | Profile and layers inside `header_core`; test `profile_and_layers_authenticated_rewrap_keeps_signature`; WP 3.3, 3.4 |
| 9.CO-402 | Cascade layers authenticated | Fixed (phase 2) | `layers` byte in the header; WP 3.4, 3.5 |
| 9.CO-403 | Per-epoch hints | Fixed (phase 2) | As 5.R40 |
| 9.CO-406, 430, 431 | Re-wrap carries `mu`, never `D` | Fixed (phase 2) | `rewrap` and `rewrap_remask`; WP 3.3, 3.8 |
| 9.CO-410, 411 | Drop P-384 and HQC from Default | Evaluated; not adopted: two counted families against a floor of three | Table 26; WP 7.7 |
| 9.CO-412, 413 | Classic McEliece as a Primary strand | Evaluated; not adopted: 53 ms and 1 MiB per open; kept as Standby | Table 26; WP 7.7, 9.2 |
| 9.CO-440, 442 | Key cache and parallel strands | Fixed (phase 2); wall-clock gain with real strands not measured | Tests `parallel_encapsulation_is_byte_identical_to_sequential_over_1000_seals`; WP 7.2 |
| 9.CO-441 | Single KMAC over the transcript | Not adopted: removes the dual-PRF property | WP 7.7 |
| 10 | Worst-case check of Theorem 1 and eight verification checks | Documented; checks map to the executed attack checks | WP 5.5, 6.5 |
| 11a | Headline claim restated | Documented | WP abstract; README |
| 11b | Time horizons and security survival versus continuity | Documented | WP 5.7 |
| 12.1 | KMAC256 and HMAC-SHA-512 checked against ACVP, SP 800-185, Wycheproof and RFC 4231 vectors | Fixed | WP 7.6; vendored vectors hashed in testdata/kat/SOURCES.json |
| 12.2 | LMS verifier panic on foreign type code (F1) | Fixed | Header check before hbs-lms; WP 7.5 Table 25 |
| 12.3 | LMS key zeroization, crash-safety and no seed export (F2) | Fixed | ExpandedKey and ScrubOnDrop guards, four injected faults, lms_no_seed_export; WP 7.5, 7.6 |
| 12.4 | Fuzz targets, cargo-deny, cargo-audit, Miri | Documented | CI only, not run locally; WP 7.6 |
| 12.5 | Reproducible build and SBOM | Fixed | Identical hashes; SPDX 2.3, 199 packages; WP 7.6 |

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
