# Break-day runbook

What to do when an algorithm, an implementation or an authority key is suspected broken, and when a relationship falls out of step. Every step names the Abri call or command that performs it. Rehearse the whole runbook on a staging deployment every quarter: a runbook nobody has run is not a procedure.

Background: white paper Sections 3.10 to 3.14 (key event log, lifeboats, detection, policy), 5.5 (survival matrix) and 5.7 (security survival versus business continuity).

## 1. The four alert signals, and log alerts

Alert on the first occurrence of each, not on a rate. None of them is noisy, and the detector's trigger budget (eight triggers per window, a ten-minute cooldown per subject) already stops a forced action from stopping traffic.

| Signal | Where it appears | What it means |
|---|---|---|
| Twin disagreement | `Signal::TwinDisagreement`, passed to `Engine::observe`; the detector answers with `SafeAction::PlaceHold` on the twin's implementation identity | The two ML-KEM or ML-DSA engines produced different results for one input: a fault in one engine, a miscompilation or a hardware fault. The operation already failed closed. |
| A canary presentation that does not verify | `Signal::CanaryTriggered` through `Engine::observe`, or a verdict from `abri_canary::ClaimVerifier::verify` below the Hold ceiling passed to `Engine::observe_canary_claim`; the detector answers with `SafeAction::Alarm` | Someone is presenting answers to canary challenges. Unverified, it is an alarm only; verified at full width by two independent engines, `observe_canary_claim` places a Hold. |
| Repeated signature failures | `Signal::ForgeryAttempt` through `Engine::observe`; `Error::BadSignature` and `Error::OpenFailed` (detail `SignatureRequired` or a signature error) in the `Engine::with_failure_log` hook | A forgery attempt against a content, endorsement, advisory or log signature. |
| Log alerts | `Kel::drain_alerts`: `KelAlert::WitnessSetChangePending`, `WitnessSetChangeCancelled`, `WitnessSetChanged`, `IssuerRevocationCancelled`; failure log: `Error::TimeAnomaly`, `Error::AdvisoryWithdrawn`, `Error::WeakSetting` | A witness-set change or an issuer revocation below the floor is the step a thief of the authority key needs; certified time drifting from the local monotonic clock; an erratum applied; a weakened setting. Treat the first three as authority-key incidents. |
| Any policy Hold | A returned `SafeAction::PlaceHold` or `SafeAction::HoldAlgorithm`, or an applied advisory that places a Hold | A strand stops counting toward floors unless the floor needs it. Holds change flags, never acceptance, but every Hold is a human decision point. |

Wire the hook once at start-up: `Engine::with_failure_log(|e| ...)` receives the detailed cause of every failed open (callers see only `Error::OpenFailed`) and the `Error::ProfileMismatch` warning of opens that succeed. Send it to a local log only, never to the sender.

## 2. The break-day procedure

1. **Confirm the signal and record it.** Confirm a canary claim with `abri_canary::ClaimVerifier::verify` on a second host with its own engines, a twin disagreement by replaying the input on independent hardware, or an external advisory by its signatures. Record the signal, its evidence and the time in the incident log before acting.
2. **Raise the intents that carry the exposed algorithm.** Automation may already have done so (`SafeAction::RaiseProfile`, `SafeAction::EnableStandby`); otherwise the issuers sign an advisory that raises the intent profiles and enables the standby strands of the family, applied with `Engine::apply_authority_advisory`, or `Engine::apply_certified_advisory` on an anchored engine. Automation can raise and never lower.
3. **Re-wrap hot data away from the broken strand.** Run the census (`abri_ops`) and re-wrap affected envelopes with `Engine::rewrap_remask` (the owner's re-wrap, which unmasks and masks again; the relay `Engine::rewrap` refuses a relationship-pad record) to recipients whose profile does not need the broken strand; use `Engine::migrate_rewrap` (carry) or `Engine::migrate_rewrap_remask` (owner re-wrap) only in the migration orchestrator and only for envelopes that cannot open otherwise. Re-seal anything whose secrecy lifetime is longer than the time the migration needs.
4. **If signing broke, escape the authority key.** The custodians bring the sealed primary `Lifeboat`, append its escape event (`Lifeboat::escape_event_body`, `Lifeboat::sign_escape`, `Kel::append_event`) and let the witnesses certify it. The one-time LMS signature was fixed at the ceremony, so this is a prepared move, not a decision under pressure. Then re-certify, in sequence, the bundles and delegations to keep (each a signed `EventBody::BundleCertification` or `EventBody::Delegation`).
5. **Rotate the pairwise secrets** of the relationships that carried exposed traffic: `abri secret new`, `split`, `join`, `install` on the command line, or `SecretStrand::generate` and `Identity::replace_secret_for` with the installed key check value, authorized out of band through the provisioning channel.
6. **Publish the checkpoint and the evidence.** Let the next certified checkpoint cover the escape and the re-certifications, and give counterparties the log so their anchors advance (`Engine::advance_trust_anchor`, `Engine::advance_trust_anchor_with_entries`); stamp the migration records into evidence trees.
7. **Only then move the algorithm to Compromised.** That is a signed advisory by M of N issuers, each of whom re-verified the evidence on its own host, with a named third verifier (white paper, Section 3.12). It cannot be undone; only an advisory of an earlier generation, forged in a thief's window or signed in error, can later be withdrawn, by a certified erratum after an escape (`Engine::apply_erratum`).

   *Withdrawal window.* A policy keeps the most recent 4096 applied advisories (`abri_policy::MAX_WITHDRAWABLE`). When the 4097th is applied, the oldest is folded into the policy's signed base and can no longer be withdrawn by an erratum; `Policy::withdraw_advisory` then fails with "no applied advisory has this hash (never applied here, or older than the most recent 4096 and folded into the base)". An erratum against an advisory that old needs a replacement policy (`Engine::with_policy` with a newly signed policy), not a withdrawal.

   *Local renewal.* Once any advisory has been applied to a policy (sequence above 0, including an advisory that was later withdrawn, since withdrawal keeps the chain head and sequence), the policy cannot be renewed locally: `Engine::renew_default_policy` and `abri_engine_renew` return `NotRenewable`. Its freshness comes only from applying a newer signed advisory. This is distinct from automatic renewal stopping after `Engine::set_trust_anchor` or `Engine::expect_advisories`: with no advisory applied yet, a manual `renew_default_policy` still succeeds.
8. **Rehearse.** Run steps 1 to 7 on staging every quarter, with the real custodians, the real lifeboat drill and the real witness set.

## 3. Desynchronized relationship

The receiver keeps the last K epochs (8 by default) and senders step at most once per 24 hours, never beyond K - 1 epochs past what the receiver is known to hold, so ordinary lag opens inside the window. Symptoms of a real desynchronization: opens fail, and the failure log shows `Error::EpochTooFar` (the wrap's epoch is more than 64 ahead of the receiver) or `Error::EpochPassed` (the wrap names an epoch outside the retained window), or `Error::UnknownRelationship`; a sender's seal is refused when it would step beyond the receiver's window.

1. Confirm the relationship from the failure log and from `Identity::relationships()`; do not reveal the cause to the sender.
2. If the receiver is behind and holds the current secret, advance it with `Identity::advance_secret` in steps of at most 64 epochs; an operator step erases every retained epoch, so do it only after the envelopes of those epochs are re-wrapped.
3. If the sender sealed into an epoch the receiver has erased, the envelope cannot be opened; ask the sender to re-seal, and check both sides' ratchet schedules.
4. If neither side can reach the other's epoch, re-provision: split the current epoch secret inside the HSM of the side that holds it (`abri secret split`), carry the two components by different custodians over different media, join inside the receiving HSM (`abri secret join`, which checks the key check value) and install it with `Identity::replace_secret_for`, authorized out of band.
5. Record the event; repeated desynchronization of one relationship is a reason to look for a peer that steps the ratchet on purpose.

## 4. Ceremonies

- **Offline host.** Run lifeboat ceremonies on an offline host with protected power and storage. A ceremony runs in one process: `LifeboatKeys::generate` and `LifeboatKeys::seal` cannot be saved and resumed, and a crash after a commitment is published makes the escape at that position impossible (white paper, Section 3.11). Treat a crash during a ceremony as an incident.
- **Three-way authority.** Authority keys, witness keys and advisory issuers use the authority composite (ML-DSA, ECDSA P-384 and SLH-DSA, all three verified), so a quantum computer that breaks P-384 forges none of them.
- **One-time LMS key, no seed export.** The LMS key of a lifeboat signs exactly one escape statement at the ceremony and is destroyed by that signature; no interface exports its seed or rebuilds a signing key from it. Keep it that way: never add a seed-export or key-backup path for the LMS key.
- **Custody.** Hold each sealed lifeboat under M-of-N custody, keep the primary and reserve lifeboats with different custodians, and run restore and media drills for every lifeboat.
- **Witnesses.** At least 3f + 1 witnesses, operated by different organisations in different jurisdictions; the reserve delay is enforced by the cadence rule, not by trust.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
