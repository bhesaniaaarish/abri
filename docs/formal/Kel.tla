---------------------------- MODULE Kel ----------------------------
(* SPDX-License-Identifier: Apache-2.0 *)
(* Copyright 2026 Aarish Bhesania *)
(* TLA+ specification of the liveness and rotation rules of the abri-kel key event log
   (decision 12). It mirrors crates/abri-kel/src/state.rs (the apply methods of KelState),
   checkpoint.rs (WitnessGuard::admit) and kel.rs (certification by the witness set in force).

   Scope. The specification covers what the bounded Rust models check least directly: the
   competition between a witness-set rotation signed with a stolen authority key and a reserve
   escape (review RB-01), and the liveness of honest witnesses that miss checkpoints (review
   RB-06). Positions, commitments, the LMS escape statement, races and forged escapes need the
   real encodings and signatures; they are checked by part 4 of crates/abri-kel/src/model.rs
   with real LMS signatures through Kel::append_event, and not restated here (the earlier
   invariants LmsOneMessage and AuthorityIsCommitted followed from the definitions of this
   module alone and were removed). The conflicting-checkpoint argument with at most F faulty
   witnesses is checked exhaustively by part 2 of the Rust model.

   The thief holds the inception authority key: it may delegate and rotate the witnesses to a
   set it runs ("T") as long as the generation is 0. The controller may rotate between its own
   sets ("H", whose witnesses are modelled one by one with their guards, and "H2"), and escape
   through either lifeboat. A checkpoint is certified by a quorum of 2F + 1 of the set in force;
   at each checkpoint up to F witnesses of "H" may be unreachable (any quorum may be chosen).

   FixRotation and FixGuard select the rules of the code (TRUE) or the rules before the fixes
   of RB-01 and RB-06 (FALSE): Kel.cfg checks the code; KelRB01.cfg and KelRB06.cfg show that
   TLC finds the defects when either fix is reverted.

   Advisory = TRUE adds advisory heads and advisory issuers (review FA-1 and FA-3): the
   controller logs the head of the next advisory number, the thief (generation 0) logs the
   next number with its own hash or delegates an issuer of its own, the last live head may be
   revoked while uncertified, and the relying party applies the controller's advisories whose
   heads are certified, in order. FixHeads and FixIssuers select the rules of the code (TRUE)
   or the rules before the fixes (FALSE: heads with any larger number, never voided; issuers
   in force once certified, not cancelled by a reserve escape). KelAdv.cfg checks the code;
   KelFA1.cfg and KelFA3.cfg show the defects. With Advisory = FALSE the added variables stay
   constant and the state space is that of the earlier specification. *)

EXTENDS Naturals, FiniteSets

CONSTANTS F,           \* faulty or unreachable witnesses tolerated
          Delay,       \* reserve and rotation delay D, in certified checkpoints (at least 2)
          MaxGen,      \* last generation explored
          MaxEvents,   \* bound on the number of log events
          MaxCkpt,     \* bound on the number of certified checkpoints
          FixRotation, \* TRUE: RB-01 rules of state.rs; FALSE: the rules before the fix
          FixGuard,    \* TRUE: RB-06 rule of WitnessGuard::admit; FALSE: the rule before
          Advisory,    \* TRUE: model advisory heads and issuers (FA-1, FA-3)
          MaxAdv,      \* largest advisory number explored
          FixHeads,    \* TRUE: FA-1 head rules of state.rs; FALSE: the rules before the fix
          FixIssuers   \* TRUE: FA-3 issuer delay; FALSE: issuers in force once certified

ASSUME Delay >= 2 /\ MaxGen >= 1 /\ FixRotation \in BOOLEAN /\ FixGuard \in BOOLEAN
ASSUME Advisory \in BOOLEAN /\ MaxAdv >= 1 /\ FixHeads \in BOOLEAN /\ FixIssuers \in BOOLEAN

W == 3 * F + 1
QuorumSize == 2 * F + 1
Witnesses == 0 .. (W - 1)
Quorums == {Q \in SUBSET Witnesses : Cardinality(Q) = QuorumSize}
Sets == {"H", "H2", "T"}
None == [none |-> TRUE]

VARIABLES
    gen,       \* generation (escapes that took effect)
    pending,   \* None, or [seq, due, set] of a reserve escape; due = 0 until covered;
               \* set = the witness set in force when it was submitted
    rot,       \* None, or [to, seq, due] of a witness rotation; due = 0 until covered
    set,       \* witness set in force
    events,    \* number of events in the log
    ckpts,     \* number of certified checkpoints
    covered,   \* events covered by the last certified checkpoint
    last,      \* last[w] = number of the last checkpoint witness w of "H" cosigned (0: none)
    head,      \* head[n] = "H" or "T" for a live head of advisory n, "-" for none
    hseq,      \* hseq[n] = event number of the live head of advisory n
    rec,       \* highest advisory number ever recorded (the rule before FA-1)
    rp,        \* last advisory number the relying party applied
    tainted,   \* the thief logged a head in the current generation
    tiss,      \* None, or [seq, due] of the thief's advisory issuer; due = 0 until covered
    intime     \* an escape was appended while the thief's issuer was not yet in force

vars == <<gen, pending, rot, set, events, ckpts, covered, last,
          head, hseq, rec, rp, tainted, tiss, intime>>
advVars == <<head, hseq, rec, rp, tainted, tiss, intime>>

Advs == 1 .. MaxAdv
Live == {n \in Advs : head[n] # "-"}
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
\* The number of the next head: the successor of the last live head, or the relying party's
\* next number when no head is live (FA-1); before the fix any number above every recorded one.
NextNum == IF Live = {} THEN rp + 1 ELSE Max(Live) + 1
InForce(t) == t # None /\ t.due # 0 /\ ckpts >= t.due
Voided == [n \in Advs |-> "-"]

Init ==
    /\ gen = 0 /\ pending = None /\ rot = None /\ set = "H"
    /\ events = 1 /\ ckpts = 0 /\ covered = 0
    /\ last = [w \in Witnesses |-> 0]
    /\ head = Voided /\ hseq = [n \in Advs |-> 0] /\ rec = 0 /\ rp = 0
    /\ tainted = FALSE /\ tiss = None /\ intime = FALSE

\* ------------------------------------------------------------------------------------------
\* Events (the apply methods of KelState)
\* ------------------------------------------------------------------------------------------

Delegate ==
    /\ events < MaxEvents
    /\ events' = events + 1
    /\ UNCHANGED <<gen, pending, rot, set, ckpts, covered, last>> /\ UNCHANGED advVars

\* apply_witness_rotation: refused while a rotation is pending, and, with the fix, while a
\* reserve escape is pending. The thief's key is the inception authority (generation 0).
Rotate(to) ==
    /\ events < MaxEvents
    /\ to # set
    /\ to = "T" => gen = 0
    /\ rot = None
    /\ FixRotation => pending = None
    /\ rot' = [to |-> to, seq |-> events, due |-> 0]
    /\ events' = events + 1
    /\ UNCHANGED <<gen, pending, set, ckpts, covered, last>> /\ UNCHANGED advVars

\* apply_reserve_escape: pending until D checkpoints after the first covering one; with the
\* fix it cancels a pending rotation at once, and (FA-3) every issuer not yet in force.
ReserveEscape ==
    /\ events < MaxEvents
    /\ gen < MaxGen
    /\ pending = None
    /\ pending' = [seq |-> events, due |-> 0, set |-> set]
    /\ rot' = IF FixRotation THEN None ELSE rot
    /\ events' = events + 1
    /\ intime' = (intime \/ (tiss # None /\ ~InForce(tiss)))
    /\ tiss' = IF FixIssuers /\ ~InForce(tiss) THEN None ELSE tiss
    /\ UNCHANGED <<gen, set, ckpts, covered, last>>
    /\ UNCHANGED <<head, hseq, rec, rp, tainted>>

\* apply_primary_escape: immediate; cancels a pending reserve escape and a pending rotation,
\* voids every delegation and (FA-1) every advisory head.
PrimaryEscape ==
    /\ events < MaxEvents
    /\ gen < MaxGen
    /\ gen' = gen + 1
    /\ pending' = None
    /\ rot' = None
    /\ events' = events + 1
    /\ head' = IF FixHeads THEN Voided ELSE head
    /\ tainted' = FALSE
    /\ intime' = (intime \/ (tiss # None /\ ~InForce(tiss)))
    /\ tiss' = None
    /\ UNCHANGED <<set, ckpts, covered, last, hseq, rec, rp>>

\* ------------------------------------------------------------------------------------------
\* Advisory heads and issuers (apply_advisory_head, apply_revocation, apply_delegation)
\* ------------------------------------------------------------------------------------------

\* The controller logs the head of the next number with its own hash.
HonestHead ==
    /\ Advisory /\ events < MaxEvents
    /\ LET n == IF FixHeads THEN NextNum ELSE Max({rec, rp}) + 1
       IN /\ n \in Advs
          /\ head' = [head EXCEPT ![n] = "H"] /\ hseq' = [hseq EXCEPT ![n] = events]
          /\ rec' = Max({rec, n})
    /\ events' = events + 1
    /\ UNCHANGED <<gen, pending, rot, set, ckpts, covered, last, rp, tainted, tiss, intime>>

\* The thief (inception key, generation 0) logs a head with its own hash: with the fix the
\* next number only; before the fix any number above every recorded one.
ThiefHead(n) ==
    /\ Advisory /\ events < MaxEvents /\ gen = 0
    /\ IF FixHeads THEN n = NextNum ELSE n > rec
    /\ head' = [head EXCEPT ![n] = "T"] /\ hseq' = [hseq EXCEPT ![n] = events]
    /\ rec' = Max({rec, n})
    /\ tainted' = TRUE
    /\ events' = events + 1
    /\ UNCHANGED <<gen, pending, rot, set, ckpts, covered, last, rp, tiss, intime>>

\* The last live head is revoked while no certified checkpoint covers it (with the fix only);
\* every revocation is frozen while a reserve escape is pending (review 3 H4).
RevokeHead ==
    /\ Advisory /\ FixHeads /\ events < MaxEvents /\ Live # {} /\ pending = None
    /\ hseq[Max(Live)] >= covered
    /\ head' = [head EXCEPT ![Max(Live)] = "-"]
    /\ events' = events + 1
    /\ UNCHANGED <<gen, pending, rot, set, ckpts, covered, last, hseq, rec, rp, tainted,
                   tiss, intime>>

\* The thief delegates an advisory issuer of its own; with the fix refused while a reserve
\* escape is pending.
ThiefIssuer ==
    /\ Advisory /\ events < MaxEvents /\ gen = 0 /\ tiss = None
    /\ FixIssuers => pending = None
    /\ tiss' = [seq |-> events, due |-> 0]
    /\ events' = events + 1
    /\ UNCHANGED <<gen, pending, rot, set, ckpts, covered, last, head, hseq, rec, rp, tainted,
                   intime>>

\* ------------------------------------------------------------------------------------------
\* Witnesses (WitnessGuard::admit) and checkpoints (KelState::apply_checkpoint)
\* ------------------------------------------------------------------------------------------

\* Witness w of "H" admits checkpoint n: with the fix any number above its last one (it checks
\* extension against its copy of the log); before the fix only the next number.
Admits(w, n) == IF FixGuard THEN n > last[w] ELSE (last[w] = 0 \/ n = last[w] + 1)

\* The effect of checkpoint n on the pending reserve escape and the pending rotation, in the
\* order of apply_checkpoint: a due reserve escape takes effect (revoke_all cancels the
\* rotation); otherwise its due number is set; then a due rotation takes effect, with the fix
\* only when no reserve escape remains pending; otherwise its due number is set.
Certify(n) ==
    LET matures(d) == d # 0 /\ n >= d
        resMat == pending # None /\ matures(pending.due)
        pend1 == IF resMat THEN None
                 ELSE IF pending # None /\ pending.due = 0
                      THEN [pending EXCEPT !.due = n + Delay]
                      ELSE pending
        rot1 == IF resMat THEN None ELSE rot
        rotMat == rot1 # None /\ matures(rot1.due) /\ (FixRotation => pend1 = None)
        head1 == IF resMat /\ FixHeads THEN Voided ELSE head
        \* the relying party applies the controller's certified heads in order
        applies(k) == \A j \in (rp + 1) .. k : head1[j] = "H"
        rp1 == Max({k \in rp .. MaxAdv : applies(k)})
        tiss1 == IF resMat THEN None
                 ELSE IF tiss # None /\ tiss.due = 0
                      THEN [tiss EXCEPT !.due = IF FixIssuers THEN n + Delay ELSE n]
                      ELSE tiss
    IN  /\ gen' = IF resMat THEN gen + 1 ELSE gen
        /\ pending' = pend1
        /\ set' = IF rotMat THEN rot1.to ELSE set
        /\ rot' = IF rotMat THEN None
                  ELSE IF rot1 # None /\ rot1.due = 0
                       THEN [rot1 EXCEPT !.due = n + Delay]
                       ELSE rot1
        /\ ckpts' = n
        /\ covered' = events
        /\ head' = head1
        /\ rp' = rp1
        /\ tainted' = IF resMat THEN FALSE ELSE tainted
        /\ tiss' = tiss1
        /\ UNCHANGED <<hseq, rec, intime>>

\* A checkpoint by quorum Q of the honest set "H": every member's guard must admit it.
HonestCheckpoint(Q) ==
    /\ ckpts < MaxCkpt
    /\ set = "H"
    /\ \A w \in Q : Admits(w, ckpts + 1)
    /\ Certify(ckpts + 1)
    /\ last' = [w \in Witnesses |-> IF w \in Q THEN ckpts + 1 ELSE last[w]]
    /\ UNCHANGED events

\* A checkpoint by the set "H2" or the thief's set "T" (their guards are not modelled).
OtherCheckpoint ==
    /\ ckpts < MaxCkpt
    /\ set # "H"
    /\ Certify(ckpts + 1)
    /\ UNCHANGED <<events, last>>

Next ==
    \/ Delegate \/ ReserveEscape \/ PrimaryEscape \/ OtherCheckpoint
    \/ \E to \in Sets : Rotate(to)
    \/ \E Q \in Quorums : HonestCheckpoint(Q)
    \/ HonestHead \/ RevokeHead \/ ThiefIssuer \/ \E n \in Advs : ThiefHead(n)

Spec == Init /\ [][Next]_vars

\* ------------------------------------------------------------------------------------------
\* Properties
\* ------------------------------------------------------------------------------------------

TypeOK ==
    /\ gen \in 0 .. MaxGen /\ set \in Sets
    /\ events \in 1 .. MaxEvents /\ ckpts \in 0 .. MaxCkpt /\ covered <= events
    /\ last \in [Witnesses -> 0 .. MaxCkpt]
    /\ head \in [Advs -> {"-", "H", "T"}] /\ rp \in 0 .. MaxAdv /\ tainted \in BOOLEAN
    /\ intime \in BOOLEAN

\* FA-1: no head written with the stolen (inception) key is live once an escape took effect.
NoThiefHeadAfterEscape == gen > 0 => \A n \in Advs : head[n] # "T"

\* FA-1, advisory liveness: unless the thief logged a head in the current generation (which
\* the escape that follows clears), the head of the next advisory the relying party needs is
\* live and the controller's, or the controller can log it now. Violated before the fix: the
\* thief's head of the next number survives every escape and the number can never be logged
\* again.
CanLogNext == IF FixHeads THEN NextNum = rp + 1 ELSE rec < rp + 1
AdvisoryLiveness ==
    (~tainted /\ rp < MaxAdv) => (head[rp + 1] = "H" \/ CanLogNext)

\* FA-3: an escape appended before the thief's issuer is in force keeps it from ever taking
\* effect; no thief issuer outlives an escape that took effect. Violated before the fix: the
\* issuer is in force once certified, while the reserve escape is still waiting.
EscapeInTimeCancelsIssuer == intime => ~InForce(tiss)
NoThiefIssuerAfterEscape == gen > 0 => tiss = None

\* RB-01: a pending reserve escape is certified to maturity by the witness set that was in
\* force when it was submitted: no rotation, by the thief or anyone, takes effect meanwhile.
\* Violated before the fix: the thief's rotation matures first and the reserve escape then
\* matures only if the thief's witnesses choose to certify it.
ReserveKeepsItsWitnesses == pending # None => set = pending.set

\* RB-06: while the honest set is in force, every quorum of it can certify the next
\* checkpoint, whoever certified the earlier ones. Violated before the fix: a witness that
\* missed one checkpoint refuses every later one, and one more unreachable witness halts the
\* log.
WitnessLiveness ==
    (set = "H" /\ ckpts < MaxCkpt) => \A Q \in Quorums : \A w \in Q : Admits(w, ckpts + 1)

\* B-03, B-18: an uncovered reserve escape has no due number; a covered one is due after the
\* last checkpoint and at most D after it. The same for a rotation.
DelayRespected ==
    /\ pending # None =>
          IF pending.due = 0 THEN pending.seq >= covered
          ELSE pending.seq < covered /\ ckpts < pending.due /\ pending.due <= ckpts + Delay
    /\ rot # None =>
          IF rot.due = 0 THEN rot.seq >= covered
          ELSE rot.seq < covered /\ ckpts < rot.due /\ rot.due <= ckpts + Delay

\* Honest guards never run ahead of the log.
GuardsBehindTheLog == \A w \in Witnesses : last[w] <= ckpts

\* The witness set changes only at a checkpoint, at or after the due number of a rotation.
RotationOnlyAfterDelay ==
    [][set' # set => /\ ckpts' = ckpts + 1
                     /\ rot # None /\ rot.due # 0 /\ ckpts' >= rot.due
                     /\ set' = rot.to]_vars

\* A reserve escape takes effect exactly at its due checkpoint (B-18), and every escape that
\* takes effect cancels a pending rotation (B-21).
ReserveEffectAtDue ==
    [][(pending # None /\ pending' = None /\ gen' = gen + 1 /\ ckpts' = ckpts + 1) =>
          (pending.due # 0 /\ ckpts' = pending.due /\ rot' = None)]_vars

\* A due reserve escape never waits: reaching its due checkpoint makes it take effect.
NoReserveOverdue == pending # None => (pending.due = 0 \/ ckpts < pending.due)

Monotone == [][gen' >= gen /\ ckpts' >= ckpts /\ events' >= events /\ covered' >= covered]_vars

THEOREM Spec => /\ []TypeOK /\ []ReserveKeepsItsWitnesses /\ []WitnessLiveness
                /\ []DelayRespected /\ []GuardsBehindTheLog /\ []NoReserveOverdue
                /\ []NoThiefHeadAfterEscape /\ []AdvisoryLiveness
                /\ []EscapeInTimeCancelsIssuer /\ []NoThiefIssuerAfterEscape
                /\ RotationOnlyAfterDelay /\ ReserveEffectAtDue /\ Monotone
=====================================================================
