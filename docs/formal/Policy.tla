---------------------------- MODULE Policy ----------------------------
(* SPDX-License-Identifier: Apache-2.0 *)
(* Copyright 2026 Aarish Bhesania *)
(*
   TLA+ specification of the abri-policy seal rules (decision 12). It mirrors
   crates/abri-policy/src/policy.rs and registry.rs and model A of src/model.rs.

   Each algorithm has an algorithm-scope state in the forward order Candidate (1) < Active (2) <
   Watch (3) < Deprecated (4) < Compromised (5), an advisory Hold and a local automation Hold.
   A strand is woven when its state is at most Watch; Holds never change the weave. A family
   counts when one of its woven strands is Active and not held; if the floor cannot be reached
   without held strands, they count again and the seal is flagged, so a Hold never stops traffic.
   Strict intents need the floor of their profile in every authenticity mode; continuity intents
   may fall back to the reduced floor (1 family, 1 group), flagged. The authenticity mode is
   worst-case when a production lattice or elliptic-curve algorithm is Compromised; sentinels
   never count and never switch the mode.

   Two kinds of step exist. Advisory steps, signed by a quorum, move states forward (including
   to Compromised), place and release Holds (a release clears both Holds) and raise profiles.
   Automation steps may only place a local Hold, enable the standby strands, or raise a profile
   when no seal outcome of the intent gets worse; there is no automatic move to Watch.

   The properties are stated over steps, in terms of seal outcomes: automation never turns an
   accepted seal into a refusal and never moves a seal from its floor to the reduced floor; a
   Hold step (placing or releasing an advisory or local Hold) changes no acceptance and no
   weave, only the held-counted flag; states only move forward; automation moves no state,
   clears no Hold, removes no strand and lowers no profile; sentinel states change nothing.
   Check with TLC and Policy.cfg; the outcome rank is 2 (accepted at the floor), 1 (accepted at
   the reduced floor) or 0 (refused). PolicyFlags.cfg checks that the flag property is not
   vacuous: TLC must report a Hold step that changes a flag.

   Review RB-07: the earlier invariants HoldsOnlyFlag, WovenAtMostWatch and StrictAtFloor (and
   WorstCaseNeedsSecret) followed from the definitions of RankH, Woven and Rank alone, whatever
   the reachable states, so they were removed. The same seal-rule properties are checked
   against the real Policy::check_seal by model A and model B of crates/abri-policy/src/model.rs
   (for example, Holds against the same policy with every Hold removed). Not modelled here:
   risk acceptance of Watch strands, implementation-scope states and engine selection,
   staleness and the horizon (all in the Rust models).
*)
EXTENDS Naturals, FiniteSets

\* ------------------------------------------------------------------------------------------
\* The model: algorithms, profiles and intents (model A of src/model.rs, plus a sentinel).
\* ------------------------------------------------------------------------------------------

Algs == {"mlkem", "frodo", "p384", "secret", "x25519"}
SecretAlg == "secret"
Sentinels == {"x25519"}

Fam == [a \in Algs |->
          CASE a \in {"mlkem", "frodo"} -> "lattice"
            [] a \in {"p384", "x25519"} -> "ec"
            [] a = "secret" -> "symmetric"]

Grp == [a \in Algs |->
          CASE a = "mlkem" -> "module"
            [] a = "frodo" -> "lwe"
            [] a = "p384" -> "ec384"
            [] a = "x25519" -> "ec256"
            [] a = "secret" -> "preshared"]

Profiles == 1 .. 3                        \* 1 Compact, 2 Default, 3 Maximum

\* Maximum's own lattice strands are not registered in this model, as in model A.
Primary == [p \in Profiles |->
              CASE p = 1 -> {"mlkem", "p384"}
                [] p = 2 -> {"mlkem", "frodo", "p384", "secret"}
                [] p = 3 -> {"p384", "secret"}]
Optional == [p \in Profiles |-> IF p = 1 THEN {"secret"} ELSE {}]
Standby == [p \in Profiles |-> IF p = 1 THEN {"frodo"} ELSE {}]

FloorFam == [p \in Profiles |-> IF p = 1 THEN 2 ELSE 3]
FloorGrp == [p \in Profiles |-> CASE p = 1 -> 2 [] p = 2 -> 3 [] p = 3 -> 4]
RedFam == 1
RedGrp == 1
RequireSecret == [p \in Profiles |-> p > 1]

Production == {a \in UNION {Primary[p] \cup Optional[p] \cup Standby[p] : p \in Profiles} :
                 Fam[a] \in {"lattice", "ec"}} \ Sentinels

Intents == {"fc", "strict", "cont"}
Base == [i \in Intents |-> IF i = "fc" THEN 1 ELSE 2]
Strict == [i \in Intents |-> i # "cont"]
FirstContact == [i \in Intents |-> i = "fc"]

ASSUME Sentinels \cap Production = {}
ASSUME \A p \in Profiles : FloorFam[p] >= RedFam /\ FloorGrp[p] >= RedGrp

Candidate == 1
Active == 2
Watch == 3
Deprecated == 4
Compromised == 5
States == Candidate .. Compromised

\* ------------------------------------------------------------------------------------------
\* State.
\* ------------------------------------------------------------------------------------------

VARIABLES
    state,       \* [Algs -> States], algorithm scope
    advHold,     \* [Algs -> BOOLEAN], Holds placed by advisory
    locHold,     \* [Algs -> BOOLEAN], Holds placed by local automation
    standbyLoc,  \* BOOLEAN, standby strands enabled by automation
    raise,       \* [Intents -> Profiles], profile raises by advisory
    locRaise,    \* [Intents -> Profiles], profile raises by automation
    auto,        \* TRUE when the last step came from automation
    holdStep,    \* TRUE when the last step placed or released a Hold
    prev         \* observations before the last step, for transition properties

vars == <<state, advHold, locHold, standbyLoc, raise, locRaise, auto, holdStep, prev>>

Max(a, b) == IF a >= b THEN a ELSE b
EffR(lr, i) == Max(Max(Base[i], raise[i]), lr[i])
Eff(i) == EffR(locRaise, i)

Held(a) == advHold[a] \/ locHold[a]
Counts(a) == state[a] = Active /\ a \notin Sentinels
WorstCase == \E a \in Production : state[a] = Compromised

Woven(p, s) ==
    {a \in Primary[p] \cup (IF s THEN Optional[p] ELSE {})
             \cup (IF standbyLoc THEN Standby[p] ELSE {}) : state[a] <= Watch}

Meets(S, f, g, need) ==
    /\ Cardinality({Fam[a] : a \in S}) >= f
    /\ Cardinality({Grp[a] : a \in S}) >= g
    /\ need => SecretAlg \in S

\* Seal outcome rank of intent i under profile p, with (s) or without (~s) the secret strand.
\* withHolds = FALSE evaluates the same rules as if no Hold existed.
RankH(i, p, s, withHolds) ==
    LET need == RequireSecret[p] \/ WorstCase
        W == IF s THEN Woven(p, s) ELSE Woven(p, s) \ {SecretAlg}
        all == {a \in W : Counts(a)}
        unheld == {a \in all : ~(withHolds /\ Held(a))}
    IN  IF ~s /\ (need \/ ~(FirstContact[i] /\ p = 1)) THEN 0
        ELSE IF Meets(unheld, FloorFam[p], FloorGrp[p], need) THEN 2
        ELSE IF Meets(all, FloorFam[p], FloorGrp[p], need) THEN 2
        ELSE IF ~Strict[i] /\ Meets(unheld, RedFam, RedGrp, need) THEN 1
        ELSE IF ~Strict[i] /\ Meets(all, RedFam, RedGrp, need) THEN 1
        ELSE 0

Rank(i, p, s) == RankH(i, p, s, TRUE)

\* True when an accepted seal counts held strands to reach its floor (the flag of Section 3.13).
HeldCounted(i, s) ==
    LET p == Eff(i)
        need == RequireSecret[p] \/ WorstCase
        W == IF s THEN Woven(p, s) ELSE Woven(p, s) \ {SecretAlg}
        all == {a \in W : Counts(a)}
        unheld == {a \in all : ~Held(a)}
    IN  /\ Rank(i, p, s) > 0
        /\ ~Meets(unheld, FloorFam[p], FloorGrp[p], need)
        /\ ~(~Strict[i] /\ Meets(unheld, RedFam, RedGrp, need))

Contexts == Intents \X BOOLEAN
Outcomes == [x \in Contexts |-> Rank(x[1], Eff(x[1]), x[2])]
Flags == [x \in Contexts |-> HeldCounted(x[1], x[2])]
WovenAll == [x \in Profiles \X BOOLEAN |-> Woven(x[1], x[2])]

Snapshot == [state |-> state, advHold |-> advHold, locHold |-> locHold,
             standbyLoc |-> standbyLoc, eff |-> [i \in Intents |-> Eff(i)],
             out |-> Outcomes, flags |-> Flags, woven |-> WovenAll, worst |-> WorstCase]

TypeOK ==
    /\ state \in [Algs -> States]
    /\ advHold \in [Algs -> BOOLEAN]
    /\ locHold \in [Algs -> BOOLEAN]
    /\ standbyLoc \in BOOLEAN
    /\ raise \in [Intents -> Profiles]
    /\ locRaise \in [Intents -> Profiles]
    /\ auto \in BOOLEAN
    /\ holdStep \in BOOLEAN

Init ==
    /\ state = [a \in Algs |-> IF a \in Sentinels THEN Watch ELSE Active]
    /\ advHold = [a \in Algs |-> FALSE]
    /\ locHold = [a \in Algs |-> FALSE]
    /\ standbyLoc = FALSE
    /\ raise = [i \in Intents |-> 1]
    /\ locRaise = [i \in Intents |-> 1]
    /\ auto = FALSE
    /\ holdStep = FALSE
    /\ prev = Snapshot

\* ------------------------------------------------------------------------------------------
\* Signed advisory steps.
\* ------------------------------------------------------------------------------------------

AdvSetState(a, s) ==
    /\ s > state[a]
    /\ state' = [state EXCEPT ![a] = s]
    /\ UNCHANGED <<advHold, locHold, standbyLoc, raise, locRaise>>
    /\ auto' = FALSE
    /\ holdStep' = FALSE
    /\ prev' = Snapshot

AdvPlaceHold(a) ==
    /\ advHold' = [advHold EXCEPT ![a] = TRUE]
    /\ UNCHANGED <<state, locHold, standbyLoc, raise, locRaise>>
    /\ auto' = FALSE
    /\ holdStep' = TRUE
    /\ prev' = Snapshot

AdvReleaseHold(a) ==
    /\ advHold' = [advHold EXCEPT ![a] = FALSE]
    /\ locHold' = [locHold EXCEPT ![a] = FALSE]
    /\ UNCHANGED <<state, standbyLoc, raise, locRaise>>
    /\ auto' = FALSE
    /\ holdStep' = TRUE
    /\ prev' = Snapshot

AdvRaise(i, p) ==
    /\ p >= raise[i]
    /\ raise' = [raise EXCEPT ![i] = p]
    /\ UNCHANGED <<state, advHold, locHold, standbyLoc, locRaise>>
    /\ auto' = FALSE
    /\ holdStep' = FALSE
    /\ prev' = Snapshot

\* ------------------------------------------------------------------------------------------
\* Automation steps: a local Hold, the standby strands, or a profile raise that keeps every
\* seal outcome of the intent at least as good. No automatic move to Watch exists.
\* ------------------------------------------------------------------------------------------

AutoHold(a) ==
    /\ locHold' = [locHold EXCEPT ![a] = TRUE]
    /\ UNCHANGED <<state, advHold, standbyLoc, raise, locRaise>>
    /\ auto' = TRUE
    /\ holdStep' = TRUE
    /\ prev' = Snapshot

AutoStandby ==
    /\ standbyLoc' = TRUE
    /\ UNCHANGED <<state, advHold, locHold, raise, locRaise>>
    /\ auto' = TRUE
    /\ holdStep' = FALSE
    /\ prev' = Snapshot

AutoRaise(i, p) ==
    LET lr == [locRaise EXCEPT ![i] = p]
    IN  /\ p > Eff(i)
        /\ \A s \in BOOLEAN : Rank(i, EffR(lr, i), s) >= Rank(i, Eff(i), s)
        /\ locRaise' = lr
        /\ UNCHANGED <<state, advHold, locHold, standbyLoc, raise>>
        /\ auto' = TRUE
        /\ holdStep' = FALSE
        /\ prev' = Snapshot

Next ==
    \/ \E a \in {"mlkem", "frodo"}, s \in {Watch, Compromised} : AdvSetState(a, s)
    \/ \E s \in {Watch, Deprecated, Compromised} : AdvSetState("p384", s)
    \/ AdvSetState("x25519", Compromised)
    \/ AdvPlaceHold("p384") \/ AdvReleaseHold("p384")
    \/ AdvRaise("fc", 2)
    \/ \E a \in {"mlkem", "frodo", "p384"} : AutoHold(a)
    \/ AutoStandby
    \/ AutoRaise("strict", 3) \/ AutoRaise("fc", 2)

Spec == Init /\ [][Next]_vars

\* ------------------------------------------------------------------------------------------
\* Properties, checked as invariants over the pair (prev, current).
\* ------------------------------------------------------------------------------------------

\* States never move backward.
ForwardOnly == \A a \in Algs : state[a] >= prev.state[a]

\* A Hold step (placing or releasing an advisory or local Hold) changes no acceptance and no
\* weave; it may change only the held-counted flag (Section 3.13: Holds change flags, never
\* acceptance).
HoldStepsKeepAcceptance ==
    holdStep => (Outcomes = prev.out /\ WovenAll = prev.woven /\ state = prev.state)

\* Non-vacuity of the property above, checked with PolicyFlags.cfg: TLC must find a Hold step
\* that changes a flag, so this invariant is expected to be violated there.
HoldStepsNeverChangeFlags == holdStep => Flags = prev.flags

\* Profiles never go down, whoever acts.
ProfilesOnlyRise == \A i \in Intents : Eff(i) >= prev.eff[i]

\* Automation never turns an accepted seal into a refusal, never moves a seal from its floor to
\* the reduced floor, and only adds protection.
AutomationNeverRefuses == auto => \A x \in Contexts : Outcomes[x] >= prev.out[x]

AutomationOnlyAdds ==
    auto =>
        /\ state = prev.state
        /\ \A a \in Algs : (prev.advHold[a] => advHold[a]) /\ (prev.locHold[a] => locHold[a])
        /\ prev.standbyLoc => standbyLoc
        /\ \A x \in Profiles \X BOOLEAN : prev.woven[x] \subseteq Woven(x[1], x[2])
        /\ WorstCase = prev.worst

\* A step that changes only sentinel states.
SentinelStep ==
    /\ ~auto
    /\ \A a \in Algs \ Sentinels : state[a] = prev.state[a]
    /\ advHold = prev.advHold
    /\ locHold = prev.locHold
    /\ standbyLoc = prev.standbyLoc
    /\ \A i \in Intents : Eff(i) = prev.eff[i]

\* Sentinel states never change the mode or any outcome.
SentinelsInert == SentinelStep => (WorstCase = prev.worst /\ Outcomes = prev.out)

THEOREM Spec => [](TypeOK /\ ForwardOnly /\ HoldStepsKeepAcceptance /\ ProfilesOnlyRise
                   /\ AutomationNeverRefuses /\ AutomationOnlyAdds /\ SentinelsInert)
=======================================================================
