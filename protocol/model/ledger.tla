------------------------------ MODULE ledger ------------------------------
(* Ordering of the ledger: single-decree Paxos per height, node changes    *)
(* through Root, recovery outside Paxos, and catching up by checkpoint.    *)
(* Messages are growing sets: they may be delayed, repeated or lost.       *)
(* Signatures, clocks and entry contents are left out.                     *)
EXTENDS Naturals, FiniteSets
CONSTANTS Nodes, InitNodes, NodeSets, Entries, MaxHeight, MaxRound,
          RecoverySets,   \* node sets a Recover may name; {} turns it off
          MaxRecovers,    \* how many Recovers the recovery key signs
          KeepAccepted    \* FALSE breaks Paxos on purpose: promises hide votes
VARIABLES head, promised, accepted, promises, accepts, votes, recovers
vars == <<head, promised, accepted, promises, accepts, votes, recovers>>

NoAcc == <<>>
Genesis == [height |-> 0, nodes |-> InitNodes, entry |-> "genesis", recover |-> FALSE]
Ballots == (1 .. MaxRound) \X Nodes
Less(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])
Majority(S, D) == 2 * Cardinality(S \cap D) > Cardinality(D)

Init == /\ head = [n \in Nodes |-> Genesis]
        /\ promised = [n \in Nodes |-> <<0, 0>>]   \* for the height above head
        /\ accepted = [n \in Nodes |-> NoAcc]
        /\ promises = {} /\ accepts = {} /\ votes = {} /\ recovers = {}

Promise(a, b) ==
    /\ head[a].height < MaxHeight
    /\ a \in head[a].nodes /\ b[2] \in head[a].nodes
    /\ Less(promised[a], b)
    /\ promised' = [promised EXCEPT ![a] = b]
    /\ promises' = promises \cup {[b |-> b, prev |-> head[a], from |-> a,
                       acc |-> IF KeepAccepted THEN accepted[a] ELSE NoAcc]}
    /\ UNCHANGED <<head, accepted, accepts, votes, recovers>>

Propose(n, b, Q) ==
    LET p == head[n]
        P == {m \in promises : m.b = b /\ m.prev = p /\ m.from \in Q}
        A == {m \in P : m.acc # NoAcc}
        best == CHOOSE m \in A : \A o \in A : ~Less(m.acc[1], o.acc[1])
        send(v) == accepts' = accepts \cup {[b |-> b, v |-> v]}
    IN /\ b[2] = n /\ n \in p.nodes /\ p.height < MaxHeight
       /\ Q \subseteq p.nodes /\ Majority(Q, p.nodes)
       /\ \A a \in Q : \E m \in P : m.from = a
       /\ ~\E m \in accepts : m.b = b /\ m.v.prev = p   \* one Accept per ballot
       /\ IF A # {} THEN send(best.acc[2])
          ELSE \E e \in Entries, ns \in NodeSets \cup {p.nodes} :
                 send([height |-> p.height + 1, prev |-> p, entry |-> e,
                       nodes |-> ns, recover |-> FALSE])
       /\ UNCHANGED <<head, promised, accepted, promises, votes, recovers>>

Vote(a, m) ==
    /\ m.v.prev = head[a] /\ a \in head[a].nodes /\ ~Less(m.b, promised[a])
    /\ promised' = [promised EXCEPT ![a] = m.b]
    /\ accepted' = [accepted EXCEPT ![a] = <<m.b, m.v>>]
    /\ votes' = votes \cup {[b |-> m.b, v |-> m.v, from |-> a]}
    /\ UNCHANGED <<head, promises, accepts, recovers>>

Chosen(v) == \E b \in Ballots :
    Majority({m.from : m \in {x \in votes : x.b = b /\ x.v = v}}, v.prev.nodes)
Certified == {m.v : m \in {x \in votes : Chosen(x.v)}} \cup recovers

(* The recovery key continues from a block some device holds. *)
SignRecover(n, ns) ==
    /\ Cardinality(recovers) < MaxRecovers /\ head[n].height < MaxHeight
    /\ recovers' = recovers \cup {[height |-> head[n].height + 1, prev |-> head[n],
                      entry |-> "recover", nodes |-> ns, recover |-> TRUE]}
    /\ UNCHANGED <<head, promised, accepted, promises, accepts, votes>>

RECURSIVE Below(_, _)
Below(u, v) == u = v \/ (v.height > 0 /\ Below(u, v.prev))

(* Commit the next block, or jump ahead with a checkpoint's state. *)
Adopt(n, v) ==
    /\ v.height > head[n].height /\ Below(head[n], v)
    /\ head' = [head EXCEPT ![n] = v]
    /\ promised' = [promised EXCEPT ![n] = <<0, 0>>]
    /\ accepted' = [accepted EXCEPT ![n] = NoAcc]
    /\ UNCHANGED <<promises, accepts, votes, recovers>>

Next == \/ \E a \in Nodes, b \in Ballots : Promise(a, b)
        \/ \E n \in Nodes, b \in Ballots, Q \in SUBSET Nodes : Propose(n, b, Q)
        \/ \E a \in Nodes, m \in accepts : Vote(a, m)
        \/ \E n \in Nodes, ns \in RecoverySets : SignRecover(n, ns)
        \/ \E n \in Nodes, v \in Certified : Adopt(n, v)
Spec == Init /\ [][Next]_vars

RECURSIVE At(_, _)
At(v, k) == IF v.height = k THEN v ELSE At(v.prev, k)
(* Where two certified chains part, exactly one side is a Recover. So with *)
(* recovery off there is no fork at all.                                   *)
ForkOnlyByRecovery == \A v, w \in Certified :
    (v.height = w.height /\ v # w) => \E k \in 1 .. v.height :
        /\ At(v, k) # At(w, k)
        /\ \A j \in 1 .. k - 1 : At(v, j) = At(w, j)
        /\ At(v, k).recover # At(w, k).recover
=============================================================================
