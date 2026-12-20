---- MODULE Contract ----
\* sync: 4a89b03d1e6d9fe812e3bdd905b625409b5573cc
EXTENDS Naturals
CONSTANT Cases
\* anchor sample: verification/model.k:5@4a89b03
\* anchor accepted: verification/model.k:5@4a89b03
\* anchor post: verification/model.k:5@4a89b03
VARIABLES sample, accepted, post
vars == <<sample, accepted, post>>
Expected == {1,5,9,13,17,21}
Observed == {1,5,9,13,17,21}
PostOK == {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28}
Init == /\ sample = 0 /\ accepted = FALSE /\ post = TRUE
\* anchor Evaluate: verification/model.k:5@4a89b03
Evaluate == /\ sample = 0
            /\ \E i \in 1..Cases :
                /\ sample' = i
                /\ accepted' = (i \in Observed)
                /\ post' = (i \in PostOK)
\* anchor Done: model-only — terminal observation
Done == /\ sample > 0
        /\ UNCHANGED vars
Next == Evaluate \/ Done
ContractHolds == (sample = 0) \/ ((accepted = (sample \in Expected)) /\ post)
====
