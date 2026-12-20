---- MODULE Contract ----
\* sync: cb6dce69504b3d730fd90df8e160b4b0f9f7b62a
EXTENDS Naturals
CONSTANT Cases
\* anchor sample: verification/model.k:5@cb6dce6
\* anchor accepted: verification/model.k:5@cb6dce6
\* anchor post: verification/model.k:5@cb6dce6
VARIABLES sample, accepted, post
vars == <<sample, accepted, post>>
Expected == {1,5,9,13,17,21}
Observed == {1,5,9,13,17,21}
PostOK == {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28}
Init == /\ sample = 0 /\ accepted = FALSE /\ post = TRUE
\* anchor Evaluate: verification/model.k:5@cb6dce6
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
