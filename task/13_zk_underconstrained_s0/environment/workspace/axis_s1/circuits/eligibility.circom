pragma circom 2.1.6;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "merkle.circom";
include "quota.circom";






















template Eligibility(N_LEVELS, N_BITS) {

    signal input root;            
    signal input domain;          
    signal input claimRef;        
    signal input recipient;       
    signal input cutoffSerial;    
    signal input minAgeYears;     
    signal input quotaStandard;   
    signal input quotaPriority;   
    signal input meterRev;        


    signal input memberSecret;    
    signal input memberId;        
    signal input memberFamily;    
    signal input birthSerial;     
    signal input spent;           
    signal input famSel;          
    signal input pathElements[N_LEVELS];
    signal input pathIndices[N_LEVELS];


    signal output eligible;       
    signal output nullifier;      


    component leafHash = Poseidon(3);
    leafHash.inputs[0] <== memberSecret;
    leafHash.inputs[1] <== memberId;
    leafHash.inputs[2] <== memberFamily;

    component tree = MerkleInclusion(N_LEVELS);
    tree.leaf <== leafHash.out;
    tree.root <== root;
    for (var i = 0; i < N_LEVELS; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }




    component nullHash = Poseidon(4);
    nullHash.inputs[0] <== memberSecret;
    nullHash.inputs[1] <== domain;
    nullHash.inputs[2] <== claimRef;
    nullHash.inputs[3] <== meterRev;
    nullifier <== nullHash.out;


    signal birthYear;
    signal cutoffYear;
    signal ageOk;

    birthYear <-- birthSerial \ 10000;
    cutoffYear <-- cutoffSerial \ 10000;

    ageOk <-- (cutoffYear - birthYear >= minAgeYears) ? 1 : 0;


    component quota = QuotaGate(N_BITS);
    quota.spent <== spent;
    quota.limitStandard <== quotaStandard;
    quota.limitPriority <== quotaPriority;
    quota.memberFamily <== memberFamily;
    quota.famSel <== famSel;

    eligible <== ageOk * quota.ok;
}

component main {public [root, domain, claimRef, recipient, cutoffSerial, minAgeYears, quotaStandard, quotaPriority, meterRev]} = Eligibility(5, 32);
