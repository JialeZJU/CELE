pragma circom 2.1.6;

include "circomlib/circuits/comparators.circom";

















template QuotaGate(nBits) {
    signal input spent;           
    signal input limitStandard;   
    signal input limitPriority;   
    signal input memberFamily;    
    signal input famSel;          

    signal output limitUsed;      
    signal output ok;             


    famSel * (famSel - 1) === 0;
    famSel === memberFamily;


    limitUsed <== limitStandard + famSel * (limitPriority - limitStandard);





    component spentRange = Num2Bits(nBits);
    spentRange.in <== spent;
    component limitRange = Num2Bits(nBits);
    limitRange.in <== limitUsed + 1;


    component within = LessThan(nBits);
    within.in[0] <== spent;
    within.in[1] <== limitUsed + 1;
    ok <== within.out;
}
