pragma circom 2.1.6;

include "circomlib/circuits/poseidon.circom";









template MerkleInclusion(nLevels) {
    signal input leaf;
    signal input root;
    signal input pathElements[nLevels];
    signal input pathIndices[nLevels];

    signal left[nLevels];
    signal right[nLevels];
    signal cur[nLevels + 1];
    component hash[nLevels];

    cur[0] <== leaf;

    for (var i = 0; i < nLevels; i++) {

        pathIndices[i] * (pathIndices[i] - 1) === 0;

        left[i]  <== cur[i] + pathIndices[i] * (pathElements[i] - cur[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (cur[i] - pathElements[i]);

        hash[i] = Poseidon(2);
        hash[i].inputs[0] <== left[i];
        hash[i].inputs[1] <== right[i];

        cur[i + 1] <== hash[i].out;
    }

    root === cur[nLevels];
}
