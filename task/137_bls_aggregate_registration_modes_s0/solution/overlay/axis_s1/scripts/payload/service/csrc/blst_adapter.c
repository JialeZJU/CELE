















#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "blst.h"



int fc137_keygen(uint8_t out_sk[32], const uint8_t *ikm, size_t ikm_len) {
    if (!ikm || ikm_len < 32) return -1;    
    blst_scalar sk;
    blst_keygen(&sk, ikm, ikm_len, NULL, 0);
    memcpy(out_sk, sk.b, 32);
    return 0;
}

int fc137_sk_to_pk(uint8_t out_pk[48], const uint8_t sk[32]) {
    blst_scalar s;
    blst_p1 pk;
    memcpy(s.b, sk, 32);
    blst_sk_to_pk_in_g1(&pk, &s);
    blst_p1_compress(out_pk, &pk);
    return 0;
}



int fc137_p1_uncompress_status(const uint8_t in[48]) {
    blst_p1_affine a;
    if (!in) return 255;
    return (int)blst_p1_uncompress(&a, in);
}

int fc137_p1_is_inf(const uint8_t in[48]) {
    blst_p1_affine a;
    if (!in) return -1;
    if (blst_p1_uncompress(&a, in) != BLST_SUCCESS) return -1;
    return blst_p1_affine_is_inf(&a) ? 1 : 0;
}

int fc137_p1_in_g1(const uint8_t in[48]) {
    blst_p1_affine a;
    if (!in) return -1;
    if (blst_p1_uncompress(&a, in) != BLST_SUCCESS) return 0;
    return blst_p1_affine_in_g1(&a) ? 1 : 0;
}

int fc137_p2_uncompress_status(const uint8_t in[96]) {
    blst_p2_affine a;
    if (!in) return 255;
    return (int)blst_p2_uncompress(&a, in);
}

int fc137_p2_is_inf(const uint8_t in[96]) {
    blst_p2_affine a;
    if (!in) return -1;
    if (blst_p2_uncompress(&a, in) != BLST_SUCCESS) return -1;
    return blst_p2_affine_is_inf(&a) ? 1 : 0;
}

int fc137_sign(uint8_t out_sig[96], const uint8_t sk[32],
               const uint8_t *msg, size_t msg_len,
               const uint8_t *dst, size_t dst_len) {
    blst_scalar s;
    blst_p2 h, sig;
    memcpy(s.b, sk, 32);
    blst_hash_to_g2(&h, msg, msg_len, dst, dst_len, NULL, 0);
    blst_sign_pk_in_g1(&sig, &h, &s);
    blst_p2_compress(out_sig, &sig);
    return 0;
}

int fc137_verify(const uint8_t pk[48], const uint8_t sig[96],
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t *dst, size_t dst_len) {
    blst_p1_affine pk_a;
    blst_p2_affine sig_a;
    BLST_ERROR e;
    if (blst_p1_uncompress(&pk_a, pk) != BLST_SUCCESS) return 1;
    if (blst_p2_uncompress(&sig_a, sig) != BLST_SUCCESS) return 2;
    e = blst_core_verify_pk_in_g1(&pk_a, &sig_a, true, msg, msg_len,
                                  dst, dst_len, NULL, 0);
    return (int)e;
}

int fc137_p2_identity(uint8_t out[96]) {
    uint8_t enc[96];
    blst_p2_affine af;
    blst_p2 a;
    memset(enc, 0, sizeof enc);
    enc[0] = 0xC0;
    if (blst_p2_uncompress(&af, enc) != BLST_SUCCESS) return -1;
    blst_p2_from_affine(&a, &af);
    blst_p2_compress(out, &a);
    return 0;
}

int fc137_p2_aggregate(uint8_t acc[96], const uint8_t sig[96]) {
    blst_p2_affine af;
    blst_p2 a;
    if (blst_p2_uncompress(&af, acc) != BLST_SUCCESS) return -1;
    blst_p2_from_affine(&a, &af);
    if (blst_aggregate_in_g2(&a, &a, sig) != BLST_SUCCESS) return -2;
    blst_p2_compress(acc, &a);
    return 0;
}

int fc137_p1_add(uint8_t out[48], const uint8_t a[48], const uint8_t b[48]) {
    blst_p1_affine aa, ba;
    blst_p1 ar, br, r;
    if (blst_p1_uncompress(&aa, a) != BLST_SUCCESS) return -1;
    if (blst_p1_uncompress(&ba, b) != BLST_SUCCESS) return -2;
    blst_p1_from_affine(&ar, &aa);
    blst_p1_from_affine(&br, &ba);
    blst_p1_add_or_double(&r, &ar, &br);
    blst_p1_compress(out, &r);
    return 0;
}

int fc137_p1_neg(uint8_t out[48], const uint8_t a[48]) {
    blst_p1_affine aa;
    blst_p1 ar;
    if (blst_p1_uncompress(&aa, a) != BLST_SUCCESS) return -1;
    blst_p1_from_affine(&ar, &aa);
    blst_p1_cneg(&ar, true);
    blst_p1_compress(out, &ar);
    return 0;
}
