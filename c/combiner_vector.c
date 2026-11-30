/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Mohammad Saad */
/* Deterministic vectors for cross-checking the C encodings against Python:
 * the Rasen-768 v1 combiner and the Rasen-Sign v1 signed message. */
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <string.h>

static void append(unsigned char *b, size_t *o, const void *p, size_t n) {
    memcpy(b + *o, p, n); *o += n;
}
static void lp(unsigned char *b, size_t *o, const void *p, size_t n) {
    unsigned char l[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16),
                          (unsigned char)(n >> 8), (unsigned char)n};
    append(b, o, l, 4); append(b, o, p, n);
}
static void sha3(const unsigned char *b, size_t n, unsigned char out[32]) {
    size_t o = 32;
    EVP_Q_digest(NULL, "SHA3-256", NULL, b, n, out, &o);
}
static void hex(const char *name, const unsigned char *p, size_t n) {
    printf("\"%s\": \"", name);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\"");
}
static void label_hash(const char *label, const unsigned char in[32], unsigned char out[32]) {
    unsigned char buf[96]; size_t o = 0;
    append(buf, &o, label, strlen(label)); lp(buf, &o, in, 32); sha3(buf, o, out);
}
int main(void) {
    OSSL_PROVIDER_load(NULL, "default");
    unsigned char ctx[32], pk1[1184], pk2[32], ct1[1088], ct2[32], ss1[32], ss2[32];
    unsigned char spk1[1952], spk2[32], msg[18];
    for (int i = 0; i < 32; i++) { ctx[i] = (unsigned char)i; pk2[i] = (unsigned char)(0x40 + i); ct2[i] = (unsigned char)(0x80 + i); ss1[i] = (unsigned char)(0xC0 + i); ss2[i] = (unsigned char)(0x20 + i); spk2[i] = (unsigned char)(0xA0 + i); }
    for (int i = 0; i < 1184; i++) pk1[i] = (unsigned char)(i * 7 + 3);
    for (int i = 0; i < 1088; i++) ct1[i] = (unsigned char)(i * 11 + 5);
    for (int i = 0; i < 1952; i++) spk1[i] = (unsigned char)(i * 13 + 1);
    memcpy(msg, "Rasen-test-message", 18);

    unsigned char tr[32], prk[32], key[32], tag[32], buf[4096];
    size_t o = 0;
    append(buf, &o, "RASEN-768/v1/transcript", 23);
    lp(buf, &o, ctx, 32); lp(buf, &o, pk1, 1184); lp(buf, &o, pk2, 32);
    lp(buf, &o, ct1, 1088); lp(buf, &o, ct2, 32);
    sha3(buf, o, tr);

    o = 0;
    append(buf, &o, "RASEN-768/v1/combine", 20);
    lp(buf, &o, ss1, 32); lp(buf, &o, ss2, 32); lp(buf, &o, tr, 32);
    sha3(buf, o, prk);
    label_hash("RASEN-768/v1/key", prk, key);
    label_hash("RASEN-768/v1/confirm", prk, tag);

    /* Rasen-Sign v1: bare label, then length-prefixed pk_hash and context, then message */
    unsigned char ph[32], sm[512];
    o = 0;
    append(buf, &o, "RASEN-SIGN/v1/pk", 16);
    lp(buf, &o, spk1, 1952); lp(buf, &o, spk2, 32);
    sha3(buf, o, ph);
    o = 0;
    append(sm, &o, "RASEN-SIGN/v1/msg", 17);
    lp(sm, &o, ph, 32); lp(sm, &o, ctx, 32); append(sm, &o, msg, 18);

    printf("{");
    hex("transcript", tr, 32); printf(", ");
    hex("shared_secret", key, 32); printf(", ");
    hex("confirmation", tag, 32); printf(", ");
    hex("sign_pk_hash", ph, 32); printf(", ");
    hex("signed_message", sm, o);
    printf("}\n");
    return 0;
}
