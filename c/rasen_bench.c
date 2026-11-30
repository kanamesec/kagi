/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Mohammad Saad */
/*
 * Rasen-768 v1 / Rasen-Sign v1 benchmark harness. Needs OpenSSL 3.6+
 * (ML-DSA message-signing APIs; 3.5 lacks provider support for them).
 *
 * Uses the same OpenSSL EVP primitives as the Python reference, but keeps
 * keys and buffers in memory so timings are not dominated by process spawn.
 *
 * Build:
 *   make -C c
 * Run:
 *   ./c/rasen_bench --iters 1000
 */

#include <errno.h>
#include <inttypes.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MLKEM_CT_MAX 2048
#define MLKEM_SS 32
#define X25519_LEN 32
#define MLDSA_SIG_MAX 8192
#define ED25519_SIG 64
#define HASH_LEN 32
#define CTX_LEN 32
#define MSG_LEN 32

static const unsigned char DOM_KEM_T[] = "RASEN-768/v1/transcript";
static const unsigned char DOM_KEM_PRK[] = "RASEN-768/v1/combine";
static const unsigned char DOM_KEM_KEY[] = "RASEN-768/v1/key";
static const unsigned char DOM_KEM_CF[] = "RASEN-768/v1/confirm";
static const unsigned char DOM_SIG_PK[] = "RASEN-SIGN/v1/pk";
static const unsigned char DOM_SIG_MSG[] = "RASEN-SIGN/v1/msg";

typedef struct {
    uint64_t *v;
    int n;
    int cap;
} Samples;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void samples_init(Samples *s, int n) {
    s->v = calloc((size_t)n, sizeof(uint64_t));
    s->n = 0;
    s->cap = n;
    if (!s->v) { fprintf(stderr, "oom\n"); exit(2); }
}

static void samples_add(Samples *s, uint64_t x) {
    if (s->n < s->cap) s->v[s->n++] = x;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static double pct(Samples *s, double p) {
    if (s->n == 0) return 0.0;
    qsort(s->v, (size_t)s->n, sizeof(uint64_t), cmp_u64);
    int idx = (int)(p * (s->n - 1) + 0.5);
    return (double)s->v[idx];
}

static void print_stats(const char *name, Samples *s, double bytes, int last) {
    double med = pct(s, 0.50) / 1000.0;
    double p95 = pct(s, 0.95) / 1000.0;
    double lo = s->v[0] / 1000.0;
    double hi = s->v[s->n - 1] / 1000.0;
    printf("    \"%s\": {\"n\": %d, \"p50_us\": %.3f, \"p95_us\": %.3f, "
           "\"min_us\": %.3f, \"max_us\": %.3f, \"bytes\": %.0f}%s\n",
           name, s->n, med, p95, lo, hi, bytes, last ? "" : ",");
}

static void free_samples(Samples *s) { free(s->v); }

static void append(unsigned char *buf, size_t *off, const void *p, size_t n) {
    memcpy(buf + *off, p, n);
    *off += n;
}

static void append_lp(unsigned char *buf, size_t *off, const void *p, size_t n) {
    unsigned char len[4] = {
        (unsigned char)(n >> 24), (unsigned char)(n >> 16),
        (unsigned char)(n >> 8), (unsigned char)n
    };
    append(buf, off, len, 4);
    append(buf, off, p, n);
}

static int sha3(const unsigned char *in, size_t inlen, unsigned char out[HASH_LEN]) {
    size_t outlen = HASH_LEN;
    return EVP_Q_digest(NULL, "SHA3-256", NULL, in, inlen, out, &outlen) == 1;
}

static int mlkem_encap(EVP_PKEY *pk, unsigned char *ct, size_t *ctlen,
                       unsigned char ss[MLKEM_SS], size_t *sslen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
    if (!ctx) return 0;
    int ok = EVP_PKEY_encapsulate_init(ctx, NULL) > 0;
    if (ok) ok = EVP_PKEY_encapsulate(ctx, NULL, ctlen, NULL, sslen) > 0;
    if (ok) ok = EVP_PKEY_encapsulate(ctx, ct, ctlen, ss, sslen) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int mlkem_decap(EVP_PKEY *sk, const unsigned char *ct, size_t ctlen,
                       unsigned char ss[MLKEM_SS], size_t *sslen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL);
    if (!ctx) return 0;
    int ok = EVP_PKEY_decapsulate_init(ctx, NULL) > 0;
    if (ok) ok = EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int x_derive(EVP_PKEY *priv, EVP_PKEY *peer, unsigned char ss[X25519_LEN]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    if (!ctx) return 0;
    size_t len = X25519_LEN;
    int ok = EVP_PKEY_derive_init(ctx) > 0;
    if (ok) ok = EVP_PKEY_derive_set_peer(ctx, peer) > 0;
    if (ok) ok = EVP_PKEY_derive(ctx, ss, &len) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok && len == X25519_LEN;
}

static int raw_pub(EVP_PKEY *k, unsigned char *out, size_t *len) {
    return EVP_PKEY_get_raw_public_key(k, out, len) == 1;
}

static EVP_PKEY *x_from_raw(const unsigned char raw[X25519_LEN]) {
    return EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL, raw, X25519_LEN);
}

static void kem_transcript(const unsigned char *ctx, size_t ctxlen,
                           const unsigned char *pk1, size_t pk1len,
                           const unsigned char *pk2, size_t pk2len,
                           const unsigned char *ct1, size_t ct1len,
                           const unsigned char *ct2, size_t ct2len,
                           unsigned char out[HASH_LEN]) {
    unsigned char buf[4096];
    size_t off = 0;
    append(buf, &off, DOM_KEM_T, sizeof(DOM_KEM_T) - 1);
    append_lp(buf, &off, ctx, ctxlen);
    append_lp(buf, &off, pk1, pk1len);
    append_lp(buf, &off, pk2, pk2len);
    append_lp(buf, &off, ct1, ct1len);
    append_lp(buf, &off, ct2, ct2len);
    sha3(buf, off, out);
}

/* Rasen-768 v1: prk = H(combine, ss1, ss2, tr); key = H(key, prk); tag = H(confirm, prk) */
static void kem_label_hash(const unsigned char *label, size_t labellen,
                           const unsigned char in[HASH_LEN], unsigned char out[HASH_LEN]) {
    unsigned char buf[96];
    size_t off = 0;
    append(buf, &off, label, labellen);
    append_lp(buf, &off, in, HASH_LEN);
    sha3(buf, off, out);
}

static void kem_combine(const unsigned char ss1[MLKEM_SS],
                        const unsigned char ss2[X25519_LEN],
                        const unsigned char tr[HASH_LEN],
                        unsigned char key[HASH_LEN],
                        unsigned char tag[HASH_LEN]) {
    unsigned char buf[160], prk[HASH_LEN];
    size_t off = 0;
    append(buf, &off, DOM_KEM_PRK, sizeof(DOM_KEM_PRK) - 1);
    append_lp(buf, &off, ss1, MLKEM_SS);
    append_lp(buf, &off, ss2, X25519_LEN);
    append_lp(buf, &off, tr, HASH_LEN);
    sha3(buf, off, prk);
    kem_label_hash(DOM_KEM_KEY, sizeof(DOM_KEM_KEY) - 1, prk, key);
    kem_label_hash(DOM_KEM_CF, sizeof(DOM_KEM_CF) - 1, prk, tag);
}

static int mldsa_sign(EVP_PKEY *key, EVP_SIGNATURE *algo,
                      const unsigned char *msg, size_t msglen,
                      unsigned char *sig, size_t *siglen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (!ctx) return 0;
    int ok = EVP_PKEY_sign_message_init(ctx, algo, NULL) > 0;
    if (ok) ok = EVP_PKEY_sign_message_update(ctx, msg, msglen) > 0;
    if (ok) ok = EVP_PKEY_sign_message_final(ctx, sig, siglen) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int mldsa_verify(EVP_PKEY *key, EVP_SIGNATURE *algo,
                        const unsigned char *msg, size_t msglen,
                        const unsigned char *sig, size_t siglen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (!ctx) return 0;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_SIGNATURE, (void *)sig, siglen);
    params[1] = OSSL_PARAM_construct_end();
    int ok = EVP_PKEY_verify_message_init(ctx, algo, params) > 0;
    if (ok) ok = EVP_PKEY_verify_message_update(ctx, msg, msglen) > 0;
    if (ok) ok = EVP_PKEY_verify_message_final(ctx) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int ed_sign(EVP_PKEY *key, const unsigned char *msg, size_t msglen,
                   unsigned char *sig, size_t *siglen) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (!m) return 0;
    int ok = EVP_DigestSignInit(m, NULL, NULL, NULL, key) > 0;
    if (ok) ok = EVP_DigestSign(m, sig, siglen, msg, msglen) > 0;
    EVP_MD_CTX_free(m);
    return ok;
}

static int ed_verify(EVP_PKEY *key, const unsigned char *msg, size_t msglen,
                     const unsigned char *sig, size_t siglen) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (!m) return 0;
    int ok = EVP_DigestVerifyInit(m, NULL, NULL, NULL, key) > 0;
    if (ok) ok = EVP_DigestVerify(m, sig, siglen, msg, msglen) == 1;
    EVP_MD_CTX_free(m);
    return ok;
}

static void sig_pk_hash(const unsigned char *pk1, size_t pk1len,
                        const unsigned char *pk2, size_t pk2len,
                        unsigned char out[HASH_LEN]) {
    unsigned char buf[4096];
    size_t off = 0;
    append(buf, &off, DOM_SIG_PK, sizeof(DOM_SIG_PK) - 1);
    append_lp(buf, &off, pk1, pk1len);
    append_lp(buf, &off, pk2, pk2len);
    sha3(buf, off, out);
}

static void sig_message(const unsigned char pk_hash[HASH_LEN],
                        const unsigned char *ctx, size_t ctxlen,
                        const unsigned char *msg, size_t msglen,
                        unsigned char *out, size_t *outlen) {
    size_t off = 0;
    append(out, &off, DOM_SIG_MSG, sizeof(DOM_SIG_MSG) - 1); /* bare label, per spec */
    append_lp(out, &off, pk_hash, HASH_LEN);
    append_lp(out, &off, ctx, ctxlen);
    append(out, &off, msg, msglen);
    *outlen = off;
}

int main(int argc, char **argv) {
    int iters = 500;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--iters") && i + 1 < argc) iters = atoi(argv[++i]);
    }
    if (iters < 1) iters = 1;

    OSSL_PROVIDER_load(NULL, "default");
    unsigned char ctx[CTX_LEN] = {0};
    unsigned char msg[MSG_LEN] = {0};
    memcpy(ctx, "Rasen-bench-context", 19);
    memcpy(msg, "Rasen-bench-message", 19);

    /* ---------------- raw ML-KEM-768 ---------------- */
    EVP_PKEY *mk = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    unsigned char mk_pk[MLKEM_CT_MAX], mk_ct[MLKEM_CT_MAX], ss1[MLKEM_SS], ss2[MLKEM_SS];
    size_t mk_pklen = sizeof(mk_pk), mk_ctlen = sizeof(mk_ct), ss1len = MLKEM_SS, ss2len = MLKEM_SS;
    raw_pub(mk, mk_pk, &mk_pklen);
    if (!mlkem_encap(mk, mk_ct, &mk_ctlen, ss1, &ss1len)) { fprintf(stderr, "mlkem encap failed\n"); return 1; }
    if (!mlkem_decap(mk, mk_ct, mk_ctlen, ss2, &ss2len)) { fprintf(stderr, "mlkem decap failed\n"); return 1; }
    if (memcmp(ss1, ss2, MLKEM_SS)) { fprintf(stderr, "mlkem mismatch\n"); return 1; }

    Samples k1, k2, k3;
    samples_init(&k1, iters); samples_init(&k2, iters); samples_init(&k3, iters);
    for (int i = 0; i < 10; i++) {
        EVP_PKEY *t = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
        EVP_PKEY_free(t);
    }
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        EVP_PKEY *t = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
        uint64_t b = now_ns();
        samples_add(&k1, b - a);
        EVP_PKEY_free(t);
    }
    for (int i = 0; i < iters; i++) {
        size_t cl = sizeof(mk_ct), sl = MLKEM_SS;
        uint64_t a = now_ns();
        mlkem_encap(mk, mk_ct, &cl, ss1, &sl);
        samples_add(&k2, now_ns() - a);
    }
    for (int i = 0; i < iters; i++) {
        size_t sl = MLKEM_SS;
        uint64_t a = now_ns();
        mlkem_decap(mk, mk_ct, mk_ctlen, ss2, &sl);
        samples_add(&k3, now_ns() - a);
    }
    printf("{\n  \"iters\": %d,\n  \"mlkem768\": {\n", iters);
    print_stats("keygen", &k1, (double)mk_pklen, 0);
    print_stats("encap", &k2, (double)mk_ctlen, 0);
    print_stats("decap", &k3, (double)mk_ctlen, 1);
    printf("  },\n");

    /* ---------------- raw X25519 ---------------- */
    EVP_PKEY *xa = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY *xb = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    unsigned char xs1[32], xs2[32];
    if (!x_derive(xa, xb, xs1) || !x_derive(xb, xa, xs2) || memcmp(xs1, xs2, 32)) {
        fprintf(stderr, "x25519 mismatch\n"); return 1;
    }
    Samples x1, x2;
    samples_init(&x1, iters); samples_init(&x2, iters);
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        EVP_PKEY *t = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
        samples_add(&x1, now_ns() - a);
        EVP_PKEY_free(t);
    }
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        x_derive(xa, xb, xs1);
        samples_add(&x2, now_ns() - a);
    }
    printf("  \"x25519\": {\n");
    print_stats("keygen", &x1, 32, 0);
    print_stats("derive", &x2, 32, 1);
    printf("  },\n");

    /* ---------------- hybrid KEM ---------------- */
    EVP_PKEY *hk1 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    EVP_PKEY *hk2 = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    unsigned char hpk1[MLKEM_CT_MAX], hpk2[32];
    size_t hpk1len = sizeof(hpk1), hpk2len = 32;
    raw_pub(hk1, hpk1, &hpk1len); raw_pub(hk2, hpk2, &hpk2len);

    unsigned char hct1[MLKEM_CT_MAX], hct2[32], hss1[32], hss2[32], htr[32], hss[32], hcf[32];
    size_t hct1len = sizeof(hct1), hss1len = 32;
    EVP_PKEY *he = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    size_t hepublen = 32;
    raw_pub(he, hct2, &hepublen);
    if (!mlkem_encap(hk1, hct1, &hct1len, hss1, &hss1len)) { fprintf(stderr, "h encap\n"); return 1; }
    if (!x_derive(he, hk2, hss2)) { fprintf(stderr, "h derive\n"); return 1; }
    kem_transcript(ctx, CTX_LEN, hpk1, hpk1len, hpk2, hpk2len, hct1, hct1len, hct2, 32, htr);
    kem_combine(hss1, hss2, htr, hss, hcf);

    /* decap side */
    unsigned char dss1[32], dss2[32], dtr[32], dss[32], dcf[32];
    size_t dss1len = 32;
    EVP_PKEY *he_pub = x_from_raw(hct2);
    if (!mlkem_decap(hk1, hct1, hct1len, dss1, &dss1len)) { fprintf(stderr, "h decap\n"); return 1; }
    if (!x_derive(hk2, he_pub, dss2)) { fprintf(stderr, "h dderive\n"); return 1; }
    kem_transcript(ctx, CTX_LEN, hpk1, hpk1len, hpk2, hpk2len, hct1, hct1len, hct2, 32, dtr);
    kem_combine(dss1, dss2, dtr, dss, dcf);
    if (memcmp(hss, dss, 32) || memcmp(hcf, dcf, 32)) { fprintf(stderr, "hybrid mismatch\n"); return 1; }

    Samples h1, h2, h3;
    samples_init(&h1, iters); samples_init(&h2, iters); samples_init(&h3, iters);
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        EVP_PKEY *t1 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
        EVP_PKEY *t2 = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
        samples_add(&h1, now_ns() - a);
        EVP_PKEY_free(t1); EVP_PKEY_free(t2);
    }
    for (int i = 0; i < iters; i++) {
        unsigned char c1[MLKEM_CT_MAX], c2[32], s1[32], s2[32], tr[32], ss[32], cf[32];
        size_t c1l = sizeof(c1), s1l = 32, epl = 32;
        uint64_t a = now_ns();
        mlkem_encap(hk1, c1, &c1l, s1, &s1l);
        EVP_PKEY *e = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
        raw_pub(e, c2, &epl);
        x_derive(e, hk2, s2);
        kem_transcript(ctx, CTX_LEN, hpk1, hpk1len, hpk2, hpk2len, c1, c1l, c2, 32, tr);
        kem_combine(s1, s2, tr, ss, cf);
        samples_add(&h2, now_ns() - a);
        EVP_PKEY_free(e);
    }
    for (int i = 0; i < iters; i++) {
        unsigned char s1[32], s2[32], tr[32], ss[32], cf[32];
        size_t s1l = 32;
        uint64_t a = now_ns();
        EVP_PKEY *e = x_from_raw(hct2);
        mlkem_decap(hk1, hct1, hct1len, s1, &s1l);
        x_derive(hk2, e, s2);
        kem_transcript(ctx, CTX_LEN, hpk1, hpk1len, hpk2, hpk2len, hct1, hct1len, hct2, 32, tr);
        kem_combine(s1, s2, tr, ss, cf);
        volatile int tag_ok = CRYPTO_memcmp(cf, hcf, 32) == 0;
        (void)tag_ok;
        samples_add(&h3, now_ns() - a);
        EVP_PKEY_free(e);
    }
    printf("  \"rasen768\": {\n");
    print_stats("keygen", &h1, (double)(hpk1len + hpk2len), 0);
    print_stats("encap", &h2, (double)(4 + hct1len + 32 + 32), 0);
    print_stats("decap", &h3, (double)(4 + hct1len + 32 + 32), 1);
    printf("  },\n");

    /* ---------------- raw ML-DSA-65 ---------------- */
    EVP_PKEY *dk = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
    unsigned char msig[MLDSA_SIG_MAX];
    size_t msiglen = sizeof(msig);
    if (!mldsa_sign(dk, algo, msg, MSG_LEN, msig, &msiglen)) { fprintf(stderr, "mldsa sign\n"); return 1; }
    if (!mldsa_verify(dk, algo, msg, MSG_LEN, msig, msiglen)) { fprintf(stderr, "mldsa verify\n"); return 1; }

    Samples d1, d2, d3;
    samples_init(&d1, iters); samples_init(&d2, iters); samples_init(&d3, iters);
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        EVP_PKEY *t = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
        samples_add(&d1, now_ns() - a);
        EVP_PKEY_free(t);
    }
    for (int i = 0; i < iters; i++) {
        size_t sl = sizeof(msig);
        uint64_t a = now_ns();
        mldsa_sign(dk, algo, msg, MSG_LEN, msig, &sl);
        samples_add(&d2, now_ns() - a);
    }
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        mldsa_verify(dk, algo, msg, MSG_LEN, msig, msiglen);
        samples_add(&d3, now_ns() - a);
    }
    printf("  \"mldsa65\": {\n");
    print_stats("keygen", &d1, 1952, 0);
    print_stats("sign", &d2, (double)msiglen, 0);
    print_stats("verify", &d3, (double)msiglen, 1);
    printf("  },\n");

    /* ---------------- hybrid signature ---------------- */
    EVP_PKEY *sk1 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    EVP_PKEY *sk2 = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    unsigned char spk1[4096], spk2[32];
    size_t spk1len = sizeof(spk1), spk2len = 32;
    raw_pub(sk1, spk1, &spk1len); raw_pub(sk2, spk2, &spk2len);
    unsigned char ph[32], sm[1024], hs1[MLDSA_SIG_MAX], hs2[64];
    size_t smlen = 0, hs1len = sizeof(hs1), hs2len = 64;
    sig_pk_hash(spk1, spk1len, spk2, spk2len, ph);
    sig_message(ph, ctx, CTX_LEN, msg, MSG_LEN, sm, &smlen);
    if (!mldsa_sign(sk1, algo, sm, smlen, hs1, &hs1len)) { fprintf(stderr, "hs mldsa\n"); return 1; }
    if (!ed_sign(sk2, sm, smlen, hs2, &hs2len)) { fprintf(stderr, "hs ed\n"); return 1; }
    if (!mldsa_verify(sk1, algo, sm, smlen, hs1, hs1len)) { fprintf(stderr, "hs mldsa v\n"); return 1; }
    if (!ed_verify(sk2, sm, smlen, hs2, hs2len)) { fprintf(stderr, "hs ed v\n"); return 1; }

    Samples s1s, s2s, s3s;
    samples_init(&s1s, iters); samples_init(&s2s, iters); samples_init(&s3s, iters);
    for (int i = 0; i < iters; i++) {
        uint64_t a = now_ns();
        EVP_PKEY *t1 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
        EVP_PKEY *t2 = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
        samples_add(&s1s, now_ns() - a);
        EVP_PKEY_free(t1); EVP_PKEY_free(t2);
    }
    for (int i = 0; i < iters; i++) {
        unsigned char l1[MLDSA_SIG_MAX], l2[64];
        size_t l1l = sizeof(l1), l2l = 64;
        unsigned char tph[32], tsm[1024];
        size_t tsml = 0;
        uint64_t a = now_ns();
        sig_pk_hash(spk1, spk1len, spk2, spk2len, tph);
        sig_message(tph, ctx, CTX_LEN, msg, MSG_LEN, tsm, &tsml);
        mldsa_sign(sk1, algo, tsm, tsml, l1, &l1l);
        ed_sign(sk2, tsm, tsml, l2, &l2l);
        samples_add(&s2s, now_ns() - a);
    }
    for (int i = 0; i < iters; i++) {
        unsigned char tph[32], tsm[1024];
        size_t tsml = 0;
        uint64_t a = now_ns();
        sig_pk_hash(spk1, spk1len, spk2, spk2len, tph);
        sig_message(tph, ctx, CTX_LEN, msg, MSG_LEN, tsm, &tsml);
        mldsa_verify(sk1, algo, tsm, tsml, hs1, hs1len);
        ed_verify(sk2, tsm, tsml, hs2, hs2len);
        samples_add(&s3s, now_ns() - a);
    }
    printf("  \"rasen_sign\": {\n");
    print_stats("keygen", &s1s, (double)(spk1len + spk2len), 0);
    print_stats("sign", &s2s, (double)(hs1len + hs2len), 0);
    print_stats("verify", &s3s, (double)(hs1len + hs2len), 1);
    printf("  }\n}\n");

    /* cleanup */
    free_samples(&k1); free_samples(&k2); free_samples(&k3);
    free_samples(&x1); free_samples(&x2);
    free_samples(&h1); free_samples(&h2); free_samples(&h3);
    free_samples(&d1); free_samples(&d2); free_samples(&d3);
    free_samples(&s1s); free_samples(&s2s); free_samples(&s3s);
    EVP_PKEY_free(mk); EVP_PKEY_free(xa); EVP_PKEY_free(xb);
    EVP_PKEY_free(hk1); EVP_PKEY_free(hk2); EVP_PKEY_free(he); EVP_PKEY_free(he_pub);
    EVP_PKEY_free(dk); EVP_PKEY_free(sk1); EVP_PKEY_free(sk2);
    EVP_SIGNATURE_free(algo);
    return 0;
}
