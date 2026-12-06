/*
 * vanity.c - OpenSSH ML-DSA ハイブリッド鍵のバニティ鍵探索
 *
 * 公開鍵 (authorized_keys 形式の base64 部分) に指定文字列が
 * 含まれる鍵ペアを探し、OpenSSH 形式で保存する。
 * 既定は大文字小文字を区別しない。-c で区別する (完全一致)。
 *
 * 対応する鍵の種類 (-k):
 *
 *   mldsa44-ed25519 (既定, OpenSSH 10.x)
 *     公開鍵 blob : string "ssh-mldsa44-ed25519"
 *                   string (ML-DSA-44 公開鍵 1312B || Ed25519 公開鍵 32B)
 *     秘密鍵      : string (ML-DSA-44 seed 32B || Ed25519 seed 32B)
 *
 *   mldsa87-p384 (OpenSSH 開発版)
 *     公開鍵 blob : string "ssh-mldsa87-p384"
 *                   string (ML-DSA-87 公開鍵 2592B || string(P-384 非圧縮点 97B))
 *     秘密鍵      : string (ML-DSA-87 seed 32B || mpint(P-384 秘密スカラー))
 *
 * 古典暗号側 (Ed25519 / P-384) は起動時に 1 つだけ生成して固定し、
 * ML-DSA の seed を毎回ランダムに変えて探索する
 * (公開鍵 base64 のほとんどが ML-DSA 部分のため)。
 *
 * 探索中の ML-DSA 鍵生成には mldsa-native (AVX2 実装, third_party/) を使い、
 * 起動時と発見時には OpenSSL でも同じ seed から再計算して一致を確認する。
 *
 * 表示言語はロケール (LC_ALL > LC_MESSAGES > LANG) が ja で始まれば日本語、
 * それ以外は英語。
 *
 * build: make
 * usage: ./vanity -s 文字列 [-k 種類] [-c] [-t スレッド数] [-o 出力ファイル] [-C コメント]
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* mldsa-native: ML-DSA-44 / ML-DSA-87 を 1 バイナリに入れるマルチレベルビルド */
#define MLD_CONFIG_CONSTANTS_ONLY
#include "mldsa_native.h"
int mldsa44_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
int mldsa87_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

#define SEED_LEN        32
#define MAX_MLDSA_PK    MLDSA87_PUBLICKEYBYTES
#define MAX_MLDSA_SK    MLDSA87_SECRETKEYBYTES
#define MAX_CLASSIC_PUB 128 /* Ed25519: 32, P-384: 4 + 97 */
#define MAX_CLASSIC_PRV 64  /* Ed25519: 32, P-384: 4 + 49 */
#define MAX_BLOB        (4 + 32 + 4 + MAX_MLDSA_PK + MAX_CLASSIC_PUB)
#define MAX_B64         (((MAX_BLOB + 2) / 3) * 4)

enum classic { CLASSIC_ED25519, CLASSIC_P384 };

typedef struct {
    const char *opt;         /* -k で指定する名前 */
    const char *name;        /* OpenSSH の鍵種別名 */
    const char *ossl_alg;    /* OpenSSL のアルゴリズム名 (検証用) */
    size_t mldsa_pk_len;
    int (*keypair)(uint8_t *, uint8_t *, const uint8_t *);
    enum classic classic;
    const char *default_out;
    const char *note_en, *note_ja;
} keytype_t;

static const keytype_t KEYTYPES[] = {
    { "mldsa44-ed25519", "ssh-mldsa44-ed25519", "ML-DSA-44",
      MLDSA44_PUBLICKEYBYTES, mldsa44_keypair_internal, CLASSIC_ED25519,
      "id_mldsa44_ed25519", "OpenSSH 10.x", "OpenSSH 10.x" },
    { "mldsa87-p384", "ssh-mldsa87-p384", "ML-DSA-87",
      MLDSA87_PUBLICKEYBYTES, mldsa87_keypair_internal, CLASSIC_P384,
      "id_mldsa87_p384", "OpenSSH development version", "OpenSSH 開発版" },
};
#define N_KEYTYPES (sizeof(KEYTYPES) / sizeof(KEYTYPES[0]))

static const keytype_t *g_kt = &KEYTYPES[0];

static char g_needle[64];
static size_t g_needle_len;
static int g_case_sensitive;
static const char *g_out;
static const char *g_comment = "";

/* 古典暗号側 (固定): 公開鍵/秘密鍵のエンコード済みバイト列 */
static uint8_t g_classic_pub[MAX_CLASSIC_PUB];
static size_t g_classic_pub_len;
static uint8_t g_classic_prv[MAX_CLASSIC_PRV];
static size_t g_classic_prv_len;

static atomic_ullong g_count;
static atomic_int g_found;
static pthread_mutex_t g_found_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_found_mldsa_seed[SEED_LEN];
static uint8_t g_found_mldsa_pk[MAX_MLDSA_PK];

/* 表示言語: ロケールが ja* なら日本語 */
static int g_ja;
#define T(en, ja) (g_ja ? (ja) : (en))

static void detect_lang(void)
{
    static const char *vars[] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    for (size_t i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
        const char *v = getenv(vars[i]);
        if (v && *v) {
            g_ja = strncmp(v, "ja", 2) == 0;
            return;
        }
    }
}

static void die(const char *msg)
{
    fprintf(stderr, "error: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

/* 公開鍵の内側 (ML-DSA 公開鍵 || 古典側公開鍵) の長さ */
static size_t inner_len(void)
{
    return g_kt->mldsa_pk_len + g_classic_pub_len;
}

/* 公開鍵 blob を組み立てる。戻り値は書き込んだバイト数 */
static size_t build_blob(uint8_t *out, const uint8_t *mldsa_pk)
{
    size_t tl = strlen(g_kt->name);
    uint8_t *p = out;
    put_u32(p, tl); p += 4;
    memcpy(p, g_kt->name, tl); p += tl;
    put_u32(p, inner_len()); p += 4;
    memcpy(p, mldsa_pk, g_kt->mldsa_pk_len); p += g_kt->mldsa_pk_len;
    memcpy(p, g_classic_pub, g_classic_pub_len); p += g_classic_pub_len;
    return p - out;
}

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64(char *out, const uint8_t *in, size_t n)
{
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) {
        uint32_t v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
        out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63]; out[o++] = B64[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = in[i] << 16;
        out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = '='; out[o++] = '=';
    } else if (n - i == 2) {
        uint32_t v = (in[i] << 16) | (in[i + 1] << 8);
        out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63]; out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

/* seed から ML-DSA 公開鍵を導出 (OpenSSL, 検証用) */
static int mldsa_pk_from_seed_openssl(EVP_PKEY_CTX *ctx, const uint8_t *seed, uint8_t *pk)
{
    EVP_PKEY *pkey = NULL;
    size_t len = 0;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
                                          (void *)seed, SEED_LEN),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_keygen_init(ctx) <= 0 || !EVP_PKEY_CTX_set_params(ctx, params)
        || EVP_PKEY_generate(ctx, &pkey) <= 0)
        return 0;
    int ok = EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                             pk, g_kt->mldsa_pk_len, &len)
             && len == g_kt->mldsa_pk_len;
    EVP_PKEY_free(pkey);
    return ok;
}

/* mldsa-native の結果が OpenSSL と一致するか確認する */
static int crosscheck_openssl(const uint8_t *seed, const uint8_t *pk)
{
    uint8_t ref[MAX_MLDSA_PK];
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, g_kt->ossl_alg, NULL);
    if (!ctx)
        die(T("failed to create ML-DSA context", "ML-DSA context の作成に失敗"));
    int ok = mldsa_pk_from_seed_openssl(ctx, seed, ref)
             && memcmp(ref, pk, g_kt->mldsa_pk_len) == 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* seed から ML-DSA 公開鍵を導出 (mldsa-native, FIPS 204 KeyGen_internal) */
static int mldsa_pk_from_seed(const uint8_t *seed, uint8_t *pk)
{
    static __thread uint8_t sk[MAX_MLDSA_SK];
    int ret = g_kt->keypair(pk, sk, seed);
    OPENSSL_cleanse(sk, sizeof(sk));
    return ret == 0;
}

static void selftest(void)
{
    uint8_t seed[SEED_LEN], pk[MAX_MLDSA_PK];
    for (int i = 0; i < 16; i++) {
        if (RAND_bytes(seed, SEED_LEN) != 1)
            die(T("random number generation failed", "乱数生成に失敗"));
        if (!mldsa_pk_from_seed(seed, pk) || !crosscheck_openssl(seed, pk))
            die(T("self-test failed: mldsa-native and OpenSSL disagree",
                  "自己テスト失敗: mldsa-native と OpenSSL の結果が一致しません"));
    }
}

static void *worker(void *arg)
{
    (void)arg;
    uint8_t seed[SEED_LEN], pk[MAX_MLDSA_PK], blob[MAX_BLOB];
    char enc[MAX_B64 + 1];
    unsigned long long local = 0;

    while (!atomic_load_explicit(&g_found, memory_order_relaxed)) {
        if (RAND_priv_bytes(seed, SEED_LEN) != 1)
            die(T("random number generation failed", "乱数生成に失敗"));
        if (!mldsa_pk_from_seed(seed, pk))
            die(T("ML-DSA key generation failed", "ML-DSA 鍵生成に失敗"));

        size_t n = build_blob(blob, pk);
        size_t m = b64(enc, blob, n);
        if (!g_case_sensitive)
            for (size_t i = 0; i < m; i++)
                enc[i] = tolower((unsigned char)enc[i]);

        if (memmem(enc, m, g_needle, g_needle_len)) {
            pthread_mutex_lock(&g_found_lock);
            if (!atomic_load(&g_found)) {
                memcpy(g_found_mldsa_seed, seed, SEED_LEN);
                memcpy(g_found_mldsa_pk, pk, g_kt->mldsa_pk_len);
                atomic_store(&g_found, 1);
            }
            pthread_mutex_unlock(&g_found_lock);
        }
        if (++local == 256) {
            atomic_fetch_add_explicit(&g_count, local, memory_order_relaxed);
            local = 0;
        }
    }
    atomic_fetch_add(&g_count, local);
    OPENSSL_cleanse(seed, sizeof(seed));
    return NULL;
}

/* Ed25519: 公開鍵 = 生の 32B, 秘密鍵 = seed 32B */
static void gen_ed25519(void)
{
    uint8_t seed[SEED_LEN];
    size_t len = 32;
    if (RAND_priv_bytes(seed, SEED_LEN) != 1)
        die(T("random number generation failed", "乱数生成に失敗"));
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, SEED_LEN);
    if (!pkey)
        die(T("Ed25519 key generation failed", "Ed25519 鍵生成に失敗"));
    if (EVP_PKEY_get_raw_public_key(pkey, g_classic_pub, &len) != 1 || len != 32)
        die(T("failed to get Ed25519 public key", "Ed25519 公開鍵の取得に失敗"));
    EVP_PKEY_free(pkey);
    g_classic_pub_len = 32;
    memcpy(g_classic_prv, seed, SEED_LEN);
    g_classic_prv_len = SEED_LEN;
    OPENSSL_cleanse(seed, sizeof(seed));
}

/* P-384: 公開鍵 = string(非圧縮点 97B), 秘密鍵 = mpint(スカラー) */
static void gen_p384(void)
{
    uint8_t point[97], scalar[48];
    size_t len = 0;
    BIGNUM *d = NULL;
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    if (!pkey)
        die(T("P-384 key generation failed", "P-384 鍵生成に失敗"));
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                        point, sizeof(point), &len) != 1
        || len != sizeof(point) || point[0] != 0x04)
        die(T("failed to get P-384 public key", "P-384 公開鍵の取得に失敗"));
    put_u32(g_classic_pub, sizeof(point));
    memcpy(g_classic_pub + 4, point, sizeof(point));
    g_classic_pub_len = 4 + sizeof(point);

    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1)
        die(T("failed to get P-384 private key", "P-384 秘密鍵の取得に失敗"));
    /* SSH mpint: 先頭のゼロを除いたビッグエンディアン、最上位ビットが立つなら 0x00 を前置 */
    int n = BN_bn2bin(d, scalar);
    if (n <= 0 || n > (int)sizeof(scalar))
        die(T("failed to get P-384 private key", "P-384 秘密鍵の取得に失敗"));
    int pad = (scalar[0] & 0x80) ? 1 : 0;
    put_u32(g_classic_prv, n + pad);
    g_classic_prv[4] = 0;
    memcpy(g_classic_prv + 4 + pad, scalar, n);
    g_classic_prv_len = 4 + pad + n;

    OPENSSL_cleanse(scalar, sizeof(scalar));
    BN_clear_free(d);
    EVP_PKEY_free(pkey);
}

/* --- OpenSSH 秘密鍵ファイル (openssh-key-v1, 暗号化なし) --- */
typedef struct { uint8_t *p; size_t len, cap; } buf_t;

static void buf_put(buf_t *b, const void *d, size_t n)
{
    if (b->len + n > b->cap) {
        b->cap = (b->len + n) * 2;
        b->p = realloc(b->p, b->cap);
        if (!b->p) die(T("out of memory", "メモリ不足"));
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}
static void buf_u32(buf_t *b, uint32_t v) { uint8_t t[4]; put_u32(t, v); buf_put(b, t, 4); }
static void buf_str(buf_t *b, const void *d, size_t n) { buf_u32(b, n); buf_put(b, d, n); }

static void write_keys(void)
{
    uint8_t blob[MAX_BLOB];
    size_t bn = build_blob(blob, g_found_mldsa_pk);
    size_t tl = strlen(g_kt->name);

    buf_t sec = {0}, all = {0};
    uint32_t check;
    if (RAND_bytes((uint8_t *)&check, sizeof(check)) != 1)
        die(T("random number generation failed", "乱数生成に失敗"));
    buf_u32(&sec, check);
    buf_u32(&sec, check);
    buf_str(&sec, g_kt->name, tl);
    buf_u32(&sec, inner_len());                       /* 公開鍵 */
    buf_put(&sec, g_found_mldsa_pk, g_kt->mldsa_pk_len);
    buf_put(&sec, g_classic_pub, g_classic_pub_len);
    buf_u32(&sec, SEED_LEN + g_classic_prv_len);      /* 秘密鍵 */
    buf_put(&sec, g_found_mldsa_seed, SEED_LEN);
    buf_put(&sec, g_classic_prv, g_classic_prv_len);
    buf_str(&sec, g_comment, strlen(g_comment));
    for (uint8_t pad = 1; sec.len % 8; pad++)
        buf_put(&sec, &pad, 1);

    buf_put(&all, "openssh-key-v1", 15); /* NUL 終端込み */
    buf_str(&all, "none", 4);
    buf_str(&all, "none", 4);
    buf_str(&all, "", 0);
    buf_u32(&all, 1);
    buf_str(&all, blob, bn);
    buf_str(&all, sec.p, sec.len);

    char *enc = malloc(((all.len + 2) / 3) * 4 + 1);
    if (!enc) die(T("out of memory", "メモリ不足"));
    size_t en = b64(enc, all.p, all.len);

    /* 秘密鍵: 0600 で新規作成 (既存ファイルは上書きしない) */
    umask(077);
    FILE *f = fopen(g_out, "wx");
    if (!f) { perror(g_out); die(T("cannot create private key file", "秘密鍵ファイルを作成できません")); }
    fputs("-----BEGIN OPENSSH PRIVATE KEY-----\n", f);
    for (size_t i = 0; i < en; i += 70)
        fprintf(f, "%.*s\n", (int)(en - i < 70 ? en - i : 70), enc + i);
    fputs("-----END OPENSSH PRIVATE KEY-----\n", f);
    fclose(f);

    char pubpath[4096], pubenc[MAX_B64 + 1];
    snprintf(pubpath, sizeof(pubpath), "%s.pub", g_out);
    b64(pubenc, blob, bn);
    f = fopen(pubpath, "wx");
    if (!f) { perror(pubpath); die(T("cannot create public key file", "公開鍵ファイルを作成できません")); }
    fprintf(f, "%s %s%s%s\n", g_kt->name, pubenc, *g_comment ? " " : "", g_comment);
    fclose(f);
    chmod(pubpath, 0644);

    OPENSSL_cleanse(sec.p, sec.len);
    OPENSSL_cleanse(all.p, all.len);
    OPENSSL_cleanse(enc, en);
    free(sec.p); free(all.p); free(enc);

    printf(T("\nFound!\n  private key: %s\n  public key:  %s\n\n%s %s%s%s\n",
             "\n見つかりました!\n  秘密鍵: %s\n  公開鍵: %s\n\n%s %s%s%s\n"),
           g_out, pubpath, g_kt->name, pubenc, *g_comment ? " " : "", g_comment);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void usage(const char *prog)
{
    fprintf(stderr, T(
            "usage: %s -s STRING [-k TYPE] [-c] [-t THREADS] [-o OUTPUT] [-C COMMENT]\n"
            "  -s STRING   string the public key must contain (required; allowed: A-Z a-z 0-9 + /)\n"
            "  -k TYPE     key type (default: mldsa44-ed25519)\n"
            "  -c          case-sensitive match (default: case-insensitive)\n"
            "  -t N        number of threads (default: all CPUs)\n"
            "  -o PATH     private key path (default: id_<type>; public key gets .pub)\n"
            "  -C COMMENT  key comment (default: none)\n"
            "\nkey types:\n",
            "usage: %s -s 文字列 [-k 種類] [-c] [-t スレッド数] [-o 出力ファイル] [-C コメント]\n"
            "  -s 文字列   公開鍵に含めたい文字列 (必須, 使用可能文字: A-Z a-z 0-9 + /)\n"
            "  -k 種類     鍵の種類 (既定: mldsa44-ed25519)\n"
            "  -c          大文字小文字を区別する (既定: 区別しない)\n"
            "  -t 数       スレッド数 (既定: 全 CPU)\n"
            "  -o パス     出力する秘密鍵のパス (既定: id_<種類>, 公開鍵は .pub 付き)\n"
            "  -C 文字列   鍵のコメント (既定: なし)\n"
            "\n鍵の種類:\n"),
            prog);
    for (size_t i = 0; i < N_KEYTYPES; i++)
        fprintf(stderr, "  %-16s %s (%s)\n", KEYTYPES[i].opt, KEYTYPES[i].name,
                T(KEYTYPES[i].note_en, KEYTYPES[i].note_ja));
}

int main(int argc, char **argv)
{
    const char *needle = NULL, *ktype = NULL;
    detect_lang();
    long threads = sysconf(_SC_NPROCESSORS_ONLN);
    int opt;
    while ((opt = getopt(argc, argv, "cs:k:t:o:C:h")) != -1) {
        switch (opt) {
        case 'c': g_case_sensitive = 1; break;
        case 's': needle = optarg; break;
        case 'k': ktype = optarg; break;
        case 't': threads = atol(optarg); break;
        case 'o': g_out = optarg; break;
        case 'C': g_comment = optarg; break;
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 1;
        }
    }
    if (!needle) {
        fputs(T("error: specify the search string with -s\n\n",
                "error: 検索文字列を -s で指定してください\n\n"), stderr);
        usage(argv[0]);
        return 1;
    }
    if (ktype) {
        /* "ssh-" 付きの名前も受け付ける */
        if (strncmp(ktype, "ssh-", 4) == 0)
            ktype += 4;
        g_kt = NULL;
        for (size_t i = 0; i < N_KEYTYPES; i++)
            if (strcmp(ktype, KEYTYPES[i].opt) == 0)
                g_kt = &KEYTYPES[i];
        if (!g_kt) {
            fprintf(stderr, T("error: unknown key type: %s\n\n",
                              "error: 不明な鍵の種類です: %s\n\n"), ktype);
            usage(argv[0]);
            return 1;
        }
    }
    if (!g_out)
        g_out = g_kt->default_out;

    g_needle_len = strlen(needle);
    if (g_needle_len == 0 || g_needle_len >= sizeof(g_needle))
        die(T("invalid search string length", "検索文字列の長さが不正です"));
    for (size_t i = 0; i < g_needle_len; i++) {
        unsigned char c = needle[i];
        if (!isalnum(c) && c != '+' && c != '/')
            die(T("search string may contain only base64 characters [A-Za-z0-9+/]",
                  "検索文字列は base64 文字 [A-Za-z0-9+/] のみ使用できます"));
        g_needle[i] = g_case_sensitive ? c : tolower(c);
    }
    if (threads < 1) threads = 1;

    char pubpath[4096];
    snprintf(pubpath, sizeof(pubpath), "%s.pub", g_out);
    if (access(g_out, F_OK) == 0 || access(pubpath, F_OK) == 0) {
        fprintf(stderr, T("error: %s or %s already exists\n",
                          "error: %s または %s が既に存在します\n"), g_out, pubpath);
        return 1;
    }

    selftest();
    if (g_kt->classic == CLASSIC_ED25519)
        gen_ed25519();
    else
        gen_p384();

    /* 期待試行回数の概算: 1 位置あたりの一致確率は 1/64 (大文字小文字無視の英字は 2/64) */
    size_t b64_len = ((4 + strlen(g_kt->name) + 4 + inner_len() + 2) / 3) * 4;
    double p = 1.0;
    for (size_t i = 0; i < g_needle_len; i++)
        p *= (!g_case_sensitive && isalpha((unsigned char)g_needle[i])) ? 2.0 / 64 : 1.0 / 64;
    double expected = 1.0 / (p * (b64_len - g_needle_len + 1));

    printf(T("Key type: %s\n", "鍵の種類: %s\n"), g_kt->name);
    printf(T("Search string: \"%s\" (%s)  threads: %ld\n",
             "検索文字列: \"%s\" (%s)  スレッド数: %ld\n"), needle,
           g_case_sensitive ? T("case-sensitive", "大文字小文字を区別")
                            : T("case-insensitive", "大文字小文字無視"), threads);
    printf(T("Expected attempts: ~%.3g keys\n", "期待試行回数: 約 %.3g 鍵\n"), expected);

    pthread_t *th = calloc(threads, sizeof(*th));
    if (!th) die(T("out of memory", "メモリ不足"));
    for (long i = 0; i < threads; i++)
        if (pthread_create(&th[i], NULL, worker, NULL) != 0)
            die(T("failed to create thread", "スレッド作成に失敗"));

    double t0 = now();
    while (!atomic_load(&g_found)) {
        usleep(200000);
        static double last;
        double t = now() - t0;
        if (t - last >= 5.0 || atomic_load(&g_found)) {
            last = t;
            unsigned long long c = atomic_load(&g_count);
            double rate = c / (t > 0 ? t : 1);
            double remain = rate > 0 ? (expected - c) / rate : 0;
            fprintf(stderr, T("\r[%7.0fs] %llu keys  %.0f keys/s  (~%.0f min left to expected)   ",
                              "\r[%7.0fs] %llu 鍵  %.0f 鍵/秒  (期待値まで残り約 %.0f 分)   "),
                    t, c, rate, remain > 0 ? remain / 60 : 0);
        }
    }
    for (long i = 0; i < threads; i++)
        pthread_join(th[i], NULL);
    fprintf(stderr, "\n");

    if (!crosscheck_openssl(g_found_mldsa_seed, g_found_mldsa_pk))
        die(T("found key does not match OpenSSL recomputation (not saved)",
              "発見した鍵が OpenSSL の再計算と一致しません (保存しません)"));
    write_keys();
    OPENSSL_cleanse(g_classic_prv, sizeof(g_classic_prv));
    OPENSSL_cleanse(g_found_mldsa_seed, sizeof(g_found_mldsa_seed));
    printf(T("\nAttempts: %llu  elapsed: %.1f s\n", "\n試行回数: %llu  所要時間: %.1f 秒\n"),
           atomic_load(&g_count), now() - t0);
    printf(T("To set a passphrase: ssh-keygen -p -f %s\n",
             "パスフレーズを設定するには: ssh-keygen -p -f %s\n"), g_out);
    return 0;
}
