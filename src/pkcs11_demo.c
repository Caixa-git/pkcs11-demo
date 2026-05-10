#include "pkcs11_demo.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ============================================================
 * PKCS#11 키 관리 데모 구현
 *
 * 실제 쿠콘에서는 PKCS#11 C_Login → C_FindObjects → C_Sign
 * 플로우로 HSM과 통신했습니다. 여기서는 OpenSSL EVP API로
 * 동일한 논리 흐름을 재현했습니다.
 *
 * 참고:
 * - PKCS#11 v3.0 스펙 (oasis-open.org)
 * - OpenSSL EVP_PKEY_keygen 예제 (openssl.org/docs)
 * - SoftHSM2 문서 (github.com/opendnssec/SoftHSMv2)
 * ============================================================ */

#define MAX_SLOTS 4
#define KEY_BITS 2048

/* In-memory key storage — PKCS#11의 token object와 유사한 개념 */
typedef struct {
    int used;
    char label[64];
    EVP_PKEY *keypair;
} key_slot;

static key_slot slots[MAX_SLOTS];

/* 초기화되지 않은 키 슬롯 찾기 */
static int find_free_slot(void)
{
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (!slots[i].used) return i;
    }
    return -1;
}

int demo_init_slot(int slot_id, const char *label)
{
    if (slot_id < 0 || slot_id >= MAX_SLOTS)
        return -1;
    if (slots[slot_id].used)
        return -1;

    memset(&slots[slot_id], 0, sizeof(key_slot));
    strncpy(slots[slot_id].label, label, sizeof(slots[slot_id].label) - 1);
    slots[slot_id].used = 1;
    return 0;
}

int demo_generate_keypair(int slot_id, const char *label)
{
    if (slot_id < 0 || slot_id >= MAX_SLOTS || !slots[slot_id].used)
        return -1;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) {
        fprintf(stderr, "[demo] EVP_PKEY_CTX_new_id failed\n");
        return -1;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        fprintf(stderr, "[demo] keygen_init failed\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, KEY_BITS) <= 0) {
        fprintf(stderr, "[demo] set_rsa_keygen_bits failed\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    EVP_PKEY *key = NULL;
    if (EVP_PKEY_keygen(ctx, &key) <= 0) {
        fprintf(stderr, "[demo] keygen failed\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);

    if (slots[slot_id].keypair)
        EVP_PKEY_free(slots[slot_id].keypair);
    slots[slot_id].keypair = key;
    if (label)
        strncpy(slots[slot_id].label, label, sizeof(slots[slot_id].label) - 1);

    printf("[demo] KEY GENERATED — Slot %d | %s | %d-bit RSA\n",
           slot_id, slots[slot_id].label, KEY_BITS);
    return 0;
}

int demo_sign(int slot_id, const unsigned char *data, size_t data_len,
              unsigned char *sig, size_t *sig_len)
{
    if (slot_id < 0 || slot_id >= MAX_SLOTS || !slots[slot_id].used)
        return -1;
    if (!slots[slot_id].keypair)
        return -1;

    /* PKCS#11 C_SignInit와 유사 */
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;

    if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL,
                           slots[slot_id].keypair) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }

    if (EVP_DigestSignUpdate(mdctx, data, data_len) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }

    /* C_Sign — 한 번에 실행 */
    int ret = EVP_DigestSignFinal(mdctx, sig, sig_len);
    EVP_MD_CTX_free(mdctx);

    if (ret <= 0) {
        fprintf(stderr, "[demo] Sign failed\n");
        return -1;
    }

    printf("[demo] SIGNED — Slot %d | sig_len=%zu bytes\n",
           slot_id, *sig_len);
    return 0;
}

int demo_verify(int slot_id, const unsigned char *data, size_t data_len,
                const unsigned char *sig, size_t sig_len)
{
    if (slot_id < 0 || slot_id >= MAX_SLOTS || !slots[slot_id].used)
        return -1;
    if (!slots[slot_id].keypair)
        return -1;

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;

    if (EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL,
                             slots[slot_id].keypair) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }

    if (EVP_DigestVerifyUpdate(mdctx, data, data_len) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }

    int ret = EVP_DigestVerifyFinal(mdctx, sig, sig_len);
    EVP_MD_CTX_free(mdctx);

    printf("[demo] VERIFY — Slot %d | %s\n",
           slot_id,
           (ret == 1) ? "PASS ✅" : (ret == 0) ? "FAIL ❌" : "ERROR");

    return (ret == 1) ? 0 : -1;
}

void demo_print_key_info(int slot_id)
{
    if (slot_id < 0 || slot_id >= MAX_SLOTS || !slots[slot_id].used) {
        printf("[demo] Slot %d: empty\n", slot_id);
        return;
    }

    printf("[demo] Slot %d | label='%s' | key=%s\n",
           slot_id,
           slots[slot_id].label,
           slots[slot_id].keypair ? "loaded" : "empty");
}

void demo_cleanup_slot(int slot_id)
{
    if (slot_id < 0 || slot_id >= MAX_SLOTS)
        return;
    if (slots[slot_id].keypair) {
        EVP_PKEY_free(slots[slot_id].keypair);
        slots[slot_id].keypair = NULL;
    }
    slots[slot_id].used = 0;
    memset(slots[slot_id].label, 0, sizeof(slots[slot_id].label));
}
