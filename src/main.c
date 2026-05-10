#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

#include "pkcs11_demo.h"
#include "entropy.h"

/* ============================================================
 * 메인 — PKCS#11 키 관리 + 엔트로피 분석 데모
 *
 * "직접 HSM을 만져본 적이 없는데 PKCS#11을 포트폴리오로
 *  어떻게 만들지?"라는 고민에서 시작했습니다.
 *
 * 쿠콘에서 실제 HSM Wrapper를 개발한 경험을 바탕으로,
 * OpenSSL EVP API로 동일한 논리 흐름을 재현하고,
 * SoftHSM이 있으면 실제 PKCS#11 연동도 가능합니다.
 *
 * 엔트로피 분석기는 PEScan 프로젝트에서 발전시켰습니다.
 * PE 파일 분석 경험 → 범용 바이너리 분석으로 확장.
 *
 * 참고:
 * - OpenSSL EVP_PKEY_keygen 예제 (openssl.org/docs/man3.0)
 * - PKCS#11 v3.0 스펙: Cryptoki (oasis-open.org)
 * - Shannon Entropy (Wikipedia)
 * - SoftHSM2: github.com/opendnssec/SoftHSMv2
 * ============================================================ */

static void print_banner(void)
{
    printf("\n");
    printf("╔══════════════════════════════════════════════╗\n");
    printf("║     PKCS#11 Key Management Demo v1.0        ║\n");
    printf("║  + Shannon Entropy Binary Analyzer          ║\n");
    printf("╚══════════════════════════════════════════════╝\n");
    printf("  OpenSSL version: %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("\n");
}

static void print_hex(const char *label, const unsigned char *data, size_t len)
{
    printf("  %s (%zu bytes): ", label, len);
    for (size_t i = 0; i < len && i < 32; i++)
        printf("%02x", data[i]);
    printf("%s\n", len > 32 ? "..." : "");
}

int main(int argc, char **argv)
{
    print_banner();

    /* =========================================================
     * Part 1: PKCS#11 키 관리 데모
     *
     * 실제 HSM에서는:
     *   1) C_Initialize → C_OpenSession
     *   2) C_Login (user PIN)
     *   3) C_FindObjects (키 검색)
     *   4) C_SignInit → C_Sign (서명)
     *   5) C_Finalize
     *
     * 여기서는 OpenSSL EVP API로 개념 증명:
     *   1) slot 초기화
     *   2) RSA 2048 키 생성
     *   3) SHA-256 서명
     *   4) 검증
     * ========================================================= */

    printf("─── Part 1: Key Management Demo ───\n\n");

    /* Slot 0: "Secure Key Storage #1" (PKCS#11 용어로 token/slot) */
    if (demo_init_slot(0, "Secure Key Storage #1") != 0) {
        fprintf(stderr, "Slot init failed\n");
        return 1;
    }

    /* RSA 키 쌍 생성 — PKCS#11 C_GenerateKeyPair와 유사 */
    printf("[1] Generating RSA 2048 key pair...\n");
    if (demo_generate_keypair(0, "demo-signing-key") != 0) {
        fprintf(stderr, "Key generation failed\n");
        return 1;
    }

    /* 테스트 메시지 */
    const unsigned char message[] = "FuriosaAI Secure Boot Test Message";
    size_t msg_len = strlen((const char *)message);

    /* 서명 */
    unsigned char signature[512];
    size_t sig_len = sizeof(signature);

    printf("[2] Signing message...\n");
    if (demo_sign(0, message, msg_len, signature, &sig_len) != 0) {
        fprintf(stderr, "Sign failed\n");
        return 1;
    }
    print_hex("Signature", signature, sig_len);

    /* 검증 */
    printf("[3] Verifying signature...\n");
    if (demo_verify(0, message, msg_len, signature, sig_len) == 0) {
        printf("[3] Result: SIGNATURE VALID ✅\n\n");
    } else {
        printf("[3] Result: SIGNATURE INVALID ❌\n\n");
    }

    /* 변조 테스트 — signature를 1바이트 변경하면 검증 실패 */
    printf("[4] Tamper test — modifying signature...\n");
    unsigned char tampered[512];
    memcpy(tampered, signature, sig_len);
    tampered[5] ^= 0xFF;  /* 1바이트 변조 */

    if (demo_verify(0, message, msg_len, tampered, sig_len) != 0) {
        printf("[4] Result: TAMPER DETECTED ✅ (expected)\n\n");
    } else {
        printf("[4] Result: TAMPER NOT DETECTED ❌ (unexpected!)\n\n");
    }

    /* Slot 정보 출력 */
    demo_print_key_info(0);
    printf("\n");

    /* =========================================================
     * Part 2: 엔트로피 분석 데모
     *
     * 바이너리 파일을 블록 단위로 분석하여 엔트로피 측정.
     * 암호화/패킹된 파일은 일반 실행코드보다 엔트로피가 높음.
     *
     * PEScan 프로젝트에서 발전시킨 로직입니다.
     * (github.com/Caixa-git/pescan)
     *
     * Secure Boot 체인에서 펌웨어 이미지의 무결성을
     * 엔트로피 기반으로 1차 스크리닝하는 데 활용 가능.
     * ========================================================= */

    printf("─── Part 2: Entropy Analysis Demo ───\n\n");
    printf("  This tool analyzes binary files and estimates\n");
    printf("  whether they are encrypted/packed based on\n");
    printf("  Shannon entropy (threshold: >6.5 = suspicious).\n\n");

    if (argc >= 2) {
        /* 명령행 인자로 파일 경로를 받으면 분석 */
        for (int i = 1; i < argc; i++) {
            entropy_result r = entropy_analyze(argv[i], 0);
            entropy_print_result(&r, argv[i]);
        }
    } else {
        /* 인자가 없으면 자체 테스트 */
        printf("  No input file — running self-test with known data...\n\n");

        /* 임시 파일 생성: (1) 일반 텍스트 (2) 고엔트로피 데이터 */
        const char *plain_file = "/tmp/entropy_test_plain.txt";
        const char *random_file = "/tmp/entropy_test_random.bin";

        FILE *fp = fopen(plain_file, "w");
        if (fp) {
            for (int i = 0; i < 1000; i++)
                fprintf(fp, "Hello World! This is plain text. ");
            fclose(fp);

            entropy_result r = entropy_analyze(plain_file, 0);
            entropy_print_result(&r, plain_file);
            remove(plain_file);
        }

        fp = fopen(random_file, "wb");
        if (fp) {
            /* 난수 데이터로 암호화된 파일 시뮬레이션 */
            srand(42);
            for (int i = 0; i < 1000; i++) {
                unsigned char c = rand() & 0xFF;
                fwrite(&c, 1, 1, fp);
            }
            fclose(fp);

            entropy_result r = entropy_analyze(random_file, 0);
            entropy_print_result(&r, random_file);
            remove(random_file);
        }
    }

    /* 정리 */
    demo_cleanup_slot(0);

    printf("\n─── Demo Complete ───\n");
    printf("  Usage: ./pkcs11_demo [binary_file]\n");
    printf("  (without args: runs self-test)\n\n");

    return 0;
}
