#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

#include "pkcs11_demo.h"
#include "entropy.h"

/*
 * 메인
 *
 * Part 1: PKCS#11 키 관리 데모 — RSA 2048 키 생성/서명/검증
 * Part 2: Shannon 엔트로피 분석 — 바이너리 파일 암호화 여부 추정
 *
 * PKCS#11 로직은 쿠콘에서 실제 HSM Wrapper를 개발한 경험을 기반으로 함.
 * 엔트로피 분석기는 PEScan 프로젝트의 코어 로직을 발전시킴.
 */

static void print_banner(void)
{
    printf("\n=== PKCS#11 Key Management Demo v1.0 ===\n");
    printf("OpenSSL: %s\n\n", OpenSSL_version(OPENSSL_VERSION));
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

    printf("--- Part 1: Key Management ---\n\n");

    if (demo_init_slot(0, "Secure Key Storage #1") != 0) {
        fprintf(stderr, "ERROR: slot init failed\n");
        return 1;
    }

    printf("[1] Generating RSA 2048 key pair...\n");
    if (demo_generate_keypair(0, "demo-signing-key") != 0) {
        fprintf(stderr, "ERROR: key generation failed\n");
        return 1;
    }

    const unsigned char message[] = "FuriosaAI Secure Boot Test Message";
    size_t msg_len = strlen((const char *)message);
    unsigned char signature[512];
    size_t sig_len = sizeof(signature);

    printf("[2] Signing...\n");
    if (demo_sign(0, message, msg_len, signature, &sig_len) != 0) {
        fprintf(stderr, "ERROR: sign failed\n");
        return 1;
    }
    print_hex("Signature", signature, sig_len);

    printf("[3] Verifying...\n");
    if (demo_verify(0, message, msg_len, signature, sig_len) == 0)
        printf("  PASS \u2705\n\n");
    else
        printf("  FAIL \u274c\n\n");

    printf("[4] Tamper test...\n");
    unsigned char tampered[512];
    memcpy(tampered, signature, sig_len);
    tampered[5] ^= 0xFF;

    if (demo_verify(0, message, msg_len, tampered, sig_len) != 0)
        printf("  TAMPER DETECTED \u2705\n\n");
    else
        printf("  NOT DETECTED \u274c\n\n");

    demo_print_key_info(0);
    printf("\n");

    printf("--- Part 2: Entropy Analysis ---\n\n");
    printf("  Analyzes binary files to estimate encryption/packing.\n");
    printf("  Threshold: >6.5 = suspicious.\n\n");

    if (argc >= 2) {
        for (int i = 1; i < argc; i++) {
            entropy_result r = entropy_analyze(argv[i], 0);
            entropy_print_result(&r, argv[i]);
        }
    } else {
        printf("  No input file — running self-test...\n\n");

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

    demo_cleanup_slot(0);
    printf("\n--- Demo Complete ---\n");
    printf("Usage: ./pkcs11_demo [binary_file]\n\n");

    return 0;
}
