#ifndef PKCS11_DEMO_H
#define PKCS11_DEMO_H

#include <stddef.h>

/*
 * PKCS#11 키 관리 데모 인터페이스
 *
 * 실제 HSM이 없어서 OpenSSL EVP API로 PKCS#11 개념을 구현.
 * RSA 2048 + SHA-256 조합. SoftHSM2 있으면 실제 PKCS#11 연동 가능.
 */

int demo_init_slot(int slot_id, const char *label);
int demo_generate_keypair(int slot_id, const char *label);
int demo_sign(int slot_id, const unsigned char *data, size_t data_len,
              unsigned char *sig, size_t *sig_len);
int demo_verify(int slot_id, const unsigned char *data, size_t data_len,
                const unsigned char *sig, size_t sig_len);
void demo_print_key_info(int slot_id);
void demo_cleanup_slot(int slot_id);

#endif /* PKCS11_DEMO_H */
