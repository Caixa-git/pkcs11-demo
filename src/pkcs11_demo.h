#ifndef PKCS11_DEMO_H
#define PKCS11_DEMO_H

#include <stddef.h>

/* PKCS#11 기반 키 관리 데모
 *
 * 실제 HSM이 없어서 OpenSSL EVP API로 동일한 개념을 구현했습니다.
 * - PKCS#11 C_GenerateKeyPair  → EVP_PKEY_keygen
 * - PKCS#11 C_SignInit/C_Sign  → EVP_DigestSign
 * - PKCS#11 C_VerifyInit/C_Verify → EVP_DigestVerify
 *
 * RSA 2048 + SHA-256 조합으로 테스트했습니다.
 * soft HSM(SoftHSM2)이 있으면 실제 PKCS#11 연동으로 확장 가능합니다.
 */

/* RSA 키 쌍 생성 (PKCS#11 C_GenerateKeyPair 개념) */
/* slot_id: key storage 구분자 */
/* return: 0 성공, -1 실패 */
int demo_generate_keypair(int slot_id, const char *label);

/* 메시지 서명 (PKCS#11 C_Sign 개념) */
/* slot_id로 생성된 키를 사용 */
/* data: 서명할 데이터 */
/* sig: 서명 출력 버퍼 */
/* sig_len: 입력=버퍼크기, 출력=실제 서명길이 */
/* return: 0 성공, -1 실패 */
int demo_sign(int slot_id, const unsigned char *data, size_t data_len,
              unsigned char *sig, size_t *sig_len);

/* 서명 검증 (PKCS#11 C_Verify 개념) */
int demo_verify(int slot_id, const unsigned char *data, size_t data_len,
                const unsigned char *sig, size_t sig_len);

/* 키 정보 출력 */
void demo_print_key_info(int slot_id);

/* slot 초기화 (키 생성 전 1회) */
int demo_init_slot(int slot_id, const char *label);

/* slot 정리 */
void demo_cleanup_slot(int slot_id);

#endif /* PKCS11_DEMO_H */
