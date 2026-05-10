# 참고 자료 및 학습 과정 정리

이 저장소를 만들면서 참고한 자료들입니다.

## PKCS#11

- **PKCS#11 v3.0 Specification (Cryptoki)**
  - https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/
  - C_Initialize → C_OpenSession → C_GenerateKeyPair → C_SignInit → C_Sign 흐름 참고

- **SoftHSM2 by OpenDNSSEC**
  - https://github.com/opendnssec/SoftHSMv2
  - 소프트웨어 기반 PKCS#11 구현체 — 실제 HSM 없이 테스트 가능

- **OpenSC / pkcs11-tool**
  - https://github.com/OpenSC/OpenSC
  - `pkcs11-tool --list-slots` 등 CLI로 PKCS#11 연동 테스트

## OpenSSL

- **OpenSSL EVP_PKEY_keygen 예제**
  - https://www.openssl.org/docs/man3.0/man3/EVP_PKEY_keygen.html
  - RSA 키 생성 기본 패턴 참고

- **EVP_DigestSign / EVP_DigestVerify**
  - https://www.openssl.org/docs/man3.0/man3/EVP_DigestSign.html
  - 서명/검증 API 사용법

## 엔트로피 분석

- **Shannon Entropy (Wikipedia)**
  - https://en.wikipedia.org/wiki/Entropy_(information_theory)
  - H = -Σ(p(x) × log₂(p(x))) 공식

- **PEScan 프로젝트**
  - https://github.com/Caixa-git/pescan
  - PE 파일 분석기 — 엔트로피 기반 패킹/암호화 탐지 구현체

- **YARA Documentation — entropy 조건절**
  - https://yara.readthedocs.io/  (math module)

## FuriosaAI 관련

- **FuriosaAI Careers**
  - https://furiosa.ai/careers/
  - Security SW Engineer JD: Secure Boot, Key Provisioning, HSM, FIPS 140-3

- **SoC Security 아키텍처 (Arm TrustZone / OPTEE)**
  - https://www.trustedfirmware.org/
  - Hardware Root of Trust 개념 참고
