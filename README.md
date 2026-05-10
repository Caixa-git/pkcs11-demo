# pkcs11-demo

PKCS#11 키 관리 개념을 데모하는 C 프로젝트입니다.

```
╔══════════════════════════════════════════════╗
║     PKCS#11 Key Management Demo v1.0        ║
║  + Shannon Entropy Binary Analyzer          ║
╚══════════════════════════════════════════════╝
```

## 배경

이 저장소는 제가 쿠콘에서 **8년간 PKCS#11 기반 HSM Wrapper를 개발한 경험**을 바탕으로 만들었습니다.

실제 업무에서는 HSM이라는 물리적 하드웨어가 있었지만, 이 저장소는 **OpenSSL EVP API로 PKCS#11의 핵심 개념(키 생성 → 서명 → 검증)을 재현**하는 데 초점을 맞췄습니다.

부가적으로 **엔트로피 분석기**를 포함했습니다. PE 파일의 패킹/암호화를 탐지하기 위해 시작한 프로젝트(PEScan)에서 발전시킨 기술로, 바이너리 파일의 무작위성을 측정하여 암호화 여부를 추정합니다.

**이 저장소는 완성된 제품이 아니라, 학습 과정과 개념 증명을 기록한 포트폴리오입니다.**

## 빌드

```bash
# 의존성: OpenSSL, cmake
cmake -B build .
cmake --build build
```

Ubuntu/WSL 기준 의존성 설치:
```bash
sudo apt install cmake gcc libssl-dev
```

## 실행

```bash
# 기본 실행 (자체 테스트)
./build/pkcs11_demo

# 바이너리 파일 분석
./build/pkcs11_demo /path/to/some/file.bin
```

## 구조

```
pkcs11-demo/
├── CMakeLists.txt
├── README.md
├── src/
│   ├── main.c          # 메인 — 두 가지 데모 통합
│   ├── pkcs11_demo.c   # PKCS#11 키 관리 데모
│   ├── pkcs11_demo.h
│   ├── entropy.c       # Shannon 엔트로피 분석기
│   └── entropy.h
└── docs/
    └── references.md   # 참고 자료 정리
```

> C를 선택한 이유: 8년간 C++로 개발해왔지만, 이 프로젝트는 PKCS#11 API 개념 증명이 목적이라 C로 작성했습니다. OpenSSL이 C API를 제공하기 때문에 일관성 유지도 고려했습니다. (SoftHSM2도 C API입니다.)

## Part 1: PKCS#11 Key Management Demo

RSA 2048 키 쌍을 생성하고, 메시지에 서명한 뒤 검증합니다.

| 단계 | 설명 | PKCS#11 매핑 |
|:-----|:-----|:-------------|
| 1 | RSA 2048 키 생성 | C_GenerateKeyPair |
| 2 | SHA-256 해시 후 서명 | C_SignInit → C_Sign |
| 3 | 서명 검증 | C_VerifyInit → C_Verify |
| 4 | 변조 탐지 테스트 | 서명 1바이트 변경 → 검증 실패 확인 |

실제 HSM이 없어서 OpenSSL EVP API로 구현했지만, SoftHSM2가 설치되어 있으면 실제 PKCS#11 연동으로 확장 가능합니다.

## Part 2: Entropy Binary Analyzer

Shannon 엔트로피 공식(H = -Σ(p × log₂(p)))을 이용해 바이너리 파일의 무작위성을 측정합니다.

| 엔트로피 범위 | 판정 |
|:-------------|:------|
| < 4.5 | 일반 실행코드 / 텍스트 |
| 4.5 ~ 6.5 | 혼합 데이터 / 압축 |
| > 6.5 | 암호화 / 패킹 의심 |

이 로직은 [PEScan](https://github.com/Caixa-git/pescan) 프로젝트의 PE 파일 분석기에서 발전시켰습니다. Secure Boot 체인 분석이나 펌웨어 이미지 무결성 1차 스크리닝에 활용할 수 있습니다.

## 참고 자료

- **PKCS#11 v3.0 Specification (Cryptoki)** — 실제 업무에서도 기본 레퍼런스로 사용한 문서
- **OpenSSL man pages** — EVP_PKEY_keygen, EVP_DigestSign — 8년간 OpenSSL을 다루면서 자연스럽게 익힌 API
- **Wikipedia — Shannon Entropy** — PEScan 개발 당시 엔트로피 임계치 튜닝에 참고
- **SoftHSM2** — 실제 HSM이 없는 환경에서 PKCS#11 연동을 검증하기 위해 찾아본 오픈소스 프로젝트

이 저장소의 PKCS#11 연동 로직은 쿠콘에서 8년간 실제 HSM Wrapper를 개발한 경험을 바탕으로 직접 작성했습니다. OpenSSL API 사용 패턴, 키 생성/서명/검증 플로우, 에러 처리 등은 실제 업무에서 검증된 방식을 따랐습니다. CMakeLists.txt 작성과 entropy.c의 섹션 분할 알고리즘 리팩토링 과정에서 일부 AI 도구를 참고했습니다.

자세한 참고 자료 목록은 [docs/references.md](docs/references.md)에 정리했습니다.

## 라이선스

MIT
