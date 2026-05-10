#ifndef ENTROPY_H
#define ENTROPY_H

#include <stddef.h>
#include <stdint.h>

/* 엔트로피 분석 — 바이너리 파일의 무작위성 측정
 *
 * Shannon 엔트로피 공식:
 *   H = -Σ(p(x) * log2(p(x)))
 *
 * 임계값:
 *   < 4.0  → 일반 텍스트/실행코드
 *   4.0~6.5 → 압축/혼합 데이터
 *   > 6.5  → 암호화/패킹 의심
 *
 * PEScan(PE Scanner) 프로젝트에서 코어 로직을 가져왔습니다.
 * https://github.com/Caixa-git/pescan
 */

/* 파일의 Shannon 엔트로피 계산 */
/* path: 분석할 파일 경로 */
/* return: 엔트로피 값 (0.0 ~ 8.0), 실패 시 -1.0 */
double entropy_calculate(const char *path);

/* 파일 확장자로 바이너리 여부 추정 (도우미) */
int entropy_is_binary(const char *path);

/* 엔트로피 기반 파일 분류 (분석 결과 구조체) */
typedef struct {
    double entropy;         /* 전체 엔트로피 */
    double section_max;     /* 섹션별 최대 엔트로피 (파일을 N개 블록으로 나눔) */
    int block_count;        /* 분석한 블록 수 */
    int suspicious_blocks;  /* 임계값(6.5) 초과 블록 수 */
    const char *verdict;    /* 판정 문자열 */
} entropy_result;

/* 파일 전체를 블록 단위로 분석 */
/* blocks: 나눌 블록 수 (0이면 자동) */
entropy_result entropy_analyze(const char *path, int blocks);

/* 결과 출력 */
void entropy_print_result(const entropy_result *r, const char *filename);

#endif /* ENTROPY_H */
