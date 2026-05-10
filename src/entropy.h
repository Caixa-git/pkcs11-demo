#ifndef ENTROPY_H
#define ENTROPY_H

#include <stddef.h>
#include <stdint.h>

/*
 * Shannon 엔트로피 분석기
 * PEScan 프로젝트에서 코어 로직을 가져와 범용화.
 * 바이너리 파일의 암호화/패킹 여부를 엔트로피 기반으로 추정.
 */

double entropy_calculate(const char *path);
int entropy_is_binary(const char *path);

typedef struct {
    double entropy;
    double section_max;
    int block_count;
    int suspicious_blocks;
    const char *verdict;
} entropy_result;

entropy_result entropy_analyze(const char *path, int blocks);
void entropy_print_result(const entropy_result *r, const char *filename);

#endif /* ENTROPY_H */
