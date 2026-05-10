#include "entropy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ============================================================
 * Shannon 엔트로피 분석기
 *
 * 이 코드의 코어 로직은 PEScan(PE Scanner) 프로젝트에서 가져왔습니다.
 * PEScan 개발 과정에서 PE 파일의 패킹/암호화 여부를 탐지하기 위해
 * 엔트로피 분석을 구현했고, 여기서는 범용 바이너리 분석 도구로
 * 확장했습니다.
 *
 * 참고:
 * - Shannon Entropy 공식 (Wikipedia)
 * - PEScan 프로젝트 (github.com/Caixa-git/pescan)
 * - YARA 문서의 entropy 조건절
 * ============================================================ */

double entropy_calculate(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1.0;

    /* 파일 크기 확인 */
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    rewind(fp);

    if (fsize <= 0) {
        fclose(fp);
        return -1.0;
    }

    /* 바이트 빈도수 계산 (256개 카운터) */
    unsigned int freq[256] = {0};
    unsigned char buf[4096];
    size_t total = 0;
    size_t nread;

    while ((nread = fread(buf, 1, sizeof(buf), fp)) > 0) {
        for (size_t i = 0; i < nread; i++) {
            freq[buf[i]]++;
        }
        total += nread;
    }
    fclose(fp);

    /* Shannon 엔트로피: H = -Σ(p * log2(p)) */
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)total;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int entropy_is_binary(const char *path)
{
    const char *ext = strrchr(path, '.');
    if (!ext) return 1;  /* 확장자 없으면 바이너리로 */

    /* 일반 텍스트 확장자 목록 — 간단한 휴리스틱 */
    const char *text_exts[] = {
        ".txt", ".md", ".html", ".xml", ".json", ".csv",
        ".c", ".h", ".cpp", ".py", ".java", ".js", ".sh",
        NULL
    };
    for (int i = 0; text_exts[i]; i++) {
        if (strcasecmp(ext, text_exts[i]) == 0)
            return 0;
    }
    return 1;  /* 나머지는 바이너리 */
}

entropy_result entropy_analyze(const char *path, int blocks)
{
    entropy_result r = {0};
    r.entropy = -1.0;
    r.section_max = 0.0;
    r.block_count = 0;
    r.suspicious_blocks = 0;
    r.verdict = "ERROR";

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        r.verdict = "파일을 열 수 없음";
        return r;
    }

    /* 파일 크기 확인 */
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    rewind(fp);

    if (fsize <= 0) {
        fclose(fp);
        r.verdict = "빈 파일";
        return r;
    }

    /* 블록 수 자동 결정 */
    if (blocks <= 0) {
        blocks = (fsize < 1024) ? 1 : (fsize < 65536) ? 4 : 16;
    }

    long block_size = fsize / blocks;
    if (block_size < 1) block_size = 1;

    r.block_count = blocks;

    /* 전체 파일 엔트로피 */
    r.entropy = entropy_calculate(path);

    /* 블록별 엔트로피 분석 */
    unsigned char *buf = (unsigned char *)malloc(block_size);
    if (!buf) {
        fclose(fp);
        r.verdict = "메모리 할당 실패";
        return r;
    }

    for (int b = 0; b < blocks; b++) {
        unsigned int freq[256] = {0};
        size_t actual = fread(buf, 1, block_size, fp);
        if (actual == 0) break;

        for (size_t i = 0; i < actual; i++)
            freq[buf[i]]++;

        double block_entropy = 0.0;
        for (int i = 0; i < 256; i++) {
            if (freq[i] > 0) {
                double p = (double)freq[i] / (double)actual;
                block_entropy -= p * log2(p);
            }
        }

        if (block_entropy > r.section_max)
            r.section_max = block_entropy;

        if (block_entropy > 6.5)
            r.suspicious_blocks++;
    }

    free(buf);
    fclose(fp);

    /* 판정 */
    if (r.section_max > 7.5)
        r.verdict = "암호화/고엔트로피 의심 (encrypted)";
    else if (r.section_max > 6.5)
        r.verdict = "패킹/압축 의심 (packed)";
    else if (r.section_max > 4.5)
        r.verdict = "혼합 데이터 (mixed)";
    else
        r.verdict = "일반 실행코드/텍스트 (plain)";

    if (r.suspicious_blocks > blocks / 2) {
        r.verdict = "⚠️ 전체 블록 고엔트로피 — 암호화/패킹 강력 의심";
    }

    return r;
}

void entropy_print_result(const entropy_result *r, const char *filename)
{
    printf("\n[entropy] ====== ANALYSIS ======\n");
    printf("[entropy] File:    %s\n", filename ? filename : "(null)");
    printf("[entropy] Blocks:  %d\n", r->block_count);
    printf("[entropy] Entropy: %.4f (max=8.0)\n", r->entropy);
    printf("[entropy] Section: %.4f (max block)\n", r->section_max);
    printf("[entropy] Suspicious: %d / %d blocks > 6.5\n",
           r->suspicious_blocks, r->block_count);
    printf("[entropy] Verdict: %s\n", r->verdict);
    printf("[entropy] =========================\n");
}
