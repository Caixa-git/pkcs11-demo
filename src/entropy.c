#include "entropy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/*
 * Shannon 엔트로피 분석기
 *
 * PEScan 프로젝트에서 코어 로직을 가져와서 범용화했습니다.
 * PE 파일 분석을 위해 만든 건데, 바이너리 분석이 필요하면
 * 어디서든 쓸 수 있도록 분리했어요.
 *
 * TODO: 대용량 파일(>100MB) 스트리밍 처리 — 지금은 한 번에 freq 테이블을
 *       만들어서 메모리는 적게 쓰지만 속도가 느림. mmap으로 바꾸는 게 나을 듯.
 */

double entropy_calculate(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1.0;

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    rewind(fp);

    if (fsize <= 0) {
        fclose(fp);
        return -1.0;
    }

    /* 바이트 단위 빈도수 → Shannon 엔트로피 */
    unsigned int freq[256] = {0};
    unsigned char buf[4096];
    size_t total = 0;
    size_t nread;

    while ((nread = fread(buf, 1, sizeof(buf), fp)) > 0) {
        for (size_t i = 0; i < nread; i++)
            freq[buf[i]]++;
        total += nread;
    }
    fclose(fp);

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
    if (!ext) return 1;

    /* TODO: 이 목록은 PEScan에서 그대로 가져왔는데, 좀 더 일반화할 필요 있음.
     *       설정 파일로 빼는 게 좋을지 고민 중. */
    const char *text_exts[] = {
        ".txt", ".md", ".html", ".xml", ".json", ".csv",
        ".c", ".h", ".cpp", ".py", ".java", ".js", ".sh",
        NULL
    };
    for (int i = 0; text_exts[i]; i++) {
        if (strcasecmp(ext, text_exts[i]) == 0)
            return 0;
    }
    return 1;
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

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    rewind(fp);

    if (fsize <= 0) {
        fclose(fp);
        r.verdict = "빈 파일";
        return r;
    }

    /* 블록 수: 파일 크기에 따라 자동 조절. 작은 파일은 1블록이면 충분.
     * 큰 파일은 블록을 나눠서 섹션별 편차를 봐야 의미 있음. */
    if (blocks <= 0) {
        blocks = (fsize < 1024) ? 1 : (fsize < 65536) ? 4 : 16;
    }

    long block_size = fsize / blocks;
    if (block_size < 1) block_size = 1;

    r.block_count = blocks;
    r.entropy = entropy_calculate(path);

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

    /*
     * 임계치 6.5:
     * PEScan 개발하면서 PE 파일 수백 개 돌려본 결과,
     * UPX 패킹된 파일이 보통 6.8~7.2, 일반 실행파일이 4.0~5.5 나옴.
     * 6.5가 패킹/비패킹 구분에 가장 무난한 기준이었음.
     * 암호화된 데이터는 보통 7.5 이상.
     */
    if (r.section_max > 7.5)
        r.verdict = "암호화/고엔트로피 의심 (encrypted)";
    else if (r.section_max > 6.5)
        r.verdict = "패킹/압축 의심 (packed)";
    else if (r.section_max > 4.5)
        r.verdict = "혼합 데이터 (mixed)";
    else
        r.verdict = "일반 실행코드/텍스트 (plain)";

    if (r.suspicious_blocks > blocks / 2) {
        r.verdict = "전체 블록 고엔트로피 — 암호화/패킹 강력 의심";
    }

    return r;
}

void entropy_print_result(const entropy_result *r, const char *filename)
{
    printf("\n[entropy] === ANALYSIS ===\n");
    printf("  File:      %s\n", filename ? filename : "(null)");
    printf("  Blocks:    %d\n", r->block_count);
    printf("  Entropy:   %.4f (max 8.0)\n", r->entropy);
    printf("  Section:   %.4f\n", r->section_max);
    printf("  Suspicious: %d/%d blocks > 6.5\n",
           r->suspicious_blocks, r->block_count);
    printf("  Verdict:   %s\n", r->verdict);
    printf("[entropy] ================\n");
}
