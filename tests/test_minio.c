/*
 * storage_minio.c 整合測試（直接連接 MinIO 驗證 Bucket / Upload / Download / Delete）
 *
 * 執行前請先載入 .env：
 *   set -a && source .env && set +a
 *   make test-minio
 */
#define _POSIX_C_SOURCE 200809L

#include "storage_minio.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures = 0;

#define CHECK(cond) do {                                             \
    if (!(cond)) {                                                   \
        printf("FAIL line %d: %s\n", __LINE__, #cond);               \
        failures++;                                                  \
    }                                                                \
} while (0)

static int file_equals(const char *path, const char *expected, size_t expected_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;

    char buf[512];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    return (n == expected_len) && (memcmp(buf, expected, expected_len) == 0);
}

int main(void)
{
    minio_config_t cfg;
    int pid = (int)getpid();
    char key_buf[128], key_file[128], src_path[128], dst_path[128];

    CHECK(minio_global_init() == 0);
    if (minio_load_config_from_env(&cfg) != 0) {
        fprintf(stderr, "[test_minio] 請先載入 .env (set -a && source .env && set +a)\n");
        minio_global_cleanup();
        return 1;
    }

    snprintf(key_buf, sizeof(key_buf), "test/minio_ut_%d_buf.txt", pid);
    snprintf(key_file, sizeof(key_file), "test/minio_ut_%d_file.txt", pid);
    snprintf(src_path, sizeof(src_path), "/tmp/ol_minio_src_%d.txt", pid);
    snprintf(dst_path, sizeof(dst_path), "/tmp/ol_minio_dst_%d.txt", pid);

    /* 1. Bucket 檢查/建立 */
    CHECK(minio_ensure_bucket(&cfg) == 0);

    /* 2. Buffer 上傳 -> 下載比對 -> 刪除 */
    const char *msg1 = "OmniLink MinIO buffer test\n";
    CHECK(minio_upload_buffer(&cfg, key_buf, msg1, strlen(msg1), "text/plain") == 0);
    CHECK(minio_download_file(&cfg, key_buf, dst_path) == 0);
    CHECK(file_equals(dst_path, msg1, strlen(msg1)));
    unlink(dst_path);
    CHECK(minio_delete_object(&cfg, key_buf) == 0);

    /* 3. File 上傳 -> 下載比對 -> 刪除 */
    const char *msg2 = "OmniLink MinIO file test\n";
    FILE *fp = fopen(src_path, "wb");
    CHECK(fp != NULL);
    if (fp) {
        fwrite(msg2, 1, strlen(msg2), fp);
        fclose(fp);
    }
    CHECK(minio_upload_file(&cfg, key_file, src_path, "text/plain") == 0);
    CHECK(minio_download_file(&cfg, key_file, dst_path) == 0);
    CHECK(file_equals(dst_path, msg2, strlen(msg2)));
    unlink(src_path);
    unlink(dst_path);
    CHECK(minio_delete_object(&cfg, key_file) == 0);

    /* 4. 刪除已不存在的物件應可冪等成功 */
    CHECK(minio_delete_object(&cfg, key_file) == 0);

    minio_global_cleanup();

    printf(failures ? "%d check(s) failed\n" : "all minio tests passed\n", failures);
    return failures != 0;
}
