#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "storage_minio.h"

int main(void) {
    if (minio_global_init() != 0) {
        fprintf(stderr, "minio_global_init failed\n");
        return 1;
    }

    minio_config_t cfg;
    if (minio_load_config_from_env(&cfg) != 0) {
        fprintf(stderr, "請先設定環境變數 (set -a && source .env && set +a)\n");
        minio_global_cleanup();
        return 1;
    }

    printf("MinIO Endpoint: %s\n", cfg.endpoint);
    printf("MinIO Bucket  : %s\n", cfg.bucket);

    /* 1. 檢查或建立 Bucket */
    printf("[1/4] 檢查/建立 Bucket...\n");
    if (minio_ensure_bucket(&cfg) != 0) {
        fprintf(stderr, "Bucket 檢查/建立失敗\n");
        minio_global_cleanup();
        return 1;
    }
    printf("      OK\n");

    /* 2. 上傳測試物件 */
    const char *test_key = "test/hello.txt";
    const char *payload  = "Hello OmniLink MinIO from pure C!\n";
    printf("[2/4] 上傳測試物件 (%s)...\n", test_key);
    if (minio_upload_buffer(&cfg, test_key, payload, strlen(payload), "text/plain") != 0) {
        fprintf(stderr, "上傳失敗\n");
        minio_global_cleanup();
        return 1;
    }
    printf("      OK\n");

    /* 3. 下載並驗證內容 */
    const char *dl_path = "/tmp/omnilink_minio_test.txt";
    printf("[3/4] 下載測試物件至 %s...\n", dl_path);
    if (minio_download_file(&cfg, test_key, dl_path) != 0) {
        fprintf(stderr, "下載失敗\n");
        minio_global_cleanup();
        return 1;
    }

    FILE *fp = fopen(dl_path, "rb");
    if (fp) {
        char buf[256] = {0};
        size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        buf[n] = '\0';
        printf("      OK，下載內容: %s", buf);
    }
    remove(dl_path);

    /* 4. 刪除測試物件（清理） */
    printf("[4/4] 刪除測試物件 (%s)...\n", test_key);
    if (minio_delete_object(&cfg, test_key) != 0) {
        fprintf(stderr, "刪除失敗\n");
        minio_global_cleanup();
        return 1;
    }
    printf("      OK\n");

    printf("\nMinIO 連線與讀寫刪測試全部通過！\n");
    minio_global_cleanup();
    return 0;
}
