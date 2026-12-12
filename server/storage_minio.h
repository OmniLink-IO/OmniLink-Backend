#ifndef OMNILINK_STORAGE_MINIO_H
#define OMNILINK_STORAGE_MINIO_H

#include <stddef.h>

typedef struct {
    char endpoint[256];
    char access_key[128];
    char secret_key[128];
    char bucket[128];
    char region[64];
    long timeout_sec;      /* 預設: 30 */
} minio_config_t;

/* 行程啟動/結束時各呼叫一次 */
int  minio_global_init(void);
void minio_global_cleanup(void);

/* 從環境變數讀取設定（MINIO_ENDPOINT / MINIO_ACCESS_KEY / MINIO_SECRET_KEY / MINIO_BUCKET / MINIO_REGION） */
int  minio_load_config_from_env(minio_config_t *cfg);

/* 檢查 Bucket 是否存在，不存在則自動建立；回傳 0 表示成功，負值為錯誤碼 */
int  minio_ensure_bucket(const minio_config_t *cfg);

/* 上傳本地檔案至 MinIO (PUT /{bucket}/{object_key}) */
int  minio_upload_file(const minio_config_t *cfg,
                       const char *object_key,
                       const char *local_path,
                       const char *content_type);

/* 從記憶體緩衝區上傳至 MinIO (PUT /{bucket}/{object_key}) */
int  minio_upload_buffer(const minio_config_t *cfg,
                         const char *object_key,
                         const void *data,
                         size_t size,
                         const char *content_type);

/* 從 MinIO 下載檔案至本地路徑 (GET /{bucket}/{object_key}) */
int  minio_download_file(const minio_config_t *cfg,
                         const char *object_key,
                         const char *local_path);

/* 刪除 MinIO 物件 (DELETE /{bucket}/{object_key}) */
int  minio_delete_object(const minio_config_t *cfg,
                         const char *object_key);

#endif /* OMNILINK_STORAGE_MINIO_H */
