#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "db.h"
#include "h_admin.h"
#include "h_auth.h"
#include "h_files.h"
#include "h_folders.h"
#include "h_shares.h"
#include "ipc.h"
#include "logger.h"
#include "omnilink_proto.h"
#include "sock_wrap.h"
#include "storage_minio.h"
#include "worker.h"

#define DEFAULT_SERVER_PORT  9090
#define DEFAULT_WORKER_COUNT 4
#define MAX_WORKERS          64

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int install_signals(void)
{
    struct sigaction sa;
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0) {
        perror("[master] sigaction");
        return -1;
    }
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

static int env_int_or_default(const char *key, int fallback)
{
    const char *v = getenv(key);
    if (!v || !*v)
        return fallback;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v || *end != '\0' || n <= 0)
        return fallback;
    return (int)n;
}

int main(void)
{
    const char *db_path = getenv("OMNILINK_DB_PATH");
    if (!db_path || !*db_path)
        db_path = DB_DEFAULT_PATH;

    int port = env_int_or_default("OMNILINK_SERVER_PORT", DEFAULT_SERVER_PORT);
    int worker_count = env_int_or_default("OMNILINK_WORKER_COUNT", DEFAULT_WORKER_COUNT);
    if (worker_count > MAX_WORKERS)
        worker_count = MAX_WORKERS;

    if (install_signals() != 0)
        return 1;

    logger_init(OL_LOG_INFO);
    printf("=== OmniLink Server Master (pid=%d) 啟動初始化 ===\n", (int)getpid());

    /* 1. Master 初始化 SQLite3 Schema 與預設 admin（完成後即關閉連線） */
    printf("[1/4] 初始化 SQLite3 (%s)...\n", db_path);
    if (auth_bootstrap(db_path) != 0) {
        fprintf(stderr, "[master] SQLite3 / Admin 初始化失敗\n");
        return 1;
    }
    printf("      OK\n");

    /* 2. Master 驗證 MinIO 連線與 Bucket（驗證完先清理 libcurl 再 fork） */
    printf("[2/4] 初始化 MinIO...\n");
    minio_config_t minio_cfg;
    if (minio_load_config_from_env(&minio_cfg) != 0) {
        fprintf(stderr, "[master] 請先載入 .env (set -a && source .env && set +a)\n");
        return 1;
    }
    if (minio_global_init() != 0) {
        fprintf(stderr, "[master] minio_global_init 失敗\n");
        return 1;
    }
    if (minio_ensure_bucket(&minio_cfg) != 0) {
        fprintf(stderr, "[master] MinIO 連線或 Bucket 檢查失敗 (%s/%s)\n",
                minio_cfg.endpoint, minio_cfg.bucket);
        minio_global_cleanup();
        return 1;
    }
    minio_global_cleanup();
    printf("      OK (%s/%s)\n", minio_cfg.endpoint, minio_cfg.bucket);

    /* 3. 初始化 POSIX Shared Memory IPC */
    printf("[3/4] 初始化 IPC Shared Memory...\n");
    session_store_t sessions;
    if (ipc_init(&sessions) != 0) {
        fprintf(stderr, "[master] ipc_init 失敗\n");
        return 1;
    }
    printf("      OK\n");

    /* 註冊各模組 Handler 與斷線清理回呼（fork 之前完成，所有 Worker 繼承同一份路由表） */
    if (worker_register(OL_CAT_FOLDER, h_folders_handle) != 0 ||
        worker_register(OL_CAT_FILE, h_files_handle) != 0 ||
        worker_register(OL_CAT_SHARE, h_shares_handle) != 0 ||
        worker_register(OL_CAT_ADMIN, h_admin_handle) != 0 ||
        worker_on_close(h_files_on_close) != 0) {
        fprintf(stderr, "[master] worker_register 失敗\n");
        ipc_destroy(&sessions);
        return 1;
    }

    /* 4. 建立 TCP 監聽 Socket */
    printf("[4/4] 監聽 TCP Port %d...\n", port);
    int listen_fd = sock_listen(NULL, (uint16_t)port, 128);
    if (listen_fd < 0) {
        fprintf(stderr, "[master] 無法監聽 Port %d\n", port);
        ipc_destroy(&sessions);
        return 1;
    }
    printf("      OK\n");

    /* Prefork N 個 Worker Processes */
    pid_t workers[MAX_WORKERS];
    int spawned = 0;

    printf("[master] 啟動 %d 個 Worker Processes (按 Ctrl+C 優雅關閉)...\n", worker_count);
    fflush(stdout);

    for (int i = 0; i < worker_count; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("[master] fork");
            g_stop = 1;
            break;
        }
        if (pid == 0) {
            if (minio_global_init() != 0) {
                fprintf(stderr, "[worker %d] minio_global_init 失敗\n", (int)getpid());
                sock_close(listen_fd);
                _exit(1);
            }
            worker_config_t wcfg = {
                .db_path = db_path,
                .sessions = &sessions,
                .stop = &g_stop,
                .idle_timeout_sec = 0
            };
            int rc = worker_run(listen_fd, &wcfg);
            minio_global_cleanup();
            sock_close(listen_fd);
            _exit(rc == 0 ? 0 : 1);
        }
        workers[spawned++] = pid;
    }

    /* Master 等待 SIGINT / SIGTERM */
    while (!g_stop) {
        pause();
    }

    /* Graceful Shutdown：關閉監聽、通知並回收所有 Worker，最後釋放 IPC */
    printf("\n[master] 收到停止訊號，正在回收 %d 個 Worker...\n", spawned);
    sock_close(listen_fd);

    for (int i = 0; i < spawned; i++) {
        kill(workers[i], SIGTERM);
    }
    for (int i = 0; i < spawned; i++) {
        while (waitpid(workers[i], NULL, 0) < 0 && errno == EINTR)
            ;
    }

    ipc_destroy(&sessions);
    printf("[master] 所有 Worker 已結束且 IPC 已釋放，OmniLink Server 關閉完成。\n");
    return 0;
}
