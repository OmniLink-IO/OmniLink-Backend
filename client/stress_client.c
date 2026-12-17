/*
 * stress_client.c - OmniLink 多執行緒壓力測試客戶端 (Custom Binary Protocol)
 *
 * 用法：
 *   ./omnilink_client -h 127.0.0.1 -p 9090 -t 120 -n 10
 *   ./omnilink_client -h 127.0.0.1 -p 9090 -c    # 故意竄改封包測試 CRC32 攔截
 */
#define _POSIX_C_SOURCE 200809L

#include "omnilink_proto.h"
#include "protocol.h"
#include "sock_wrap.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TOKEN_LEN    64
#define MAX_THREADS  512

typedef struct {
    const char *host;
    uint16_t    port;
    int         threads;
    int         rounds;
    const char *username;
    const char *password;
    int         timeout_sec;
} stress_cfg_t;

typedef struct {
    pthread_mutex_t lock;
    uint64_t        total_reqs;
    uint64_t        ok_reqs;
    uint64_t        fail_reqs;
    uint64_t        reconnects;
    double         *latencies_ms;
    size_t          lat_count;
    size_t          lat_cap;
} stress_stats_t;

typedef struct {
    int             tid;
    const stress_cfg_t *cfg;
    stress_stats_t *stats;
} worker_arg_t;

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void record_result(stress_stats_t *st, int ok, double ms)
{
    pthread_mutex_lock(&st->lock);
    st->total_reqs++;
    if (ok) {
        st->ok_reqs++;
        if (st->lat_count < st->lat_cap)
            st->latencies_ms[st->lat_count++] = ms;
    } else {
        st->fail_reqs++;
    }
    pthread_mutex_unlock(&st->lock);
}

static int connect_server(const stress_cfg_t *cfg)
{
    int fd = sock_connect(cfg->host, cfg->port);
    if (fd >= 0)
        sock_set_timeouts(fd, cfg->timeout_sec, cfg->timeout_sec);
    return fd;
}

/* 傳送一筆封包並接收回應（含一次斷線自動重連） */
static int send_and_recv(int *fd_ptr, const stress_cfg_t *cfg, stress_stats_t *st,
                         uint16_t opcode, const char *token,
                         const void *body, size_t body_len,
                         ol_header_t *out_hdr, uint8_t **out_payload)
{
    for (int attempt = 0; attempt < 2; attempt++) {
        if (*fd_ptr < 0) {
            *fd_ptr = connect_server(cfg);
            if (*fd_ptr < 0)
                return -1;
            if (attempt > 0 && st) {
                pthread_mutex_lock(&st->lock);
                st->reconnects++;
                pthread_mutex_unlock(&st->lock);
            }
        }

        int rc;
        if (ol_opcode_requires_auth(opcode)) {
            if (!token || strlen(token) != TOKEN_LEN)
                return -1;
            size_t total = TOKEN_LEN + body_len;
            uint8_t *buf = malloc(total);
            if (!buf) return -1;
            memcpy(buf, token, TOKEN_LEN);
            if (body_len > 0 && body)
                memcpy(buf + TOKEN_LEN, body, body_len);
            rc = proto_send(*fd_ptr, opcode, 0, 0, buf, total);
            free(buf);
        } else {
            rc = proto_send(*fd_ptr, opcode, 0, 0, body, body_len);
        }

        if (rc == PROTO_OK) {
            *out_payload = NULL;
            rc = proto_recv(*fd_ptr, out_hdr, out_payload);
            if (rc == PROTO_OK)
                return 0;
            free(*out_payload);
            *out_payload = NULL;
        }

        /* 連線異常 -> 關閉並觸發自動重連 */
        sock_close(*fd_ptr);
        *fd_ptr = -1;
    }
    return -1;
}

static int ensure_test_user(const stress_cfg_t *cfg)
{
    int fd = connect_server(cfg);
    if (fd < 0) {
        fprintf(stderr, "[client] 無法連線至 %s:%u\n", cfg->host, (unsigned)cfg->port);
        return -1;
    }

    ol_header_t hdr;
    uint8_t *payload = NULL;
    char body[256];
    int blen = snprintf(body, sizeof(body),
                        "{\"username\":\"%s\",\"password\":\"%s\"}",
                        cfg->username, cfg->password);

    if (send_and_recv(&fd, cfg, NULL, OP_AUTH_REGISTER, NULL,
                      body, (size_t)blen, &hdr, &payload) != 0) {
        sock_close(fd);
        fprintf(stderr, "[client] 註冊預備帳號失敗\n");
        return -1;
    }
    free(payload);
    sock_close(fd);

    if (hdr.status != STATUS_OK && hdr.status != STATUS_ERR_CONFLICT) {
        fprintf(stderr, "[client] 註冊回傳非預期狀態: %s\n", ol_status_name(hdr.status));
        return -1;
    }
    return 0;
}

/* 故意竄改封包位元組，驗證 Server CRC32 校驗攔截 */
static int run_bad_crc_test(const stress_cfg_t *cfg)
{
    int fd = connect_server(cfg);
    if (fd < 0) {
        fprintf(stderr, "[client] 無法連線至 %s:%u\n", cfg->host, (unsigned)cfg->port);
        return 1;
    }

    const char *msg = "{\"ping\":1}";
    size_t len = strlen(msg);
    uint8_t header[OL_HEADER_SIZE];
    if (proto_encode_header(header, OP_PING, 0, 0, msg, len) != PROTO_OK) {
        sock_close(fd);
        return 1;
    }

    uint8_t tampered[32];
    memcpy(tampered, msg, len);
    tampered[0] ^= 0xFF; /* 故意翻轉第 1 個 payload 位元組破壞 CRC32 */

    if (sock_write_more(fd, header, OL_HEADER_SIZE) != 0 ||
        sock_write_n(fd, tampered, len) != 0) {
        sock_close(fd);
        return 1;
    }

    ol_header_t rhdr;
    uint8_t *rpayload = NULL;
    int rc = proto_recv(fd, &rhdr, &rpayload);
    free(rpayload);
    sock_close(fd);

    if (rc == PROTO_OK && rhdr.status == STATUS_ERR_CHECKSUM) {
        printf("[CRC32 驗證通過] Server 已攔截竄改封包並回傳 STATUS_ERR_CHECKSUM (0x%04x)\n",
               rhdr.status);
        return 0;
    }

    fprintf(stderr, "[CRC32 驗證失敗] rc=%d status=0x%04x (%s)\n",
            rc, rhdr.status, ol_status_name(rhdr.status));
    return 1;
}

static void *stress_worker(void *arg)
{
    worker_arg_t *w = (worker_arg_t *)arg;
    const stress_cfg_t *cfg = w->cfg;
    stress_stats_t *st = w->stats;

    int fd = connect_server(cfg);
    char token[TOKEN_LEN + 1] = {0};
    ol_header_t hdr;
    uint8_t *payload = NULL;

    /* 1. Heartbeat OP_PING */
    double t0 = now_ms();
    int rc = send_and_recv(&fd, cfg, st, OP_PING, NULL, NULL, 0, &hdr, &payload);
    double t1 = now_ms();
    free(payload);
    record_result(st, rc == 0 && hdr.status == STATUS_OK, t1 - t0);

    /* 2. Login Handshake */
    char cred[256];
    int clen = snprintf(cred, sizeof(cred),
                        "{\"username\":\"%s\",\"password\":\"%s\"}",
                        cfg->username, cfg->password);
    t0 = now_ms();
    rc = send_and_recv(&fd, cfg, st, OP_AUTH_LOGIN, NULL, cred, (size_t)clen, &hdr, &payload);
    t1 = now_ms();
    int logged_in = 0;
    if (rc == 0 && hdr.status == STATUS_OK && payload) {
        const char *tp = strstr((const char *)payload, "\"session_token\":\"");
        if (tp && strlen(tp + 17) >= TOKEN_LEN) {
            memcpy(token, tp + 17, TOKEN_LEN);
            token[TOKEN_LEN] = '\0';
            logged_in = 1;
        }
    }
    free(payload);
    record_result(st, logged_in, t1 - t0);

    if (!logged_in) {
        if (fd >= 0) sock_close(fd);
        return NULL;
    }

    /* 3. N 輪混合已認證請求 (OP_AUTH_ME / OP_FOLDER_LIST / OP_FILE_TREE) */
    static const uint16_t ops[3] = { OP_AUTH_ME, OP_FOLDER_LIST, OP_FILE_TREE };
    for (int i = 0; i < cfg->rounds; i++) {
        uint16_t op = ops[(w->tid + i) % 3];
        t0 = now_ms();
        rc = send_and_recv(&fd, cfg, st, op, token, NULL, 0, &hdr, &payload);
        t1 = now_ms();
        free(payload);
        record_result(st, rc == 0 && hdr.status == STATUS_OK, t1 - t0);
    }

    /* 4. Logout 歸還 Session 槽位 */
    t0 = now_ms();
    rc = send_and_recv(&fd, cfg, st, OP_AUTH_LOGOUT, token, NULL, 0, &hdr, &payload);
    t1 = now_ms();
    free(payload);
    record_result(st, rc == 0 && hdr.status == STATUS_OK, t1 - t0);

    if (fd >= 0)
        sock_close(fd);
    return NULL;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [-h host] [-p port] [-t threads] [-n rounds] [-u user] [-P pass] [-c]\n"
           "  -h host     Server host (default: 127.0.0.1)\n"
           "  -p port     Server port (default: 9090)\n"
           "  -t threads  Concurrent threads (default: 100, max: %d)\n"
           "  -n rounds   Authenticated requests per thread (default: 10)\n"
           "  -u user     Stress test username (default: stress_user)\n"
           "  -P pass     Stress test password (default: stresspass123)\n"
           "  -c          Run CRC32 tampering check instead of stress test\n",
           prog, MAX_THREADS);
}

int main(int argc, char **argv)
{
    stress_cfg_t cfg = {
        .host = "127.0.0.1",
        .port = 9090,
        .threads = 100,
        .rounds = 10,
        .username = "stress_user",
        .password = "stresspass123",
        .timeout_sec = 30
    };
    int bad_crc_mode = 0;
    int opt;

    while ((opt = getopt(argc, argv, "h:p:t:n:u:P:c?")) != -1) {
        switch (opt) {
        case 'h': cfg.host = optarg; break;
        case 'p': cfg.port = (uint16_t)atoi(optarg); break;
        case 't': cfg.threads = atoi(optarg); break;
        case 'n': cfg.rounds = atoi(optarg); break;
        case 'u': cfg.username = optarg; break;
        case 'P': cfg.password = optarg; break;
        case 'c': bad_crc_mode = 1; break;
        default:
            print_usage(argv[0]);
            return opt == '?' ? 0 : 1;
        }
    }

    if (bad_crc_mode)
        return run_bad_crc_test(&cfg);

    if (cfg.threads <= 0 || cfg.threads > MAX_THREADS || cfg.rounds < 0) {
        fprintf(stderr, "Invalid -t or -n parameter\n");
        return 1;
    }

    if (ensure_test_user(&cfg) != 0)
        return 1;

    size_t max_reqs = (size_t)cfg.threads * (size_t)(cfg.rounds + 3);
    stress_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    pthread_mutex_init(&stats.lock, NULL);
    stats.latencies_ms = malloc(max_reqs * sizeof(double));
    stats.lat_cap = max_reqs;
    if (!stats.latencies_ms) {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }

    pthread_t *tids = malloc((size_t)cfg.threads * sizeof(pthread_t));
    worker_arg_t *args = malloc((size_t)cfg.threads * sizeof(worker_arg_t));
    if (!tids || !args) {
        free(tids);
        free(args);
        free(stats.latencies_ms);
        return 1;
    }

    double start = now_ms();
    int created = 0;
    for (int i = 0; i < cfg.threads; i++) {
        args[i].tid = i;
        args[i].cfg = &cfg;
        args[i].stats = &stats;
        if (pthread_create(&tids[i], NULL, stress_worker, &args[i]) == 0)
            created++;
    }
    for (int i = 0; i < created; i++)
        pthread_join(tids[i], NULL);
    double elapsed_sec = (now_ms() - start) / 1000.0;
    if (elapsed_sec <= 0.0) elapsed_sec = 0.001;

    double min_ms = 0, avg_ms = 0, p95_ms = 0, p99_ms = 0, max_ms = 0;
    if (stats.lat_count > 0) {
        qsort(stats.latencies_ms, stats.lat_count, sizeof(double), cmp_double);
        double sum = 0;
        for (size_t i = 0; i < stats.lat_count; i++) sum += stats.latencies_ms[i];
        min_ms = stats.latencies_ms[0];
        avg_ms = sum / (double)stats.lat_count;
        p95_ms = stats.latencies_ms[(size_t)((double)(stats.lat_count - 1) * 0.95)];
        p99_ms = stats.latencies_ms[(size_t)((double)(stats.lat_count - 1) * 0.99)];
        max_ms = stats.latencies_ms[stats.lat_count - 1];
    }

    printf("\n=== OmniLink Multi-threaded Stress Test Report ===\n");
    printf("Target            : %s:%u\n", cfg.host, (unsigned)cfg.port);
    printf("Threads           : %d\n", created);
    printf("Rounds / Thread   : %d (+ PING/LOGIN/LOGOUT)\n", cfg.rounds);
    printf("Total Requests    : %llu\n", (unsigned long long)stats.total_reqs);
    printf("Succeeded         : %llu\n", (unsigned long long)stats.ok_reqs);
    printf("Failed            : %llu\n", (unsigned long long)stats.fail_reqs);
    printf("Reconnects        : %llu\n", (unsigned long long)stats.reconnects);
    printf("Elapsed Time      : %.3f s\n", elapsed_sec);
    printf("Throughput        : %.2f req/sec\n", (double)stats.ok_reqs / elapsed_sec);
    printf("Latency (ms)      : Min=%.2f  Avg=%.2f  P95=%.2f  P99=%.2f  Max=%.2f\n",
           min_ms, avg_ms, p95_ms, p99_ms, max_ms);

    pthread_mutex_destroy(&stats.lock);
    free(tids);
    free(args);
    free(stats.latencies_ms);
    return stats.fail_reqs == 0 ? 0 : 1;
}
