#define _POSIX_C_SOURCE 200809L

#include "logger.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define LOG_LINE_MAX 1024

static int g_min_level = OL_LOG_INFO;

static pthread_mutex_t      g_audit_lock = PTHREAD_MUTEX_INITIALIZER;
static logger_audit_sink_fn g_audit_sink = NULL;
static void                *g_audit_ctx  = NULL;

static const char *const k_audit_actions[] = {
    AUDIT_ACTION_AUTH_LOGIN,
    AUDIT_ACTION_AUTH_LOGOUT,
    AUDIT_ACTION_FILE_UPLOAD,
    AUDIT_ACTION_FILE_UPLOAD_REJECTED,
    AUDIT_ACTION_FILE_DOWNLOAD,
    AUDIT_ACTION_FILE_DELETE,
    AUDIT_ACTION_SHARE_GRANT,
    AUDIT_ACTION_SHARE_REVOKE,
    AUDIT_ACTION_ADMIN_QUOTA_UPDATE,
    AUDIT_ACTION_ADMIN_USER_DELETE,
    AUDIT_ACTION_PKT_CHECKSUM_ERR
};

static ol_log_level_t clamp_level(ol_log_level_t level)
{
    if (level < OL_LOG_DEBUG)
        return OL_LOG_DEBUG;
    if (level > OL_LOG_ERROR)
        return OL_LOG_ERROR;
    return level;
}

void logger_init(ol_log_level_t default_level)
{
    const char *env = getenv("OMNILINK_LOG_LEVEL");
    ol_log_level_t level = clamp_level(default_level);

    if (env && env[0]) {
        if (strcasecmp(env, "DEBUG") == 0)
            level = OL_LOG_DEBUG;
        else if (strcasecmp(env, "INFO") == 0)
            level = OL_LOG_INFO;
        else if (strcasecmp(env, "WARN") == 0 || strcasecmp(env, "WARNING") == 0)
            level = OL_LOG_WARN;
        else if (strcasecmp(env, "ERROR") == 0)
            level = OL_LOG_ERROR;
    }
    logger_set_level(level);
}

void logger_set_level(ol_log_level_t level)
{
    int v = (int)clamp_level(level);
    __atomic_store_n(&g_min_level, v, __ATOMIC_RELAXED);
}

ol_log_level_t logger_get_level(void)
{
    return (ol_log_level_t)__atomic_load_n(&g_min_level, __ATOMIC_RELAXED);
}

const char *logger_level_name(ol_log_level_t level)
{
    switch (level) {
    case OL_LOG_DEBUG: return "DEBUG";
    case OL_LOG_INFO:  return "INFO";
    case OL_LOG_WARN:  return "WARN";
    case OL_LOG_ERROR: return "ERROR";
    default:           return "UNKNOWN";
    }
}

void logger_log(ol_log_level_t level, const char *tag, const char *fmt, ...)
{
    char line[LOG_LINE_MAX];
    char ts[20];
    struct tm tm_now;
    time_t now;
    va_list ap;
    int prefix_len, msg_len, total_len;

    if (!fmt || (int)level < __atomic_load_n(&g_min_level, __ATOMIC_RELAXED))
        return;

    now = time(NULL);
    if (localtime_r(&now, &tm_now))
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    else
        snprintf(ts, sizeof(ts), "0000-00-00 00:00:00");

    /* 先組成單行緩衝區再一次輸出，避免多行程／多執行緒訊息交錯 */
    prefix_len = snprintf(line, sizeof(line), "[%s] [%-5s] [pid:%ld] [%s] ",
                          ts, logger_level_name(level), (long)getpid(),
                          (tag && tag[0]) ? tag : "app");
    if (prefix_len < 0)
        return;

    if ((size_t)prefix_len >= sizeof(line) - 1) {
        total_len = (int)sizeof(line) - 2;
    } else {
        size_t avail = sizeof(line) - (size_t)prefix_len - 1;
        va_start(ap, fmt);
        msg_len = vsnprintf(line + prefix_len, avail, fmt, ap);
        va_end(ap);

        if (msg_len < 0)
            total_len = prefix_len;
        else if ((size_t)msg_len >= avail)
            total_len = (int)sizeof(line) - 2;
        else
            total_len = prefix_len + msg_len;
    }

    line[total_len++] = '\n';
    line[total_len] = '\0';

    flockfile(stderr);
    fputs(line, stderr);
    fflush(stderr);
    funlockfile(stderr);
}

int audit_action_is_valid(const char *action)
{
    size_t i;
    size_t count = sizeof(k_audit_actions) / sizeof(k_audit_actions[0]);

    if (!action || !action[0])
        return 0;
    for (i = 0; i < count; i++) {
        if (strcmp(action, k_audit_actions[i]) == 0)
            return 1;
    }
    return 0;
}

int audit_status_is_valid(const char *status)
{
    if (!status || !status[0])
        return 0;
    return strcmp(status, AUDIT_STATUS_SUCCESS) == 0 ||
           strcmp(status, AUDIT_STATUS_FAILURE) == 0;
}

void logger_set_audit_sink(logger_audit_sink_fn fn, void *ctx)
{
    pthread_mutex_lock(&g_audit_lock);
    g_audit_sink = fn;
    g_audit_ctx  = ctx;
    pthread_mutex_unlock(&g_audit_lock);
}

int logger_audit_write(const audit_log_entry_t *entry)
{
    logger_audit_sink_fn sink;
    void *ctx;
    int rc;

    if (!entry || !entry->action || !entry->action[0]) {
        LOG_WARN("audit", "reject audit write: missing action");
        return -1;
    }

    pthread_mutex_lock(&g_audit_lock);
    sink = g_audit_sink;
    ctx  = g_audit_ctx;
    pthread_mutex_unlock(&g_audit_lock);

    if (!sink) {
        LOG_WARN("audit", "audit sink not configured, dropping action=%s",
                 entry->action);
        return -1;
    }

    rc = sink(ctx, entry);
    if (rc != 0)
        LOG_ERROR("audit", "audit sink write failed: action=%s rc=%d",
                  entry->action, rc);
    return rc;
}
