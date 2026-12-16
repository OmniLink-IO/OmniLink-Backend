/*
 * sock_wrap.h - POSIX TCP socket 封裝（Server / Client / Gateway 共用）
 */
#ifndef OMNILINK_SOCK_WRAP_H
#define OMNILINK_SOCK_WRAP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// 目前執行緒經由 sock_write_n 和 sock_write_more 成功送出的累計位元組數。
uint64_t sock_bytes_written(void);

/* 建立監聽 socket（IPv4，non-blocking）。host 為 NULL 表示所有介面。失敗回 -1 */
int  sock_listen(const char *host, uint16_t port, int backlog);

/* 取得實際監聽的 port（sock_listen 傳 0 時使用）。失敗回 -1 */
int  sock_local_port(int fd);

/* 接受連線；ip 可為 NULL。沒有待接連線或失敗回 -1 */
int  sock_accept(int listen_fd, char *ip, size_t ip_size);

/* 連線到 host:port（IPv4 位址或主機名稱）。失敗回 -1 */
int  sock_connect(const char *host, uint16_t port);

/* 設定 SO_RCVTIMEO / SO_SNDTIMEO（秒，0 表示不限）。成功回 0 */
int  sock_set_timeouts(int fd, int recv_sec, int send_sec);

/*
 * 讀滿 len bytes。回傳 len 表示成功；0 表示尚未讀到任何資料對方就關閉；
 * -1 表示錯誤、逾時或中途斷線。
 */
ssize_t sock_read_n(int fd, void *buf, size_t len);

/* 寫完 len bytes。成功回 0，否則 -1（不會觸發 SIGPIPE） */
int  sock_write_n(int fd, const void *buf, size_t len);

/* 同 sock_write_n，但告知核心後面還有資料（MSG_MORE），和下一次寫入一起送出 */
int  sock_write_more(int fd, const void *buf, size_t len);

void sock_close(int fd);

#endif /* OMNILINK_SOCK_WRAP_H */
