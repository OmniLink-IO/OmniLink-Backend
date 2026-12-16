#include "sock_wrap.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int sock_listen(const char *host, uint16_t port, int backlog)
{
    struct sockaddr_in addr;
    int fd, one = 1, flags;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (host && inet_pton(AF_INET, host, &addr.sin_addr) != 1)
        return -1;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    /* 多個 Worker 共用監聽 socket，non-blocking 避免搶不到時卡在 accept */
    flags = fcntl(fd, F_GETFL, 0);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, backlog) != 0 || flags < 0 ||
        fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int sock_local_port(int fd)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);

    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0)
        return -1;
    return ntohs(addr.sin_port);
}

int sock_accept(int listen_fd, char *ip, size_t ip_size)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int fd = accept(listen_fd, (struct sockaddr *)&addr, &len);

    if (fd < 0)
        return -1;
    if (ip && ip_size > 0 &&
        !inet_ntop(AF_INET, &addr.sin_addr, ip, (socklen_t)ip_size))
        ip[0] = '\0';
    return fd;
}

int sock_connect(const char *host, uint16_t port)
{
    struct addrinfo hints, *list, *it;
    char service[8];
    int fd = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    if (!host || getaddrinfo(host, service, &hints, &list) != 0)
        return -1;

    for (it = list; it; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

int sock_set_timeouts(int fd, int recv_sec, int send_sec)
{
    struct timeval rv = { .tv_sec = recv_sec };
    struct timeval sv = { .tv_sec = send_sec };

    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rv, sizeof(rv)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sv, sizeof(sv)) != 0)
        return -1;
    return 0;
}

ssize_t sock_read_n(int fd, void *buf, size_t len)
{
    char *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = recv(fd, p + done, len - done, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n == 0 && done == 0)
            return 0;
        if (n <= 0)
            return -1;
        done += (size_t)n;
    }
    return (ssize_t)done;
}

static _Thread_local uint64_t written;  // 每個執行緒各自累計，避免混入其他執行緒的流量。

uint64_t sock_bytes_written(void)
{
    // 無參數。呼叫端用前後兩次讀值的差，算出這次回覆送出的資料量。
    return written;
}

static int write_all(int fd, const void *buf, size_t len, int flags)
{
    const char *p = buf;

    while (len > 0) {
        ssize_t n = send(fd, p, len, flags | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        written += (uint64_t)n;  // send 可能只送出一部分，只計入成功的長度。
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int sock_write_n(int fd, const void *buf, size_t len)
{
    return write_all(fd, buf, len, 0);
}

int sock_write_more(int fd, const void *buf, size_t len)
{
    return write_all(fd, buf, len, MSG_MORE);
}

void sock_close(int fd)
{
    if (fd >= 0)
        close(fd);
}
