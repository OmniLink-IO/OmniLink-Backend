#ifndef OMNILINK_GW_ROUTES_H
#define OMNILINK_GW_ROUTES_H

#include <stdint.h>
#include "gw_http.h"

typedef struct {
    char     server_host[128];
    uint16_t server_port;
    int      timeout_sec;
} gw_backend_cfg_t;

/* 處理單一 HTTP 請求並透過 Custom Binary Protocol 轉發給 omnilink_server */
void gw_route_dispatch(int client_fd, const gw_request_t *req,
                       const gw_backend_cfg_t *backend);

#endif /* OMNILINK_GW_ROUTES_H */

