/*
 * protocol.h - 封包序列化／反序列化（Server / Client / Gateway 共用）
 *
 * CRC32 涵蓋線上的 [opcode + status + length]（header 第 4–11 byte）
 * 與 payload。magic、version、flags 不在涵蓋範圍（依計畫書 4.1）。
 */
#ifndef OMNILINK_PROTOCOL_H
#define OMNILINK_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#include "omnilink_proto.h"

typedef enum {
    PROTO_OK          =  0,
    PROTO_EOF         = -1,   /* 對方在封包邊界正常關閉 */
    PROTO_ERR_IO      = -2,   /* 讀寫錯誤、逾時或中途斷線 */
    PROTO_ERR_INVALID = -3,   /* magic／版本／flags 不符 */
    PROTO_ERR_TOO_BIG = -4,   /* length 超過 OL_MAX_PAYLOAD */
    PROTO_ERR_CRC     = -5,
    PROTO_ERR_NOMEM   = -6
} proto_result_t;

/* 產生 16 bytes 線上格式（含 CRC）。len 超過上限回 PROTO_ERR_TOO_BIG */
int proto_encode_header(uint8_t out[OL_HEADER_SIZE], uint16_t opcode,
                        uint16_t status, uint8_t flags,
                        const void *payload, size_t len);

/* 解析並檢查 header（不驗 CRC） */
int proto_decode_header(const uint8_t in[OL_HEADER_SIZE], ol_header_t *out);

/* 以原始 header bytes 與 payload 驗證 CRC */
int proto_check_crc(const uint8_t raw[OL_HEADER_SIZE], const void *payload,
                    size_t len);

/* 送出一個完整封包（blocking） */
int proto_send(int fd, uint16_t opcode, uint16_t status, uint8_t flags,
               const void *payload, size_t len);

/*
 * 接收一個完整封包（blocking，Client／Gateway 使用；逾時用 sock_set_timeouts）。
 * 成功時 *payload 由呼叫端 free()；長度為 0 或失敗時為 NULL。
 * 緩衝區結尾多補一個 '\0'，方便直接當字串讀 JSON。
 */
int proto_recv(int fd, ol_header_t *hdr, uint8_t **payload);

#endif /* OMNILINK_PROTOCOL_H */
