#include "protocol.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include "crc32.h"
#include "sock_wrap.h"

#define CRC_FIELD_OFFSET  4    /* opcode 起點 */
#define CRC_FIELD_LEN     8    /* opcode + status + length */

#define KNOWN_FLAGS  (OL_FLAG_ENCRYPTED | OL_FLAG_CHUNKED | OL_FLAG_EOF)

/* 逐欄位寫入固定位移，不依賴 struct 對齊 */
static void put_u16(uint8_t *p, uint16_t v)
{
    v = htons(v);
    memcpy(p, &v, sizeof(v));
}

static void put_u32(uint8_t *p, uint32_t v)
{
    v = htonl(v);
    memcpy(p, &v, sizeof(v));
}

static uint16_t get_u16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return ntohs(v);
}

static uint32_t get_u32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return ntohl(v);
}

static uint32_t packet_crc(const uint8_t *header, const void *payload, size_t len)
{
    uint32_t crc = ol_crc32_update(0, header + CRC_FIELD_OFFSET, CRC_FIELD_LEN);

    return len ? ol_crc32_update(crc, payload, len) : crc;
}

int proto_encode_header(uint8_t out[OL_HEADER_SIZE], uint16_t opcode,
                        uint16_t status, uint8_t flags,
                        const void *payload, size_t len)
{
    if (len > OL_MAX_PAYLOAD)
        return PROTO_ERR_TOO_BIG;
    if (len > 0 && !payload)
        return PROTO_ERR_INVALID;

    out[0] = OL_MAGIC_0;
    out[1] = OL_MAGIC_1;
    out[2] = OL_VERSION;
    out[3] = flags;
    put_u16(out + 4, opcode);
    put_u16(out + 6, status);
    put_u32(out + 8, (uint32_t)len);
    put_u32(out + 12, packet_crc(out, payload, len));
    return PROTO_OK;
}

int proto_decode_header(const uint8_t in[OL_HEADER_SIZE], ol_header_t *out)
{
    out->magic[0] = in[0];
    out->magic[1] = in[1];
    out->version  = in[2];
    out->flags    = in[3];
    out->opcode   = get_u16(in + 4);
    out->status   = get_u16(in + 6);
    out->length   = get_u32(in + 8);
    out->crc32    = get_u32(in + 12);

    if (out->magic[0] != OL_MAGIC_0 || out->magic[1] != OL_MAGIC_1 ||
        out->version != OL_VERSION || (out->flags & ~KNOWN_FLAGS))
        return PROTO_ERR_INVALID;
    if (out->length > OL_MAX_PAYLOAD)
        return PROTO_ERR_TOO_BIG;
    return PROTO_OK;
}

int proto_check_crc(const uint8_t raw[OL_HEADER_SIZE], const void *payload,
                    size_t len)
{
    return packet_crc(raw, payload, len) == get_u32(raw + 12) ? PROTO_OK
                                                              : PROTO_ERR_CRC;
}

int proto_send(int fd, uint16_t opcode, uint16_t status, uint8_t flags,
               const void *payload, size_t len)
{
    uint8_t header[OL_HEADER_SIZE];
    int rc = proto_encode_header(header, opcode, status, flags, payload, len);

    if (rc != PROTO_OK)
        return rc;
    if (len == 0)
        return sock_write_n(fd, header, sizeof(header)) == 0 ? PROTO_OK
                                                             : PROTO_ERR_IO;
    /* header 用 MSG_MORE 暫留，和 payload 一起送出。分兩次直接送會遇上
     * Nagle + delayed ACK，帶 payload 的往返每次多等約 90 ms */
    if (sock_write_more(fd, header, sizeof(header)) != 0 ||
        sock_write_n(fd, payload, len) != 0)
        return PROTO_ERR_IO;
    return PROTO_OK;
}

int proto_recv(int fd, ol_header_t *hdr, uint8_t **payload)
{
    uint8_t raw[OL_HEADER_SIZE];
    uint8_t *buf = NULL;
    ssize_t n;
    int rc;

    *payload = NULL;
    n = sock_read_n(fd, raw, sizeof(raw));
    if (n == 0)
        return PROTO_EOF;
    if (n < 0)
        return PROTO_ERR_IO;

    rc = proto_decode_header(raw, hdr);
    if (rc != PROTO_OK)
        return rc;

    if (hdr->length > 0) {
        buf = malloc((size_t)hdr->length + 1);
        if (!buf)
            return PROTO_ERR_NOMEM;
        if (sock_read_n(fd, buf, hdr->length) != (ssize_t)hdr->length) {
            free(buf);
            return PROTO_ERR_IO;
        }
        buf[hdr->length] = '\0';
    }

    rc = proto_check_crc(raw, buf, hdr->length);
    if (rc != PROTO_OK) {
        free(buf);
        return rc;
    }
    *payload = buf;
    return PROTO_OK;
}
