#ifndef UDP_H
#define UDP_H
#include <rte_udp.h>

#include <rte_mbuf.h>
#include <rte_hash.h>
#include "protocols/protocol_handler.h"

#define MAX_UDP_SOCKETS 32
typedef struct udp_socket udp_socket_t;

typedef int (*udp_recv_callback_t)(udp_socket_t *sock,
                                   uint8_t *data, uint16_t len,
                                   struct proto_context *ctx);
typedef struct udp_socket {
    uint16_t local_port;
    uint32_t local_ip;
    udp_recv_callback_t recv_cb;
    uint8_t socket_id;
    uint8_t in_use;
} udp_socket_t;



// UDP Socket管理接口
int udp_socket_init(void);
void udp_socket_cleanup(void);
udp_socket_t* udp_socket_create(uint16_t local_port, uint32_t local_ip, udp_recv_callback_t callback);

#endif