// udp_socket.h
#ifndef UDP_SOCKET_H
#define UDP_SOCKET_H

#include <rte_mbuf.h>
#include <rte_hash.h>
#include <rte_ring.h>
#include "protocols/protocol_handler.h"

#define MAX_UDP_SOCKETS 1024

typedef struct udp_socket udp_socket_t;

typedef int (*udp_recv_callback_t)(udp_socket_t *sock, 
                                   uint8_t *data, uint16_t len,
                                   uint32_t src_ip, uint16_t src_port,
                                   void *user_data);

typedef struct udp_socket {
    uint16_t local_port;
    uint32_t local_ip;
    struct rte_ring *tx_ring;
    udp_recv_callback_t recv_cb;
    void *user_data;
    uint8_t socket_id;
    uint8_t in_use;
} udp_socket_t;

// UDP Socket管理接口
int udp_socket_init(void);
void udp_socket_cleanup(void);
udp_socket_t* udp_socket_create(uint16_t local_port, uint32_t local_ip);
void udp_socket_destroy(udp_socket_t *sock);
void udp_socket_set_recv_callback(udp_socket_t *sock, udp_recv_callback_t callback, void *user_data);
int udp_socket_send(struct rte_mempool *mbuf_pool, udp_socket_t *sock, 
                   const void *data, size_t len, uint32_t dst_ip, uint16_t dst_port);

// 内部处理函数
handle_result_t udp_packet_dispatch(struct rte_mempool *mbuf_pool, struct proto_context *ctx);
void udp_process_tx_queues(struct rte_mempool *mbuf_pool, uint16_t port_id);

#endif