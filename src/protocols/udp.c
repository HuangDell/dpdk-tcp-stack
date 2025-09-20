#include <arpa/inet.h>
#include <rte_udp.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_jhash.h>
#include <rte_malloc.h>
#include "utils/log.h"
#include "protocols/udp.h"

#include "protocols/protocol_parser.h"
#include "protocols/packet_builder.h"

extern uint8_t localMac[RTE_ETHER_ADDR_LEN];
extern uint32_t localIP;

typedef struct udp_socket_manager {
    udp_socket_t sockets[MAX_UDP_SOCKETS];
    struct rte_hash *port_hash;
    uint32_t socket_count;
} udp_socket_manager_t;

static udp_socket_manager_t *g_udp_mgr = NULL;

int udp_socket_init(void) {
    g_udp_mgr = rte_zmalloc("udp_socket_manager", sizeof(udp_socket_manager_t), 0);
    if (!g_udp_mgr) return -1;
    
    struct rte_hash_parameters hash_params = {
        .name = "udp_port_hash",
        .entries = MAX_UDP_SOCKETS,
        .key_len = sizeof(uint16_t),
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = rte_socket_id(),
    };
    
    g_udp_mgr->port_hash = rte_hash_create(&hash_params);
    if (!g_udp_mgr->port_hash) {
        rte_free(g_udp_mgr);
        return -1;
    }
    
    return 0;
}

parse_result_t udp_parser(struct proto_context *ctx) {
    if (ctx->remaining < sizeof(struct rte_udp_hdr)) {
        return PARSE_INSUFFICIENT;
    }
    
    struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)ctx->data;
    
    // 获取UDP数据长度
    uint16_t udp_len = rte_be_to_cpu_16(udp_hdr->dgram_len);
    if (udp_len < sizeof(struct rte_udp_hdr) || udp_len > ctx->remaining) {
        return PARSE_ERROR;
    }
    
    // 存储UDP头信息
    set_layer_data(ctx, PROTO_LAYER_L4, udp_hdr);
    
    // 推进到载荷
    if (advance_context(ctx, sizeof(struct rte_udp_hdr))) {
        return PARSE_ERROR;
    }


    uint16_t payload_len = udp_len - sizeof(struct rte_udp_hdr);
    
    // 根据端口号可以进一步解析应用层协议
    uint16_t dst_port = rte_be_to_cpu_16(udp_hdr->dst_port);
    if (dst_port == 53) {
        ctx->proto_id = 53; // DNS
    } else if (dst_port == 67 || dst_port == 68) {
        ctx->proto_id = 67; // DHCP
    }

    udp_socket_t *sock = NULL;
    int ret = rte_hash_lookup_data(g_udp_mgr->port_hash, &dst_port, (void**)&sock);

    DEBUG_PRINT("UDP: src_port=%u, dst_port=%u, len=%u, payload_len=%u",
           rte_be_to_cpu_16(udp_hdr->src_port), rte_be_to_cpu_16(udp_hdr->dst_port),
           udp_len, payload_len);

    if (ret < 0 || !sock || !sock->recv_cb) {
        
        return PARSE_SUCCESS;  // 没找到socket或没有回调函数
    }
    uint8_t *payload = (uint8_t *)udp_hdr + sizeof(struct rte_udp_hdr);
    sock->recv_cb(sock, payload, payload_len, ctx);
    return PARSE_SUCCESS;
}




void udp_socket_cleanup(void) {
    if (!g_udp_mgr) return;
    
    rte_hash_free(g_udp_mgr->port_hash);
    rte_free(g_udp_mgr);
}

udp_socket_t *udp_socket_create(uint16_t local_port, uint32_t local_ip, udp_recv_callback_t callback)
{
    if (!g_udp_mgr) return NULL;
    
    // 查找空闲socket
    udp_socket_t *sock = NULL;
    for (int i = 0; i < MAX_UDP_SOCKETS; i++) {
        if (!g_udp_mgr->sockets[i].in_use) {
            sock = &g_udp_mgr->sockets[i];
            sock->socket_id = i;
            break;
        }
    }
    
    if (!sock) return NULL;
    
    // 初始化socket
    sock->local_port = local_port;
    sock->local_ip = local_ip;
    sock->in_use = 1;
    sock->recv_cb = callback;
    
    // 添加到哈希表
    rte_hash_add_key_data(g_udp_mgr->port_hash, &local_port, sock);
    g_udp_mgr->socket_count++;
    
    return sock;
}



// 发送UDP数据包
handle_result_t udp_handler(struct rte_mempool *mbuf_pool, struct proto_context *ctx)
{
    if (ctx->payload == NULL)
    {
        DEBUG_PRINT("No Data, Discard UDP PACKET");
        return HANDLE_SUCCESS;
    }

    struct pkt_builder *builder = pkt_builder_create(mbuf_pool);

    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)rte_pktmbuf_mtod(ctx->mbuf, uint8_t*);

    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth+1); 

    struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(ip+1);

    //arp_table_insert(ntohl(ip->src_addr),&eth->s_addr);

    if(pkt_builder_add_ether(builder,localMac,eth->s_addr.addr_bytes,RTE_ETHER_TYPE_IPV4))
    {
        DEBUG_PRINT("Error with pkt_builder_add_ether");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }
    if(pkt_builder_add_ipv4(builder,htonl(localIP),ip->src_addr,IPPROTO_UDP))
    {
        DEBUG_PRINT("Error with pkt_builder_add_ip");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }
    if(pkt_builder_add_udp(builder,udp->dst_port,udp->src_port))
    {
        DEBUG_PRINT("Error with pkt_builder_add_udp");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }
    if(pkt_builder_add_payload(builder,ctx->payload,ctx->payload_len)){
        DEBUG_PRINT("Error with pkt_builder_add_payload");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }

    DEBUG_PRINT("UDP: Packet Construct Successfully");
    pkt_builder_finalize(builder);
    pkt_builder_destroy(builder);
    rte_free(ctx->payload);
    return HANDLE_SUCCESS;
}