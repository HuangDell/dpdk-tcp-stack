#include <rte_ether.h>
#include <arpa/inet.h>
#include "protocols/protocol_parser.h"
#include "utils/log.h"


// static void init_mac_addresses(void) {
//     // 示例：设置默认MAC地址
//     uint8_t default_src[] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};

//     rte_memcpy(localMac, default_src, RTE_ETHER_ADDR_LEN);
// }


parse_result_t ethernet_parser(struct proto_context *ctx, void *user_data) {
    if (ctx->remaining < sizeof(struct rte_ether_hdr)) {
        return PARSE_INSUFFICIENT;
    }
    
    struct rte_ether_hdr *eth_hdr = (struct rte_ether_hdr *)ctx->data;
    
    // 存储以太网头信息
    set_layer_data(ctx, PROTO_LAYER_L2, eth_hdr);
    
    // 设置下一层协议ID
    ctx->proto_id = rte_be_to_cpu_16(eth_hdr->ether_type);
    
    // 推进到下一层
    if (advance_context(ctx, sizeof(struct rte_ether_hdr)) < 0) {
        return PARSE_ERROR;
    }
    
    DEBUG_PRINT("Ethernet: src=%02x:%02x:%02x:%02x:%02x:%02x, dst=%02x:%02x:%02x:%02x:%02x:%02x, type=0x%04x\n",
           eth_hdr->s_addr.addr_bytes[0], eth_hdr->s_addr.addr_bytes[1], eth_hdr->s_addr.addr_bytes[2],
           eth_hdr->s_addr.addr_bytes[3], eth_hdr->s_addr.addr_bytes[4], eth_hdr->s_addr.addr_bytes[5],
           eth_hdr->d_addr.addr_bytes[0], eth_hdr->d_addr.addr_bytes[1], eth_hdr->d_addr.addr_bytes[2],
           eth_hdr->d_addr.addr_bytes[3], eth_hdr->d_addr.addr_bytes[4], eth_hdr->d_addr.addr_bytes[5],
           ctx->proto_id);
    
    return PARSE_SUCCESS;
}