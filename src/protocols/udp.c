#include <arpa/inet.h>
#include <rte_udp.h>
#include "protocols/protocol_parser.h"
#include "utils/log.h"

parse_result_t udp_parser(struct proto_context *ctx, void *user_data) {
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
    if (advance_context(ctx, sizeof(struct rte_udp_hdr)) < 0) {
        return PARSE_ERROR;
    }
    
    uint16_t payload_len = udp_len - sizeof(struct rte_udp_hdr);
    DEBUG_PRINT("UDP: src_port=%u, dst_port=%u, len=%u, payload_len=%u",
           rte_be_to_cpu_16(udp_hdr->src_port), rte_be_to_cpu_16(udp_hdr->dst_port),
           udp_len, payload_len);
    
    // 根据端口号可以进一步解析应用层协议
    uint16_t dst_port = rte_be_to_cpu_16(udp_hdr->dst_port);
    if (dst_port == 53) {
        ctx->proto_id = 53; // DNS
    } else if (dst_port == 67 || dst_port == 68) {
        ctx->proto_id = 67; // DHCP
    }
    
    return PARSE_SUCCESS;
}