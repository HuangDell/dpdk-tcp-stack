#include <arpa/inet.h>
#include <rte_tcp.h>
#include "protocols/protocol_parser.h"

parse_result_t tcp_parser(struct proto_context *ctx, void *user_data) {
    if (ctx->remaining < sizeof(struct rte_tcp_hdr)) {
        return PARSE_INSUFFICIENT;
    }
    
    struct rte_tcp_hdr *tcp_hdr = (struct rte_tcp_hdr *)ctx->data;
    
    // 计算TCP头长度
    uint8_t tcp_hdr_len = (tcp_hdr->data_off >> 4) * 4;
    if (tcp_hdr_len < sizeof(struct rte_tcp_hdr) || ctx->remaining < tcp_hdr_len) {
        return PARSE_ERROR;
    }
    
    // 存储TCP头信息
    set_layer_data(ctx, PROTO_LAYER_L4, tcp_hdr);
    
    // 推进到载荷
    if (advance_context(ctx, tcp_hdr_len) < 0) {
        return PARSE_ERROR;
    }
    
    printf("TCP: src_port=%u, dst_port=%u, seq=%u, ack=%u, flags=0x%02x\n",
           rte_be_to_cpu_16(tcp_hdr->src_port), rte_be_to_cpu_16(tcp_hdr->dst_port),
           rte_be_to_cpu_32(tcp_hdr->sent_seq), rte_be_to_cpu_32(tcp_hdr->recv_ack),
           tcp_hdr->tcp_flags);
    
    // 根据端口号设置应用层协议
    uint16_t dst_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
    if (dst_port == 80) {
        ctx->proto_id = 80; // HTTP
    } else if (dst_port == 443) {
        ctx->proto_id = 443; // HTTPS
    }
    
    return PARSE_SUCCESS;
}