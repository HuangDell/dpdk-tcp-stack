#include <rte_ip.h>
#include <arpa/inet.h>
#include "protocols/protocol_parser.h"

parse_result_t ipv4_parser(struct proto_context *ctx, void *user_data) {
    if (ctx->remaining < sizeof(struct rte_ipv4_hdr)) {
        return PARSE_INSUFFICIENT;
    }
    
    struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)ctx->data;
    
    // 验证IPv4版本
    if ((ip_hdr->version_ihl >> 4) != 4) {
        return PARSE_SKIP;
    }
    
    // 计算IP头长度
    uint8_t ip_hdr_len = (ip_hdr->version_ihl & 0x0f) * 4;
    if (ctx->remaining < ip_hdr_len) {
        return PARSE_INSUFFICIENT;
    }
    
    // 存储IP头信息
    set_layer_data(ctx, PROTO_LAYER_L3, ip_hdr);
    
    // 设置下一层协议ID
    ctx->proto_id = ip_hdr->next_proto_id;
    
    // 推进到下一层
    if (advance_context(ctx, ip_hdr_len) < 0) {
        return PARSE_ERROR;
    }
    
    struct in_addr src_addr = {.s_addr = ip_hdr->src_addr};
    struct in_addr dst_addr = {.s_addr = ip_hdr->dst_addr};
    printf("IPv4: src=%s, dst=%s, proto=%u, len=%u\n",
           inet_ntoa(src_addr), inet_ntoa(dst_addr), ip_hdr->next_proto_id,
           rte_be_to_cpu_16(ip_hdr->total_length));
    
    return PARSE_SUCCESS;
}