#include <rte_ip.h>
#include <arpa/inet.h>
#include "protocols/protocol_parser.h"
#include "utils/log.h"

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
    
    char sip_str[INET_ADDRSTRLEN];
    char tip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_hdr->src_addr, sip_str, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_hdr->dst_addr, tip_str, INET_ADDRSTRLEN);
    DEBUG_PRINT("IPv4: src=%s, dst=%s, proto=%u, len=%u",
           sip_str, tip_str, ip_hdr->next_proto_id,
           rte_be_to_cpu_16(ip_hdr->total_length));
    
    return PARSE_SUCCESS;
}