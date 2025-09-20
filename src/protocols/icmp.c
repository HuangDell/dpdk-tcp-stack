#include <rte_icmp.h>
#include <arpa/inet.h>
#include "protocols/protocol_parser.h"
#include "protocols/protocol_handler.h"
#include "protocols/packet_builder.h"
#include "utils/log.h"
#include "utils/arp_table.h"

extern uint8_t localMac[RTE_ETHER_ADDR_LEN];
extern uint32_t localIP;

static int verify_icmp_checksum(struct rte_icmp_hdr *icmp_hdr, uint16_t icmp_len) {
    uint16_t orig_checksum = icmp_hdr->icmp_cksum;
    icmp_hdr->icmp_cksum = 0;
    
    uint16_t calculated = rte_raw_cksum(icmp_hdr, icmp_len);
    if (calculated == 0) {
        calculated = 0xFFFF;
    }
    
    icmp_hdr->icmp_cksum = orig_checksum;
    return (orig_checksum == calculated) ? 0 : -1;
}

parse_result_t icmp_parser(struct proto_context *ctx) {
    
    // 检查是否有足够的数据解析ICMP头
    if (ctx->remaining < sizeof(struct rte_icmp_hdr)) {
        DEBUG_PRINT("ICMP: Insufficient data for ICMP header (need %lu, have %u)", 
                   sizeof(struct rte_icmp_hdr), ctx->remaining);
        return PARSE_INSUFFICIENT;
    }
    
    struct rte_icmp_hdr *icmp_hdr = (struct rte_icmp_hdr *)ctx->data;

    set_layer_data(ctx, PROTO_LAYER_L4, icmp_hdr);
    
    // 验证校验和
    if (verify_icmp_checksum(icmp_hdr, ctx->remaining) != 0) {
        DEBUG_PRINT("ICMP: Checksum verification failed");
        // 注意: 校验和错误不一定要停止解析，可能是某些网卡offload导致的
    }
    
    // ICMP通常是最后一层，停止解析
    return PARSE_STOP;
}

handle_result_t icmp_handler(struct rte_mempool *mbuf_pool, struct proto_context *ctx){
    struct pkt_builder *builder = pkt_builder_create(mbuf_pool);

    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)rte_pktmbuf_mtod(ctx->mbuf, uint8_t*);

    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth+1);

    struct rte_icmp_hdr *icmp = (struct rte_icmp_hdr *)(ip+1);

    uint8_t* payload = (uint8_t*)(icmp+ 1);

    uint16_t payload_len = ntohs(ip->total_length) -
                           sizeof(struct rte_ipv4_hdr) -
                           sizeof(struct rte_icmp_hdr);

    if(icmp->icmp_type != RTE_IP_ICMP_ECHO_REQUEST){
        DEBUG_PRINT("Discard ICMP PACKET");
        pkt_builder_destroy(builder);
        return HANDLE_SUCCESS;
    }

    //arp_table_insert(ntohl(ip->src_addr),&eth->s_addr);

    if(pkt_builder_add_ether(builder,localMac,eth->s_addr.addr_bytes,RTE_ETHER_TYPE_IPV4))
    {
        DEBUG_PRINT("Error with pkt_builder_add_ether");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }
    if(pkt_builder_add_ipv4(builder,htonl(localIP),ip->src_addr,IPPROTO_ICMP))
    {
        DEBUG_PRINT("Error with pkt_builder_add_ip");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }
    if(pkt_builder_add_icmp(builder,RTE_IP_ICMP_ECHO_REPLY,0,icmp->icmp_ident,icmp->icmp_seq_nb))
    {
        DEBUG_PRINT("Error with pkt_builder_add_icmp");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }

    if (payload != NULL && payload_len > 0) {
        if (pkt_builder_add_payload(builder, payload, payload_len) != 0) {
            DEBUG_PRINT("Error with pkt_builder_add_payload");
            pkt_builder_destroy(builder);
            return HANDLE_ERROR;
        }
    }

    DEBUG_PRINT("ICMP: Packet Construct Successfully");
    pkt_builder_finalize(builder);
    pkt_builder_destroy(builder);
    return HANDLE_SUCCESS;
}