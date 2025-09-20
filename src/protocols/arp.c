#include <rte_arp.h>
#include <arpa/inet.h>
#include "protocols/protocol_parser.h"
#include "protocols/protocol_handler.h"
#include "protocols/packet_builder.h"
#include "utils/log.h"
#include "utils/arp_table.h"

extern uint8_t localMac[RTE_ETHER_ADDR_LEN];
extern uint32_t localIP;


parse_result_t arp_parser(struct proto_context *ctx){
    if (ctx->remaining < sizeof(struct rte_arp_hdr)) {
        DEBUG_PRINT("ARP: Insufficient data for ARP header (need %lu, have %u)\n", 
            sizeof(struct rte_arp_hdr), ctx->remaining);
        return PARSE_INSUFFICIENT;
    }

    struct rte_arp_hdr *arp_hdr = (struct rte_arp_hdr *) ctx->data;
    set_layer_data(ctx,PROTO_LAYER_L3, arp_hdr);

    if(ntohl(arp_hdr->arp_data.arp_tip)==localIP)
    {
        char sender_mac_addr[RTE_ETHER_ADDR_FMT_SIZE];
        char target_mac_addr[RTE_ETHER_ADDR_FMT_SIZE];

        char sip_str[INET_ADDRSTRLEN];
        char tip_str[INET_ADDRSTRLEN];
        
        rte_ether_format_addr(sender_mac_addr,RTE_ETHER_ADDR_FMT_SIZE,&arp_hdr->arp_data.arp_sha);
        rte_ether_format_addr(target_mac_addr,RTE_ETHER_ADDR_FMT_SIZE,&arp_hdr->arp_data.arp_tha);

        inet_ntop(AF_INET, &arp_hdr->arp_data.arp_sip, sip_str, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &arp_hdr->arp_data.arp_tip, tip_str, INET_ADDRSTRLEN);
        DEBUG_PRINT("ARP Parser src.mac=%s src.ip=%s "
            "dst.mac=%s dst.ip=%s",
            sender_mac_addr,sip_str,target_mac_addr,tip_str);
    }

    return PARSE_SUCCESS;
}

handle_result_t arp_handler(struct rte_mempool *mbuf_pool, struct proto_context *ctx){
    struct pkt_builder *builder = pkt_builder_create(mbuf_pool);

    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)rte_pktmbuf_mtod(ctx->mbuf, uint8_t*);

    struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);

    // 不响应非本机ARP REQUEST
    if(ntohs(arp->arp_opcode)!=RTE_ARP_OP_REQUEST || ntohl(arp->arp_data.arp_tip)!=localIP){
        DEBUG_PRINT("Discard ARP REQUEST");
        pkt_builder_destroy(builder);
        return HANDLE_SUCCESS;
    }

    //arp_table_insert(ntohl(arp->arp_data.arp_sip),&eth->s_addr);

    if(pkt_builder_add_ether(builder,localMac,eth->s_addr.addr_bytes,RTE_ETHER_TYPE_ARP))
    {
        DEBUG_PRINT("Error with pkt_builder_add_ether");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }
    if(pkt_builder_add_arp(builder,RTE_ARP_OP_REPLY,localMac,eth->s_addr.addr_bytes,htonl(localIP),arp->arp_data.arp_sip))
    {
        DEBUG_PRINT("Error with pkt_builder_add_arp");
        pkt_builder_destroy(builder);
        return HANDLE_ERROR;
    }

    // DEBUG_PRINT("ARP Parser\n");

    pkt_builder_finalize(builder);
    pkt_builder_destroy(builder);
    return HANDLE_SUCCESS;
}
