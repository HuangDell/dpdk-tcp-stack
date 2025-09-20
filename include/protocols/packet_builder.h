// packet_builder.h
#ifndef PACKET_BUILDER_H
#define PACKET_BUILDER_H

#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_arp.h>
#include <rte_mempool.h>
#include <arpa/inet.h>



// 数据包构建器结构
struct pkt_builder {
    struct rte_mbuf* mbuf;           // mbuf指针
    uint8_t* data;                   // 数据指针
    uint16_t current_offset;         // 当前偏移量
    uint16_t total_len;              // 总长度
    
    // 各层头部指针（用于后续修改）
    struct rte_ether_hdr* eth_hdr;
    struct rte_arp_hdr* arp_hdr;
    struct rte_ipv4_hdr* ipv4_hdr;
    struct rte_udp_hdr* udp_hdr;
    struct rte_icmp_hdr* icmp_hdr;
    
    // 状态标志
    uint8_t has_ether:1;
    uint8_t has_arp:1;
    uint8_t has_ipv4:1;
    uint8_t has_udp:1;
    uint8_t has_icmp:1;
};

// 函数声明
struct pkt_builder* pkt_builder_create(struct rte_mempool* pool);
void pkt_builder_destroy(struct pkt_builder* builder);
int pkt_builder_add_ether(struct pkt_builder* builder, 
                          const uint8_t* src_mac, 
                          const uint8_t* dst_mac, 
                          uint16_t ether_type);
int pkt_builder_add_arp(struct pkt_builder* builder,
                        const uint16_t arp_opcode,
                        const uint8_t* src_mac,const uint8_t* dst_mac,
                        uint32_t src_ip, uint32_t dst_ip);
int pkt_builder_add_ipv4(struct pkt_builder* builder,
                        uint32_t src_ip,
                        uint32_t dst_ip, 
                        uint8_t protocol);
int pkt_builder_add_icmp(struct pkt_builder *builder,
                         uint8_t icmp_type,
                         uint8_t icmp_code,
                         uint16_t icmp_id,
                         uint16_t icmp_seq);
int pkt_builder_add_udp(struct pkt_builder* builder,
                       uint16_t src_port,
                       uint16_t dst_port);
int pkt_builder_add_payload(struct pkt_builder* builder,
                           const uint8_t* payload,
                           uint16_t payload_len);


struct rte_mbuf* pkt_builder_finalize(struct pkt_builder* builder);

#endif