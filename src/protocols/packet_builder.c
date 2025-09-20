// packet_builder.c
#include "protocols/packet_builder.h"
#include <rte_ethdev.h>
#include <stdlib.h>
#include "utils/log.h"

uint8_t localMac[RTE_ETHER_ADDR_LEN] = {0x00, 0x0c, 0x29, 0x4a, 0x41, 0x9a};
uint32_t localIP = RTE_IPV4(192,168,31,66);

// 创建数据包构建器
struct pkt_builder* pkt_builder_create(struct rte_mempool* pool) {
    if (unlikely(pool == NULL)) {
        return NULL;
    }
    
    struct pkt_builder* builder = calloc(1,sizeof(struct pkt_builder));
    if (unlikely(builder == NULL)) {
        return NULL;
    }
    
    // 分配mbuf
    builder->mbuf = rte_pktmbuf_alloc(pool);
    if (unlikely(builder->mbuf == NULL)) {
        free(builder);
        return NULL;
    }
    
    // 初始化构建器
    builder->data = rte_pktmbuf_mtod(builder->mbuf, uint8_t*);
    
    return builder;
}

// 销毁数据包构建器
void pkt_builder_destroy(struct pkt_builder* builder) {
    if (builder) {
        if (builder->mbuf) {
            rte_pktmbuf_free(builder->mbuf);
        }
        free(builder);
    }
}

// 添加以太网头
int pkt_builder_add_ether(struct pkt_builder* builder, 
                         const uint8_t* src_mac, 
                         const uint8_t* dst_mac, 
                         uint16_t ether_type) {
    if (unlikely(builder == NULL || builder->has_ether)) {
        return -1;
    }
    
    // 检查空间是否足够
    if (builder->current_offset + sizeof(struct rte_ether_hdr) > 
        rte_pktmbuf_tailroom(builder->mbuf)) {
        return -2;
    }
    
    // 获取以太网头位置
    builder->eth_hdr = (struct rte_ether_hdr*)(builder->data + builder->current_offset);
    
    // 设置MAC地址
    rte_memcpy(builder->eth_hdr->s_addr.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(builder->eth_hdr->d_addr.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    
    // 设置以太类型
    builder->eth_hdr->ether_type = htons(ether_type);
    
    // 更新状态
    builder->current_offset += sizeof(struct rte_ether_hdr);
    builder->has_ether = 1;
    
    return 0;
}

int pkt_builder_add_arp(struct pkt_builder *builder,const uint16_t arp_opcode, const uint8_t *src_mac, const uint8_t *dst_mac, uint32_t src_ip, uint32_t dst_ip)
{
    if (unlikely(builder == NULL || builder->has_arp || !builder->has_ether)) {
        return -1;
    }

    // 检查空间是否足够
    if (builder->current_offset + sizeof(struct rte_arp_hdr) > 
        rte_pktmbuf_tailroom(builder->mbuf)) {
        return -2;
    }

    builder->arp_hdr = (struct rte_arp_hdr *)(builder->data + builder->current_offset);
    builder->arp_hdr->arp_hardware = rte_cpu_to_be_16(RTE_ARP_HRD_ETHER);
    builder->arp_hdr->arp_protocol = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
    builder->arp_hdr->arp_hlen = RTE_ETHER_ADDR_LEN;
    builder->arp_hdr->arp_plen = 4;
    builder->arp_hdr->arp_opcode = rte_cpu_to_be_16(arp_opcode);

    rte_memcpy(builder->arp_hdr->arp_data.arp_sha.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(builder->arp_hdr->arp_data.arp_tha.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);

    builder->arp_hdr->arp_data.arp_sip = src_ip;
    builder->arp_hdr->arp_data.arp_tip = dst_ip;
    builder->current_offset+= sizeof(struct rte_arp_hdr);
    builder->has_arp = 1;

    return 0;
}

// 添加IPv4头
int pkt_builder_add_ipv4(struct pkt_builder* builder,
                        uint32_t src_ip,
                        uint32_t dst_ip, 
                        uint8_t protocol) {
    if (unlikely(builder == NULL || builder->has_ipv4 || !builder->has_ether)) {
        return -1;
    }
    
    // 检查空间是否足够
    if (builder->current_offset + sizeof(struct rte_ipv4_hdr) > 
        rte_pktmbuf_tailroom(builder->mbuf)) {
        return -2;
    }
    
    // 获取IPv4头位置
    builder->ipv4_hdr = (struct rte_ipv4_hdr*)(builder->data + builder->current_offset);
    
    // 设置IPv4头字段
    builder->ipv4_hdr->version_ihl = 0x45;      // IPv4, IHL=5
    builder->ipv4_hdr->type_of_service = 0;
    builder->ipv4_hdr->total_length = 0;        // 稍后设置
    builder->ipv4_hdr->packet_id = 0;           // 可以设置为随机值
    builder->ipv4_hdr->fragment_offset = 0;
    builder->ipv4_hdr->time_to_live = 64;
    builder->ipv4_hdr->next_proto_id = protocol;
    builder->ipv4_hdr->src_addr = src_ip;       // 已经是网络字节序
    builder->ipv4_hdr->dst_addr = dst_ip;       // 已经是网络字节序
    builder->ipv4_hdr->hdr_checksum = 0;        // 稍后计算
    
    // 更新状态
    builder->current_offset += sizeof(struct rte_ipv4_hdr);
    builder->has_ipv4 = 1;
    
    return 0;
}

// 添加ICMP头
int pkt_builder_add_icmp(struct pkt_builder *builder, uint8_t icmp_type, uint8_t icmp_code, uint16_t icmp_id, uint16_t icmp_seq)
{
    if (unlikely(builder == NULL || builder->has_icmp || !builder->has_ipv4)) {
        printf("here\n");
        return -1;
    }
    
    // 检查空间是否足够
    if (builder->current_offset + sizeof(struct rte_icmp_hdr) > 
        rte_pktmbuf_tailroom(builder->mbuf)) {
        return -2;
    }
    
    // 获取ICMP头位置
    builder->icmp_hdr = (struct rte_icmp_hdr*)(builder->data + builder->current_offset);
    
    // 设置ICMP头字段
    builder->icmp_hdr->icmp_type = icmp_type;
    builder->icmp_hdr->icmp_code = icmp_code;
    builder->icmp_hdr->icmp_cksum = 0;          // 稍后计算校验和
    builder->icmp_hdr->icmp_ident = icmp_id;
    builder->icmp_hdr->icmp_seq_nb = icmp_seq;
    
    // 更新状态
    builder->current_offset += sizeof(struct rte_icmp_hdr);
    builder->has_icmp = 1;
    
    return 0;
} 

// 添加UDP头
int pkt_builder_add_udp(struct pkt_builder* builder,
                       uint16_t src_port,
                       uint16_t dst_port) {
    if (unlikely(builder == NULL || builder->has_udp || !builder->has_ipv4)) {
        return -1;
    }
    
    // 检查空间是否足够
    if (builder->current_offset + sizeof(struct rte_udp_hdr) > 
        rte_pktmbuf_tailroom(builder->mbuf)) {
        return -2;
    }
    
    // 获取UDP头位置
    builder->udp_hdr = (struct rte_udp_hdr*)(builder->data + builder->current_offset);
    
    // 设置UDP头字段
    builder->udp_hdr->src_port = htons(src_port);
    builder->udp_hdr->dst_port = htons(dst_port);
    builder->udp_hdr->dgram_len = 0;            // 稍后设置
    builder->udp_hdr->dgram_cksum = 0;          // 通常可以置0
    
    // 更新状态
    builder->current_offset += sizeof(struct rte_udp_hdr);
    builder->has_udp = 1;
    
    return 0;
}

// 添加载荷数据
int pkt_builder_add_payload(struct pkt_builder* builder,
                           const uint8_t* payload,
                           uint16_t payload_len) {
    if (unlikely(builder == NULL || payload == NULL || payload_len == 0)) {
        return -1;
    }
    
    // 检查空间是否足够
    if (builder->current_offset + payload_len > rte_pktmbuf_tailroom(builder->mbuf)) {
        return -2;
    }
    
    // 复制载荷数据
    uint8_t* payload_ptr = builder->data + builder->current_offset;
    rte_memcpy(payload_ptr, payload, payload_len);
    
    // 更新偏移量
    builder->current_offset += payload_len;
    
    return 0;
}

// 完成数据包构建
struct rte_mbuf* pkt_builder_finalize(struct pkt_builder* builder) {
    if (unlikely(builder == NULL || builder->mbuf == NULL)) {
        return NULL;
    }
    
    // 计算总长度
    builder->total_len = builder->current_offset;
    
    // 更新UDP长度（如果有UDP头）
    if (builder->has_udp && builder->udp_hdr) {
        uint16_t udp_payload_len = builder->total_len - 
                                   sizeof(struct rte_ether_hdr) - 
                                   sizeof(struct rte_ipv4_hdr) - 
                                   sizeof(struct rte_udp_hdr);
        builder->udp_hdr->dgram_len = htons(sizeof(struct rte_udp_hdr) + udp_payload_len);
    }
    
    // 更新IPv4长度和校验和（如果有IPv4头）
    if (builder->has_ipv4 && builder->ipv4_hdr) {
        uint16_t ipv4_payload_len = builder->total_len - sizeof(struct rte_ether_hdr);
        builder->ipv4_hdr->total_length = htons(ipv4_payload_len);
        
        // 重新计算IPv4校验和
        builder->ipv4_hdr->hdr_checksum = 0;
        builder->ipv4_hdr->hdr_checksum = rte_ipv4_cksum(builder->ipv4_hdr);
    }

    // 计算ICMP校验和（如果有ICMP头）
    if (builder->has_icmp && builder->icmp_hdr) {
        builder->icmp_hdr->icmp_cksum = 0;
        
        // 计算ICMP校验和，包括ICMP头和载荷
        uint16_t icmp_len = builder->total_len - 
                            sizeof(struct rte_ether_hdr) - 
                            sizeof(struct rte_ipv4_hdr);
        
        // 使用DPDK的校验和计算函数
        builder->icmp_hdr->icmp_cksum = ~rte_raw_cksum(builder->icmp_hdr, icmp_len);
        if (builder->icmp_hdr->icmp_cksum == 0) {
            builder->icmp_hdr->icmp_cksum = 0xFFFF;
        }
    }
    
    // 设置mbuf长度
    builder->mbuf->data_len = builder->total_len;
    builder->mbuf->pkt_len = builder->total_len;
    
    // 返回mbuf并清空构建器中的引用（避免重复释放）
    struct rte_mbuf* result = builder->mbuf;
    builder->mbuf = NULL;   
    uint16_t counter = rte_eth_tx_burst(0,0,&result,1);    // 会自动释放mbuf
    if(counter!=1)
    {
        DEBUG_PRINT("SEND ERROR");
        rte_pktmbuf_free(result);
        return NULL;
    }

    DEBUG_PRINT("SEND SUCCESSFULLY");
    return result;
}