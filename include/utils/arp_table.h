#ifndef ARP_TABLE_H
#define ARP_TABLE_H

#include <rte_common.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_malloc.h>
#include <rte_cycles.h>
#include <rte_ether.h>

#define ARP_TABLE_SIZE 1024
#define ARP_ENTRY_TIMEOUT 300  // 5分钟超时（秒）

// ARP表项结构
struct arp_entry {
    uint32_t ip_addr;           // IP地址（网络字节序）
    struct rte_ether_addr mac_addr;  // MAC地址
    uint64_t timestamp;         // 时间戳，用于超时管理
    uint8_t status;             // 状态：0=无效，1=有效，2=等待回复
} __rte_cache_aligned;

// ARP表结构
struct arp_table {
    struct rte_hash *hash_table;     // 哈希表用于快速查找
    struct arp_entry *entries;       // ARP表项数组
    uint32_t max_entries;            // 最大表项数
    rte_spinlock_t lock;             // 自旋锁保证线程安全
};

// 全局ARP表
static struct arp_table *g_arp_table = NULL;

void arp_table_free(void);
int arp_table_insert(uint32_t ip_addr, struct rte_ether_addr *mac_addr);
int arp_get_mac(uint32_t ip_addr, struct rte_ether_addr *mac_addr);
struct arp_entry* arp_table_lookup(uint32_t ip_addr);
int arp_table_init(void);
#endif