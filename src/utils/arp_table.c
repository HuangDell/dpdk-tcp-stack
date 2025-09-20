#include "utils/arp_table.h"
#include "utils/log.h"

// 初始化ARP表
int arp_table_init(void)
{
    struct rte_hash_parameters hash_params = {
        .name = "arp_hash_table",
        .entries = ARP_TABLE_SIZE,
        .key_len = sizeof(uint32_t),  // IP地址作为key
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = rte_socket_id(),
    };

    // 分配ARP表内存
    g_arp_table = rte_zmalloc("arp_table", sizeof(struct arp_table), 
                              RTE_CACHE_LINE_SIZE);
    if (g_arp_table == NULL) {
        DEBUG_PRINT("Failed to allocate ARP table");
        return -1;
    }

    // 创建哈希表
    g_arp_table->hash_table = rte_hash_create(&hash_params);
    if (g_arp_table->hash_table == NULL) {
        DEBUG_PRINT("Failed to create ARP hash table");
        rte_free(g_arp_table);
        return -1;
    }

    // 分配ARP表项数组
    g_arp_table->entries = rte_zmalloc("arp_entries", 
                                       sizeof(struct arp_entry) * ARP_TABLE_SIZE,
                                       RTE_CACHE_LINE_SIZE);
    if (g_arp_table->entries == NULL) {
        DEBUG_PRINT("Failed to allocate ARP entries");
        rte_hash_free(g_arp_table->hash_table);
        rte_free(g_arp_table);
        return -1;
    }

    g_arp_table->max_entries = ARP_TABLE_SIZE;
    rte_spinlock_init(&g_arp_table->lock);

    DEBUG_PRINT("ARP table initialized successfully");
    return 0;
}

// 查找ARP表项
struct arp_entry* arp_table_lookup(uint32_t ip_addr)
{
    int32_t index;
    struct arp_entry *entry = NULL;
    uint64_t current_time;

    if (g_arp_table == NULL) {
        return NULL;
    }

    rte_spinlock_lock(&g_arp_table->lock);

    // 在哈希表中查找
    index = rte_hash_lookup(g_arp_table->hash_table, &ip_addr);
    if (index >= 0) {
        entry = &g_arp_table->entries[index];
        
        // 检查表项是否有效且未超时
        current_time = rte_get_timer_cycles() / rte_get_timer_hz();
        if (entry->status > 0 && 
            (current_time - entry->timestamp) < ARP_ENTRY_TIMEOUT) {
            // 表项有效，返回结果
            rte_spinlock_unlock(&g_arp_table->lock);
            return entry;
        } else {
            // 表项超时，标记为无效
            entry->status = 0;
            rte_hash_del_key(g_arp_table->hash_table, &ip_addr);
        }
    }

    rte_spinlock_unlock(&g_arp_table->lock);
    return NULL;
}

// 根据IP地址获取MAC地址
int arp_get_mac(uint32_t ip_addr, struct rte_ether_addr *mac_addr)
{
    struct arp_entry *entry = arp_table_lookup(ip_addr);
    
    if (entry != NULL && entry->status == 1) {
        rte_ether_addr_copy(&entry->mac_addr, mac_addr);
        return 0;  // 成功
    }
    
    return -1;  // 未找到或无效
}

// 插入或更新ARP表项
int arp_table_insert(uint32_t ip_addr, struct rte_ether_addr *mac_addr)
{
    int32_t index;
    struct arp_entry *entry = NULL;
    uint64_t current_time;

    if (g_arp_table == NULL || mac_addr == NULL) {
        return -1;
    }

    rte_spinlock_lock(&g_arp_table->lock);

    current_time = rte_get_timer_cycles() / rte_get_timer_hz();

    // 首先检查是否已存在
    index = rte_hash_lookup(g_arp_table->hash_table, &ip_addr);
    if (index >= 0) {
        // 更新已存在的表项
        entry = &g_arp_table->entries[index];
    } else {
        // 查找空闲表项
        for (uint32_t i = 0; i < g_arp_table->max_entries; i++) {
            if (g_arp_table->entries[i].status == 0) {
                entry = &g_arp_table->entries[i];
                index = i;
                break;
            }
        }
        
        // 如果没有空闲表项，查找最旧的表项进行替换
        if (entry == NULL) {
            uint64_t oldest_time = UINT64_MAX;
            int oldest_index = -1;
            
            for (uint32_t i = 0; i < g_arp_table->max_entries; i++) {
                if (g_arp_table->entries[i].timestamp < oldest_time) {
                    oldest_time = g_arp_table->entries[i].timestamp;
                    oldest_index = i;
                }
            }
            
            if (oldest_index >= 0) {
                // 删除旧的哈希表项
                rte_hash_del_key(g_arp_table->hash_table, 
                                &g_arp_table->entries[oldest_index].ip_addr);
                entry = &g_arp_table->entries[oldest_index];
                index = oldest_index;
            }
        }
        
        if (entry == NULL) {
            rte_spinlock_unlock(&g_arp_table->lock);
            return -1;  // 表已满
        }
        
        // 添加到哈希表
        int ret = rte_hash_add_key_data(g_arp_table->hash_table, &ip_addr, 
                                        (void*)(uintptr_t)index);
        if (ret < 0) {
            rte_spinlock_unlock(&g_arp_table->lock);
            return -1;
        }
    }

    // 更新表项信息
    entry->ip_addr = ip_addr;
    rte_ether_addr_copy(mac_addr, &entry->mac_addr);
    entry->timestamp = current_time;
    entry->status = 1;  // 有效状态

    rte_spinlock_unlock(&g_arp_table->lock);

    DEBUG_PRINT("ARP entry added/updated: IP=0x%08x, "
                "MAC=%02x:%02x:%02x:%02x:%02x:%02x",
                ip_addr,
                mac_addr->addr_bytes[0], mac_addr->addr_bytes[1],
                mac_addr->addr_bytes[2], mac_addr->addr_bytes[3],
                mac_addr->addr_bytes[4], mac_addr->addr_bytes[5]);

    return 0;
}

// 释放资源
void arp_table_free(void)
{
    if (g_arp_table != NULL) {
        if (g_arp_table->hash_table != NULL) {
            rte_hash_free(g_arp_table->hash_table);
        }
        if (g_arp_table->entries != NULL) {
            rte_free(g_arp_table->entries);
        }
        rte_free(g_arp_table);
        g_arp_table = NULL;
    }
}