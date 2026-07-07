Fix: Reconstruct the key using the same function used for the query. Since pe stores the query's fields, rebuild the query-side dns_pkt_info and call build_pending_key:
c
static void pending_remove(struct dns_pending_entry *pe)
{
    uint8_t key[DNS_PENDING_KEY_LEN];
    struct dns_pkt_info qinfo;

    memset(&qinfo, 0, sizeof(qinfo));
    qinfo.is_ipv6 = pe->is_ipv6;
    if (!pe->is_ipv6) {
        rte_memcpy(&qinfo.ip.v4.src, pe->ip_src, 4);
        rte_memcpy(&qinfo.ip.v4.dst, pe->ip_dst, 4);
    } else {
        rte_memcpy(qinfo.ip.v6.src, pe->ip_src, 16);
        rte_memcpy(qinfo.ip.v6.dst, pe->ip_dst, 16);
    }
    qinfo.src_port = rte_be_to_cpu_16(pe->src_port);
    qinfo.dst_port = rte_be_to_cpu_16(pe->dst_port);
    /* dns_payload is only needed for DNS ID below */
    struct dns_hdr hdr;
    hdr.id = pe->dns_id;
    qinfo.dns_payload = (uint8_t *)&hdr;  /* only id is read */

    build_pending_key(key, &qinfo);
    rte_hash_del_key(pending.ht, key);
    dns_list_remove(&pending.list, &pe->list_node);
    pending.count--;
    rte_mempool_put(pending.pool, pe);
}
Even better: store the raw 40-byte key inside struct dns_pending_entry when you add it, so pending_remove just does rte_hash_del_key(pending.ht, pe->key) with no reconstruction at all.
Diagnostic: Print the actual keys
Add this to dns_cache_module.c and run your collective test:
c
static void debug_key(const char *label, uint8_t *key)
{
    RTE_LOG(INFO, USER1,
        "%s: ip0=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x "
        "ip1=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x "
        "sport=%04x dport=%04x id=%04x v6=%u\n",
        label,
        key[0],key[1],key[2],key[3],key[4],key[5],key[6],key[7],
        key[8],key[9],key[10],key[11],key[12],key[13],key[14],key[15],
        key[16],key[17],key[18],key[19],key[20],key[21],key[22],key[23],
        key[24],key[25],key[26],key[27],key[28],key[29],key[30],key[31],
        *(uint16_t *)(key+32), *(uint16_t *)(key+34),
        *(uint16_t *)(key+36), key[38]);
}

/* In pending_add(), right before rte_hash_add_key_data: */
debug_key("PENDING_ADD", key);

/* In pending_lookup(), right before rte_hash_lookup_data: */
debug_key("PENDING_LOOKUP", key);
Run your test. If you see 3 PENDING_ADD lines and 3 PENDING_LOOKUP lines, compare them. The PENDING_LOOKUP key for response N must exactly match the PENDING_ADD key for query N. If they differ, you will see exactly which byte differs (IP, port, or DNS ID).
Most Probable Root Cause
Even though you believe src_port and dns_id are different, I suspect one of these is true in the actual mbufs:
The response's UDP destination port does not match the query's UDP source port.
You edited the query's src IP/dst IP but maybe not the response's dst port to match the query's src port. The PENDING_LOOKUP debug will show dport (response dst port) vs sport (query src port).
The DNS Transaction ID in the response does not match the query.
If you edited packets with a tool that recalculates UDP checksums, it might have accidentally corrupted the DNS ID field. The debug print will show id.
The IPv4/IPv6 flag is mismatched.
If the query is IPv4 but the response is somehow detected as IPv6 (or vice versa) due to a wrong EtherType or offset, the keys will never match. The debug print shows v6.
Summary of Fixes
Remove RTE_HASH_EXTRA_FLAGS_NO_FREE_ON_DEL from both hash creations.
Fix pending_remove to use the same key builder as pending_add (or store the raw key in the entry).
Add the debug prints above and run your collective test. Paste the output here and I will tell you exactly which field is mismatched.
If the debug prints show that the keys are identical and the lookup still fails, then the issue is either:
Multi-lcore concurrent access to rte_hash (adds and lookups happening on different lcores simultaneously without locks), or
dns_pending_sweep is being called too aggressively and removing entries before responses arrive.
But let's see the debug output first.
