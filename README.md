static struct dns_pending_entry *pending_lookup(struct dns_pkt_info *rinfo)
{
    uint8_t key[DNS_PENDING_KEY_LEN];
    struct dns_pending_entry *pe;
    int rc;

    build_pending_key_rev(key, rinfo);
    rc = rte_hash_lookup_data(pending.ht, key, (void **)&pe);
    if (rc < 0) {
        RTE_LOG(DEBUG, USER1,
            "PENDING MISS: id=0x%04x src_port=%u dst_port=%u\n",
            rte_be_to_cpu_16(((struct dns_hdr *)rinfo->dns_payload)->id),
            rinfo->src_port, rinfo->dst_port);
        return NULL;
    }
    return pe;
}
