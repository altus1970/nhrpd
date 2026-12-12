/* ###### part 1 (hardened) ##### */
#include <sys/cdefs.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <net/if.h>
#include <net/if_tun.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__OpenBSD__) || defined(__FreeBSD__)
#define TUN_HAS_AF_HDR 1
#else
#define TUN_HAS_AF_HDR 0
#endif

#ifndef __packed
#define __packed __attribute__((__packed__))
#endif

extern char **environ;

/* =========================================================================
 * 1. RFC 2332 NHRP & GRE WIRE DEFINITIONS (CISCO DMVPN COMPATIBLE)
 * ========================================================================= */
#define ETHERTYPE_IPV4          0x0800
#define ETHERTYPE_NHRP          0x2001
#define ETHERTYPE_MPLS_UC       0x8847
#define MPLS_BOS_MASK_NET       0x00000100U
#define NHRP_AFN_IP             1
#define NHRP_VERSION_1          1

#define NHRP_PKT_RESOLUTION_REQ 1
#define NHRP_PKT_RESOLUTION_REP 2
#define NHRP_PKT_REGISTER_REQ   3
#define NHRP_PKT_REGISTER_REP   4
#define NHRP_PKT_PURGE_REQ      5
#define NHRP_PKT_PURGE_REP      6
#define NHRP_PKT_ERR_IND        7

/* CIE flags (RFC 2332 Section 5.2) */
#define NHRP_CIE_FLAG_U         0x80    /* Uniqueness */
#define NHRP_CIE_FLAG_N         0x40    /* Non-caching */

/* Timers & sizing defaults (tune/document when enabling IPsec over public WAN) */
#define NHRP_DEFAULT_HOLD_SEC   90
#define PEER_TTL_SEC            90
#define HOLD_TTL_SEC            5
#define MAX_GRE_FRAME_BYTES     2048
#define DEFAULT_PUBLIC_TUN_MTU  1380    /* Leaves headroom for GRE + ESP + NAT-T */

struct gre_hdr {
    uint16_t flags_ver;     /* 0x0000 for basic GRE without key/seq/csum */
    uint16_t protocol;      /* htons(0x0800) or htons(0x2001) */
} __packed;

struct nhrp_fixed_hdr {
    uint16_t afn;
    uint16_t pro_type;
    uint8_t  pro_snap[5];
    uint8_t  hop_count;
    uint16_t pktsz;
    uint16_t checksum;
    uint16_t ext_offset;
    uint8_t  version;
    uint8_t  type;
    uint8_t  src_nbma_tl;
    uint8_t  src_nbma_subl;
} __packed;

struct nhrp_mand_ipv4 {
    uint8_t  src_proto_len;
    uint8_t  dst_proto_len;
    uint16_t flags;
    uint32_t request_id;
    uint32_t src_nbma;
    uint32_t src_proto;
    uint32_t dst_proto;
} __packed;

/* IPv4 Client Information Entry (CIE) for Cisco/RFC 2332 compatibility */
struct nhrp_cie_ipv4 {
    uint8_t  code;          /* 0 = OK / non-zero error code in replies */
    uint8_t  prefix_len;    /* Overlay prefix length (e.g., 24 or 32) */
    uint16_t unused;
    uint16_t mtu;           /* Tunnel MTU */
    uint16_t holding_time;  /* Seconds */
    uint32_t nbma_addr;     /* Peer NBMA IPv4 address */
    uint32_t nbma_subaddr;
    uint32_t proto_addr;    /* Peer overlay/tunnel IPv4 address */
    uint8_t  pref;          /* Preference */
    uint8_t  flags;         /* NHRP_CIE_FLAG_* */
    uint16_t addr_len;      /* Optional/reserved in RFC 2332 IPv4 CIE */
} __packed;

/* Forward declarations */
static void send_gre_ipv4(int gre_sock, struct in_addr dst_nbma,
    const void *ip_pkt, size_t ip_len);
static void hold_flush(int gre_sock, struct in_addr dst_ip,
    struct in_addr nbma_ip);

static const char *
fmt_ipv4(struct in_addr addr, char *buf, size_t buflen)
{
    if (buf == NULL || buflen == 0)
        return "";
    if (inet_ntop(AF_INET, &addr, buf, buflen) == NULL) {
        snprintf(buf, buflen, "<invalid>");
    }
    return buf;
}

/* =========================================================================
 * 2. IN-MEMORY NHRP PEER CACHE (Tunnel IP -> Outer NBMA IP)
 * ========================================================================= */
#define MAX_PEERS 64

struct nhrp_peer {
    int            active;
    struct in_addr tun_ip;      /* Inner overlay IP (e.g. 10.255.255.2) */
    struct in_addr nbma_ip;     /* Outer NBMA IP (or NAT-translated peer IP) */
    uint8_t        prefix_len;
    uint16_t       mtu;
    time_t         last_seen;
    time_t         expires_at;
};

static struct nhrp_peer peer_cache[MAX_PEERS];

#define MAX_HOLD 16
struct hold_entry {
    int            active;
    time_t         queued_at;
    struct in_addr dst_ip;
    size_t         len;
    uint8_t        pkt[MAX_GRE_FRAME_BYTES];
};
static struct hold_entry hold_queue[MAX_HOLD];

static int
peer_is_expired(const struct nhrp_peer *p, time_t now)
{
    if (!p->active)
        return 1;
    if (p->expires_at > 0 && now >= p->expires_at)
        return 1;
    if ((now - p->last_seen) > PEER_TTL_SEC)
        return 1;
    return 0;
}

static void
hold_enqueue(struct in_addr dst_ip, const void *pkt, size_t len)
{
    if (pkt == NULL || len == 0 || len > sizeof(hold_queue[0].pkt))
        return;

    time_t now = time(NULL);
    int slot = -1;

    for (int i = 0; i < MAX_HOLD; i++) {
        if (hold_queue[i].active && (now - hold_queue[i].queued_at > HOLD_TTL_SEC)) {
            hold_queue[i].active = 0;
        }
        if (!hold_queue[i].active && slot < 0) {
            slot = i;
        }
    }

    if (slot >= 0) {
        hold_queue[slot].active    = 1;
        hold_queue[slot].queued_at = now;
        hold_queue[slot].dst_ip    = dst_ip;
        hold_queue[slot].len       = len;
        memcpy(hold_queue[slot].pkt, pkt, len);
    }
}

static void
hold_flush(int gre_sock, struct in_addr dst_ip, struct in_addr nbma_ip)
{
    time_t now = time(NULL);
    char d_str[INET_ADDRSTRLEN];
    fmt_ipv4(dst_ip, d_str, sizeof(d_str));

    for (int i = 0; i < MAX_HOLD; i++) {
        if (!hold_queue[i].active)
            continue;
        if (now - hold_queue[i].queued_at > HOLD_TTL_SEC) {
            hold_queue[i].active = 0;
            continue;
        }
        if (hold_queue[i].dst_ip.s_addr == dst_ip.s_addr) {
            send_gre_ipv4(gre_sock, nbma_ip,
                hold_queue[i].pkt, hold_queue[i].len);
            hold_queue[i].active = 0;
            printf("[QUEUE] Flushed held packet for %s\n", d_str);
        }
    }
}

static struct nhrp_peer *
cache_lookup(struct in_addr tun_ip)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peer_cache[i].active)
            continue;
        if (peer_is_expired(&peer_cache[i], now)) {
            peer_cache[i].active = 0;
            continue;
        }
        if (peer_cache[i].tun_ip.s_addr == tun_ip.s_addr) {
            return &peer_cache[i];
        }
    }
    return NULL;
}

static void
cache_remove(struct in_addr tun_ip)
{
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peer_cache[i].active && peer_cache[i].tun_ip.s_addr == tun_ip.s_addr) {
            peer_cache[i].active = 0;
        }
    }
}

static void
cache_update(struct in_addr tun_ip, struct in_addr nbma_ip,
    uint8_t prefix_len, uint16_t mtu, uint16_t hold_sec)
{
    time_t now = time(NULL);
    uint16_t effective_hold = (hold_sec > 0) ? hold_sec : NHRP_DEFAULT_HOLD_SEC;

    struct nhrp_peer *p = cache_lookup(tun_ip);
    if (!p) {
        for (int i = 0; i < MAX_PEERS; i++) {
            if (!peer_cache[i].active || peer_is_expired(&peer_cache[i], now)) {
                p = &peer_cache[i];
                memset(p, 0, sizeof(*p));
                p->active = 1;
                break;
            }
        }
    }
    if (!p) {
        fprintf(stderr, "[CACHE] Table full!\n");
        return;
    }

    int changed = (p->nbma_ip.s_addr != nbma_ip.s_addr) ||
        (p->tun_ip.s_addr != tun_ip.s_addr);

    p->tun_ip     = tun_ip;
    p->nbma_ip    = nbma_ip;
    p->prefix_len = prefix_len;
    p->mtu        = mtu;
    p->last_seen  = now;
    p->expires_at = now + (time_t)effective_hold;

    if (changed) {
        char t_str[INET_ADDRSTRLEN], n_str[INET_ADDRSTRLEN];
        fmt_ipv4(tun_ip, t_str, sizeof(t_str));
        fmt_ipv4(nbma_ip, n_str, sizeof(n_str));
        printf("[CACHE] Mapped Tunnel %s -> NBMA %s (hold=%us)\n",
            t_str, n_str, (unsigned)effective_hold);
    }
}
/* ###### part 2 (hardened + MPLS GRE support) ##### */
/* =========================================================================
 * 3. CHECKSUM & NHRP PACKET TRANSMISSION HELPERS
 * ========================================================================= */
static uint16_t
in_cksum(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t sum = 0;

    while (len > 1) {
        uint16_t word;
        memcpy(&word, p, sizeof(word));
        sum += word;
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        uint16_t odd = 0;
        *(uint8_t *)&odd = *p;
        sum += odd;
    }
    sum = (sum >> 16) + (sum & 0xffffU);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

static void
send_nhrp_ctrl_cie(int gre_sock, struct in_addr dst_nbma, uint8_t pkt_type,
    uint32_t req_id, struct in_addr src_nbma,
    struct in_addr src_proto, struct in_addr dst_proto,
    uint8_t cie_prefix_len, uint16_t cie_mtu, uint16_t hold_sec,
    uint8_t cie_flags)
{
    struct {
        struct gre_hdr        gre;
        struct nhrp_fixed_hdr hdr;
        struct nhrp_mand_ipv4 mand;
        struct nhrp_cie_ipv4  cie;
    } __packed pkt;

    memset(&pkt, 0, sizeof(pkt));

    size_t nhrp_body_len = sizeof(pkt.hdr) + sizeof(pkt.mand) + sizeof(pkt.cie);
    if (nhrp_body_len > UINT16_MAX)
        return;

    pkt.gre.flags_ver = 0;
    pkt.gre.protocol  = htons(ETHERTYPE_NHRP);

    pkt.hdr.afn           = htons(NHRP_AFN_IP);
    pkt.hdr.pro_type      = htons(ETHERTYPE_IPV4);
    pkt.hdr.hop_count     = 255;
    pkt.hdr.pktsz         = htons((uint16_t)nhrp_body_len);
    pkt.hdr.checksum      = 0;
    pkt.hdr.ext_offset    = 0;
    pkt.hdr.version       = NHRP_VERSION_1;
    pkt.hdr.type          = pkt_type;
    pkt.hdr.src_nbma_tl   = 4;
    pkt.hdr.src_nbma_subl = 0;

    pkt.mand.src_proto_len = 4;
    pkt.mand.dst_proto_len = 4;
    pkt.mand.flags         = htons(0x8000);
    pkt.mand.request_id    = htonl(req_id);
    pkt.mand.src_nbma      = src_nbma.s_addr;
    pkt.mand.src_proto     = src_proto.s_addr;
    pkt.mand.dst_proto     = dst_proto.s_addr;

    pkt.cie.code         = 0;
    pkt.cie.prefix_len   = cie_prefix_len;
    pkt.cie.unused       = 0;
    pkt.cie.mtu          = htons(cie_mtu);
    pkt.cie.holding_time = htons(hold_sec);
    pkt.cie.nbma_addr    = src_nbma.s_addr;
    pkt.cie.nbma_subaddr = 0;
    pkt.cie.proto_addr   = src_proto.s_addr;
    pkt.cie.pref         = 0;
    pkt.cie.flags        = cie_flags;
    pkt.cie.addr_len     = 0;

    pkt.hdr.checksum = in_cksum(&pkt.hdr, nhrp_body_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, &pkt, sizeof(pkt), 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(NHRP)");
    }
}

static void
send_nhrp_ctrl(int gre_sock, struct in_addr dst_nbma, uint8_t pkt_type,
    uint32_t req_id, struct in_addr src_nbma,
    struct in_addr src_proto, struct in_addr dst_proto)
{
    send_nhrp_ctrl_cie(gre_sock, dst_nbma, pkt_type, req_id,
        src_nbma, src_proto, dst_proto,
        32, DEFAULT_PUBLIC_TUN_MTU, NHRP_DEFAULT_HOLD_SEC, NHRP_CIE_FLAG_U);
}

/* Encapsulate a raw IPv4 packet inside GRE and transmit to peer's NBMA IP */
static void
send_gre_ipv4(int gre_sock, struct in_addr dst_nbma,
    const void *ip_pkt, size_t ip_len)
{
    if (ip_pkt == NULL || ip_len == 0)
        return;
    if (ip_len > MAX_GRE_FRAME_BYTES - sizeof(struct gre_hdr))
        return;

    uint8_t frame[MAX_GRE_FRAME_BYTES];
    struct gre_hdr *gre = (struct gre_hdr *)frame;
    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_IPV4);
    memcpy(frame + sizeof(struct gre_hdr), ip_pkt, ip_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + ip_len, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(GRE-IPv4)");
    }
}

/* Validate MPLS label stack has at least one 4-byte entry and a Bottom-of-Stack bit */
static int
mpls_stack_valid(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < 4)
        return 0;

    /* Cap label walk to a reasonable depth (e.g., 8 labels = 32 bytes) */
    size_t max_walk = (len < 32) ? len : 32;
    for (size_t off = 0; off + 4 <= max_walk; off += 4) {
        uint32_t lse_net;
        memcpy(&lse_net, buf + off, sizeof(lse_net));
        if ((ntohl(lse_net) & MPLS_BOS_MASK_NET) != 0) {
            return 1;
        }
    }
    return 0;
}

/* Encapsulate an MPLS label stack + payload inside GRE (0x8847) */
static void
send_gre_mpls(int gre_sock, struct in_addr dst_nbma,
    const void *mpls_pkt, size_t mpls_len)
{
    if (mpls_pkt == NULL || mpls_len < 4)
        return;
    if (mpls_len > MAX_GRE_FRAME_BYTES - sizeof(struct gre_hdr))
        return;
    if (!mpls_stack_valid((const uint8_t *)mpls_pkt, mpls_len))
        return;

    uint8_t frame[MAX_GRE_FRAME_BYTES];
    struct gre_hdr *gre = (struct gre_hdr *)frame;
    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_MPLS_UC);
    memcpy(frame + sizeof(struct gre_hdr), mpls_pkt, mpls_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + mpls_len, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(GRE-MPLS)");
    }
}

/* Replicate multicast packets (e.g. OSPF 224.0.0.5) to known peers */
static void
send_gre_multicast(int gre_sock, const void *ip_pkt, size_t ip_len)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peer_cache[i].active)
            continue;
        if (peer_is_expired(&peer_cache[i], now)) {
            peer_cache[i].active = 0;
            continue;
        }
        send_gre_ipv4(gre_sock, peer_cache[i].nbma_ip, ip_pkt, ip_len);
    }
}

/* =========================================================================
 * 4. PROCESS INCOMING NHRP CONTROL FRAMES (CISCO & RFC 2332 COMPATIBLE)
 * ========================================================================= */
static int
same_overlay_subnet(struct in_addr a, struct in_addr b, struct in_addr mask)
{
    return (a.s_addr & mask.s_addr) == (b.s_addr & mask.s_addr);
}

static void
handle_nhrp_ctrl(int gre_sock, int is_hub, int strict_nbma_match,
    struct in_addr my_nbma, struct in_addr my_tun,
    struct in_addr tun_mask, uint8_t my_prefix_len,
    uint16_t my_mtu, struct in_addr hub_nbma,
    struct in_addr outer_src, const uint8_t *nhrp_raw, size_t nhrp_len)
{
    const size_t base_len = sizeof(struct nhrp_fixed_hdr) + sizeof(struct nhrp_mand_ipv4);
    if (nhrp_raw == NULL || nhrp_len < base_len)
        return;

    const struct nhrp_fixed_hdr *hdr = (const struct nhrp_fixed_hdr *)nhrp_raw;
    const struct nhrp_mand_ipv4 *mand =
        (const struct nhrp_mand_ipv4 *)(nhrp_raw + sizeof(struct nhrp_fixed_hdr));

    uint16_t pktsz = ntohs(hdr->pktsz);
    char o_str[INET_ADDRSTRLEN];
    fmt_ipv4(outer_src, o_str, sizeof(o_str));

    /* 1. Verify RFC 2332 header constants and packet bounds */
    if (ntohs(hdr->afn) != NHRP_AFN_IP ||
        ntohs(hdr->pro_type) != ETHERTYPE_IPV4 ||
        hdr->version != NHRP_VERSION_1 ||
        hdr->src_nbma_tl != 4 ||
        mand->src_proto_len != 4 ||
        mand->dst_proto_len != 4 ||
        pktsz < base_len ||
        (size_t)pktsz > nhrp_len) {
        fprintf(stderr, "[SEC] Dropped malformed NHRP header from %s\n", o_str);
        return;
    }

    /* 2. Verify NHRP checksum across full pktsz */
    if (in_cksum(nhrp_raw, pktsz) != 0) {
        fprintf(stderr, "[SEC] Dropped bad NHRP checksum from %s\n", o_str);
        return;
    }

    struct in_addr src_nbma  = { .s_addr = mand->src_nbma };
    struct in_addr src_proto = { .s_addr = mand->src_proto };
    struct in_addr dst_proto = { .s_addr = mand->dst_proto };
    uint32_t req_id          = ntohl(mand->request_id);

    /* Optional first IPv4 CIE if trailing bytes are present before extensions */
    uint8_t  cie_prefix = 32;
    uint16_t cie_mtu    = my_mtu;
    uint16_t cie_hold   = NHRP_DEFAULT_HOLD_SEC;

    uint16_t ext_off = ntohs(hdr->ext_offset);
    size_t cie_region_end = (ext_off > base_len && ext_off <= pktsz)
        ? (size_t)ext_off
        : (size_t)pktsz;

    if (cie_region_end >= base_len + sizeof(struct nhrp_cie_ipv4)) {
        const struct nhrp_cie_ipv4 *cie =
            (const struct nhrp_cie_ipv4 *)(nhrp_raw + base_len);
        if (cie->prefix_len <= 32)
            cie_prefix = cie->prefix_len;
        if (ntohs(cie->mtu) >= 68 && ntohs(cie->mtu) <= 9000)
            cie_mtu = ntohs(cie->mtu);
        cie_hold = ntohs(cie->holding_time);
    }

    /* Reject unspecified or multicast NBMA/tunnel addresses */
    if (src_nbma.s_addr == INADDR_ANY || IN_MULTICAST(ntohl(src_nbma.s_addr)) ||
        src_proto.s_addr == INADDR_ANY || IN_MULTICAST(ntohl(src_proto.s_addr))) {
        return;
    }

    /* Ignore NHRP frames belonging to another overlay subnet/interface */
    if (!same_overlay_subnet(src_proto, my_tun, tun_mask)) {
        return;
    }

    char s_tun[INET_ADDRSTRLEN], s_nbma[INET_ADDRSTRLEN], d_tun[INET_ADDRSTRLEN];
    fmt_ipv4(src_proto, s_tun, sizeof(s_tun));
    fmt_ipv4(src_nbma, s_nbma, sizeof(s_nbma));
    fmt_ipv4(dst_proto, d_tun, sizeof(d_tun));

    switch (hdr->type) {
    case NHRP_PKT_REGISTER_REQ:
        if (!is_hub) {
            fprintf(stderr, "[SEC] Rejected REGISTER_REQ on spoke from %s\n", o_str);
            return;
        }
        if (strict_nbma_match && outer_src.s_addr != src_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected REGISTER_REQ NBMA mismatch from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv REGISTER_REQ from %s (NBMA %s)\n", s_tun, s_nbma);
        cache_update(src_proto, src_nbma, cie_prefix, cie_mtu, cie_hold);
        send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_REGISTER_REP,
            req_id, my_nbma, my_tun, src_proto,
            my_prefix_len, my_mtu, cie_hold, NHRP_CIE_FLAG_U);
        break;

    case NHRP_PKT_REGISTER_REP:
        if (is_hub || outer_src.s_addr != hub_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected REGISTER_REP from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv REGISTER_REP from Hub %s (NBMA %s)\n", s_tun, s_nbma);
        cache_update(src_proto, src_nbma, cie_prefix, cie_mtu, cie_hold);
        hold_flush(gre_sock, src_proto, src_nbma);
        break;

    case NHRP_PKT_RESOLUTION_REQ:
        if (strict_nbma_match && outer_src.s_addr != src_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected RESOLUTION_REQ NBMA mismatch from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv RESOLUTION_REQ from %s asking for %s\n", s_tun, d_tun);
        cache_update(src_proto, src_nbma, cie_prefix, cie_mtu, cie_hold);

        if (dst_proto.s_addr == my_tun.s_addr) {
            send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_RESOLUTION_REP,
                req_id, my_nbma, my_tun, src_proto,
                my_prefix_len, my_mtu, NHRP_DEFAULT_HOLD_SEC, NHRP_CIE_FLAG_U);
        } else if (is_hub) {
            struct nhrp_peer *target = cache_lookup(dst_proto);
            if (target) {
                char t_nbma[INET_ADDRSTRLEN];
                fmt_ipv4(target->nbma_ip, t_nbma, sizeof(t_nbma));
                printf("[HUB] Answering %s: %s is at NBMA %s\n", s_tun, d_tun, t_nbma);
                send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_RESOLUTION_REP,
                    req_id, target->nbma_ip, target->tun_ip, src_proto,
                    target->prefix_len, target->mtu, NHRP_DEFAULT_HOLD_SEC,
                    NHRP_CIE_FLAG_U);
            } else {
                printf("[HUB] Target %s not registered yet\n", d_tun);
            }
        }
        break;

    case NHRP_PKT_RESOLUTION_REP:
        if (is_hub || outer_src.s_addr != hub_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected untrusted RESOLUTION_REP from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv RESOLUTION_REP: %s is at NBMA %s!\n", s_tun, s_nbma);
        cache_update(src_proto, src_nbma, cie_prefix, cie_mtu, cie_hold);
        hold_flush(gre_sock, src_proto, src_nbma);
        break;

    default:
        printf("[NHRP] Unknown packet type %u\n", hdr->type);
        break;
    }
}
/* ###### PART 3 OF 7: LPM CACHE & CISCO TYPE 9 AUTH EXTENSION ##### */
#define NHRP_EXT_FLAG_COMPULSORY 0x8000
#define NHRP_EXT_END             0x0000
#define NHRP_EXT_AUTHENTICATION  0x0009  /* Cisco NHRP Authentication TLV */
#define NHRP_AUTH_TYPE_CLEARTEXT 0x00000001U
#define NHRP_AUTH_MAX_SECRET     8

struct nhrp_ext_hdr {
    uint16_t type;
    uint16_t len;
} __packed;

struct nhrp_ext_auth {
    uint16_t type;       /* htons(NHRP_EXT_FLAG_COMPULSORY | NHRP_EXT_AUTHENTICATION) */
    uint16_t len;        /* htons(12) -> 4-byte auth_type + 8-byte secret */
    uint32_t auth_type;  /* htonl(NHRP_AUTH_TYPE_CLEARTEXT) */
    char     secret[NHRP_AUTH_MAX_SECRET];
} __packed;

static struct nhrp_peer *
cache_lookup_lpm(struct in_addr dst_ip)
{
    time_t now = time(NULL);
    struct nhrp_peer *best = NULL;
    int best_prefix = -1;

    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peer_cache[i].active)
            continue;
        if (peer_is_expired(&peer_cache[i], now)) {
            peer_cache[i].active = 0;
            continue;
        }
        uint8_t plen = peer_cache[i].is_shortcut ? peer_cache[i].prefix_len : 32;
        if (ip_in_cidr(dst_ip, peer_cache[i].tun_ip, plen)) {
            if ((int)plen > best_prefix) {
                best_prefix = (int)plen;
                best = &peer_cache[i];
            }
        }
    }
    return best;
}

static void
cache_update(struct in_addr proto_net, struct in_addr nbma_ip,
    uint8_t prefix_len, int is_shortcut, uint16_t mtu, uint16_t hold_sec)
{
    time_t now = time(NULL);
    uint16_t effective_hold = (hold_sec > 0) ? hold_sec : NHRP_DEFAULT_HOLD_SEC;
    if (prefix_len > 32)
        prefix_len = 32;
    if (is_shortcut)
        proto_net.s_addr &= prefix_to_mask_net(prefix_len);

    struct nhrp_peer *p = NULL;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peer_cache[i].active)
            continue;
        if (peer_is_expired(&peer_cache[i], now)) {
            peer_cache[i].active = 0;
            continue;
        }
        if (peer_cache[i].is_shortcut == is_shortcut &&
            peer_cache[i].tun_ip.s_addr == proto_net.s_addr &&
            peer_cache[i].prefix_len == prefix_len) {
            p = &peer_cache[i];
            break;
        }
    }

    if (!p) {
        for (int i = 0; i < MAX_PEERS; i++) {
            if (!peer_cache[i].active || peer_is_expired(&peer_cache[i], now)) {
                p = &peer_cache[i];
                memset(p, 0, sizeof(*p));
                p->active = 1;
                break;
            }
        }
    }
    if (!p) {
        fprintf(stderr, "[CACHE] Table full!\n");
        return;
    }

    int changed = (p->nbma_ip.s_addr != nbma_ip.s_addr) ||
        (p->tun_ip.s_addr != proto_net.s_addr) ||
        (p->prefix_len != prefix_len);

    p->is_shortcut = is_shortcut;
    p->tun_ip      = proto_net;
    p->nbma_ip     = nbma_ip;
    p->prefix_len  = prefix_len;
    p->mtu         = mtu;
    p->last_seen   = now;
    p->expires_at  = now + (time_t)effective_hold;

    if (changed) {
        char t_str[INET_ADDRSTRLEN], n_str[INET_ADDRSTRLEN];
        fmt_ipv4(proto_net, t_str, sizeof(t_str));
        fmt_ipv4(nbma_ip, n_str, sizeof(n_str));
        printf("[CACHE] %s %s/%u -> NBMA %s (hold=%us)\n",
            is_shortcut ? "Shortcut" : "Endpoint",
            t_str, (unsigned)prefix_len, n_str, (unsigned)effective_hold);
    }
}
/* ###### PART 4 OF 7: CISCO AUTH TLV HELPERS & NHRP SENDERS ##### */
static int
nhrp_auth_verify(const uint8_t *nhrp_raw, size_t pktsz, uint16_t ext_off,
    const char *expected_secret)
{
    if (expected_secret == NULL || expected_secret[0] == '\0')
        return 1; /* Auth not required locally */
    if (ext_off < sizeof(struct nhrp_fixed_hdr) + sizeof(struct nhrp_mand_ipv4) ||
        (size_t)ext_off >= pktsz)
        return 0;

    char want[NHRP_AUTH_MAX_SECRET];
    memset(want, 0, sizeof(want));
    memcpy(want, expected_secret, strnlen(expected_secret, NHRP_AUTH_MAX_SECRET));

    size_t off = (size_t)ext_off;
    while (off + sizeof(struct nhrp_ext_hdr) <= pktsz) {
        struct nhrp_ext_hdr eh;
        memcpy(&eh, nhrp_raw + off, sizeof(eh));
        uint16_t etype = ntohs(eh.type) & 0x3FFF;
        uint16_t elen  = ntohs(eh.len);
        off += sizeof(struct nhrp_ext_hdr);

        if (etype == NHRP_EXT_END)
            break;
        if (elen > pktsz - off)
            return 0;

        if (etype == NHRP_EXT_AUTHENTICATION && elen >= 4) {
            uint32_t atype_net;
            memcpy(&atype_net, nhrp_raw + off, sizeof(atype_net));
            if (ntohl(atype_net) == NHRP_AUTH_TYPE_CLEARTEXT) {
                char got[NHRP_AUTH_MAX_SECRET];
                memset(got, 0, sizeof(got));
                size_t slen = elen - 4;
                if (slen > NHRP_AUTH_MAX_SECRET)
                    slen = NHRP_AUTH_MAX_SECRET;
                memcpy(got, nhrp_raw + off + 4, slen);
                if (memcmp(got, want, NHRP_AUTH_MAX_SECRET) == 0)
                    return 1;
            }
            return 0;
        }
        off += elen;
    }
    return 0;
}

static uint16_t
in_cksum(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t sum = 0;

    while (len > 1) {
        uint16_t word;
        memcpy(&word, p, sizeof(word));
        sum += word;
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        uint16_t odd = 0;
        *(uint8_t *)&odd = *p;
        sum += odd;
    }
    sum = (sum >> 16) + (sum & 0xffffU);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

static void
send_nhrp_ctrl_cie(int gre_sock, struct in_addr dst_nbma, uint8_t pkt_type,
    uint32_t req_id, struct in_addr src_nbma,
    struct in_addr src_proto, struct in_addr dst_proto,
    struct in_addr cie_nbma, struct in_addr cie_proto,
    uint8_t cie_prefix_len, uint16_t cie_mtu, uint16_t hold_sec,
    uint8_t cie_flags, const char *auth_secret)
{
    uint8_t frame[512];
    memset(frame, 0, sizeof(frame));

    struct gre_hdr *gre = (struct gre_hdr *)frame;
    struct nhrp_fixed_hdr *hdr =
        (struct nhrp_fixed_hdr *)(frame + sizeof(struct gre_hdr));
    struct nhrp_mand_ipv4 *mand =
        (struct nhrp_mand_ipv4 *)((uint8_t *)hdr + sizeof(struct nhrp_fixed_hdr));
    struct nhrp_cie_ipv4 *cie =
        (struct nhrp_cie_ipv4 *)((uint8_t *)mand + sizeof(struct nhrp_mand_ipv4));

    size_t body_len = sizeof(*hdr) + sizeof(*mand) + sizeof(*cie);
    uint16_t ext_off = 0;

    if (auth_secret != NULL && auth_secret[0] != '\0') {
        ext_off = (uint16_t)body_len;
        struct nhrp_ext_auth *auth =
            (struct nhrp_ext_auth *)((uint8_t *)hdr + body_len);
        auth->type      = htons(NHRP_EXT_FLAG_COMPULSORY | NHRP_EXT_AUTHENTICATION);
        auth->len       = htons(4 + NHRP_AUTH_MAX_SECRET);
        auth->auth_type = htonl(NHRP_AUTH_TYPE_CLEARTEXT);
        memcpy(auth->secret, auth_secret, strnlen(auth_secret, NHRP_AUTH_MAX_SECRET));
        body_len += sizeof(*auth);

        struct nhrp_ext_hdr *end_ext =
            (struct nhrp_ext_hdr *)((uint8_t *)hdr + body_len);
        end_ext->type = htons(NHRP_EXT_FLAG_COMPULSORY | NHRP_EXT_END);
        end_ext->len  = 0;
        body_len += sizeof(*end_ext);
    }

    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_NHRP);

    hdr->afn           = htons(NHRP_AFN_IP);
    hdr->pro_type      = htons(ETHERTYPE_IPV4);
    hdr->hop_count     = 255;
    hdr->pktsz         = htons((uint16_t)body_len);
    hdr->ext_offset    = htons(ext_off);
    hdr->version       = NHRP_VERSION_1;
    hdr->type          = pkt_type;
    hdr->src_nbma_tl   = 4;
    hdr->src_nbma_subl = 0;

    mand->src_proto_len = 4;
    mand->dst_proto_len = 4;
    mand->flags         = htons(0x8000);
    mand->request_id    = htonl(req_id);
    mand->src_nbma      = src_nbma.s_addr;
    mand->src_proto     = src_proto.s_addr;
    mand->dst_proto     = dst_proto.s_addr;

    cie->code         = 0;
    cie->prefix_len   = cie_prefix_len;
    cie->mtu          = htons(cie_mtu);
    cie->holding_time = htons(hold_sec);
    cie->nbma_addr    = cie_nbma.s_addr;
    cie->proto_addr   = cie_proto.s_addr;
    cie->flags        = cie_flags;

    hdr->checksum = in_cksum(hdr, body_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + body_len, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(NHRP)");
    }
}
/* ###### PART 5 OF 7: TRAFFIC INDICATION & GRE/MPLS SENDERS ##### */
static void
send_nhrp_ctrl(int gre_sock, struct in_addr dst_nbma, uint8_t pkt_type,
    uint32_t req_id, struct in_addr src_nbma,
    struct in_addr src_proto, struct in_addr dst_proto,
    uint8_t cie_prefix_len, const char *auth_secret)
{
    send_nhrp_ctrl_cie(gre_sock, dst_nbma, pkt_type, req_id,
        src_nbma, src_proto, dst_proto,
        src_nbma, src_proto, cie_prefix_len,
        DEFAULT_PUBLIC_TUN_MTU, NHRP_DEFAULT_HOLD_SEC,
        NHRP_CIE_FLAG_U, auth_secret);
}

static void
send_nhrp_traffic_ind(int gre_sock, struct in_addr spoke_nbma,
    uint32_t req_id, struct in_addr hub_nbma, struct in_addr hub_tun,
    struct in_addr orig_src_tun, const uint8_t *orig_ip_pkt, size_t orig_ip_len,
    const char *auth_secret)
{
    uint8_t frame[MAX_GRE_FRAME_BYTES];
    size_t base_off = sizeof(struct gre_hdr) + sizeof(struct nhrp_fixed_hdr) +
        sizeof(struct nhrp_mand_ipv4);

    size_t copy_len = (orig_ip_len > 64) ? 64 : orig_ip_len;
    if (copy_len < sizeof(struct ip) || base_off + copy_len + 32 > sizeof(frame))
        return;

    memset(frame, 0, base_off + copy_len + 32);
    struct gre_hdr *gre = (struct gre_hdr *)frame;
    struct nhrp_fixed_hdr *hdr =
        (struct nhrp_fixed_hdr *)(frame + sizeof(struct gre_hdr));
    struct nhrp_mand_ipv4 *mand =
        (struct nhrp_mand_ipv4 *)((uint8_t *)hdr + sizeof(struct nhrp_fixed_hdr));

    memcpy(frame + base_off, orig_ip_pkt, copy_len);
    size_t body_len = sizeof(*hdr) + sizeof(*mand) + copy_len;
    uint16_t ext_off = 0;

    if (auth_secret != NULL && auth_secret[0] != '\0') {
        ext_off = (uint16_t)body_len;
        struct nhrp_ext_auth *auth =
            (struct nhrp_ext_auth *)((uint8_t *)hdr + body_len);
        auth->type      = htons(NHRP_EXT_FLAG_COMPULSORY | NHRP_EXT_AUTHENTICATION);
        auth->len       = htons(4 + NHRP_AUTH_MAX_SECRET);
        auth->auth_type = htonl(NHRP_AUTH_TYPE_CLEARTEXT);
        memcpy(auth->secret, auth_secret, strnlen(auth_secret, NHRP_AUTH_MAX_SECRET));
        body_len += sizeof(*auth);

        struct nhrp_ext_hdr *end_ext =
            (struct nhrp_ext_hdr *)((uint8_t *)hdr + body_len);
        end_ext->type = htons(NHRP_EXT_FLAG_COMPULSORY | NHRP_EXT_END);
        end_ext->len  = 0;
        body_len += sizeof(*end_ext);
    }

    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_NHRP);

    hdr->afn           = htons(NHRP_AFN_IP);
    hdr->pro_type      = htons(ETHERTYPE_IPV4);
    hdr->hop_count     = 255;
    hdr->pktsz         = htons((uint16_t)body_len);
    hdr->ext_offset    = htons(ext_off);
    hdr->version       = NHRP_VERSION_1;
    hdr->type          = NHRP_PKT_TRAFFIC_IND;
    hdr->src_nbma_tl   = 4;
    hdr->src_nbma_subl = 0;

    mand->src_proto_len = 4;
    mand->dst_proto_len = 4;
    mand->request_id    = htonl(req_id);
    mand->src_nbma      = hub_nbma.s_addr;
    mand->src_proto     = hub_tun.s_addr;
    mand->dst_proto     = orig_src_tun.s_addr;

    hdr->checksum = in_cksum(hdr, body_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = spoke_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + body_len, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(NHRP-TrafficInd)");
    }
}

static void
forward_nhrp_raw(int gre_sock, struct in_addr dst_nbma,
    const uint8_t *nhrp_raw, size_t pktsz)
{
    if (pktsz < sizeof(struct nhrp_fixed_hdr) ||
        pktsz > MAX_GRE_FRAME_BYTES - sizeof(struct gre_hdr))
        return;

    uint8_t frame[MAX_GRE_FRAME_BYTES];
    struct gre_hdr *gre = (struct gre_hdr *)frame;
    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_NHRP);
    memcpy(frame + sizeof(struct gre_hdr), nhrp_raw, pktsz);

    struct nhrp_fixed_hdr *hdr =
        (struct nhrp_fixed_hdr *)(frame + sizeof(struct gre_hdr));
    if (hdr->hop_count <= 1)
        return;
    hdr->hop_count--;
    hdr->checksum = 0;
    hdr->checksum = in_cksum(hdr, pktsz);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + pktsz, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(NHRP-Forward)");
    }
}

static void
send_gre_ipv4(int gre_sock, struct in_addr dst_nbma,
    const void *ip_pkt, size_t ip_len)
{
    if (ip_pkt == NULL || ip_len == 0 ||
        ip_len > MAX_GRE_FRAME_BYTES - sizeof(struct gre_hdr))
        return;

    uint8_t frame[MAX_GRE_FRAME_BYTES];
    struct gre_hdr *gre = (struct gre_hdr *)frame;
    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_IPV4);
    memcpy(frame + sizeof(struct gre_hdr), ip_pkt, ip_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + ip_len, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(GRE-IPv4)");
    }
}

/* ###### PART 6 OF 7: MPLS HELPERS & NHRP CONTROL HANDLER ##### */
static int
mpls_stack_valid(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < 4)
        return 0;
    size_t max_walk = (len < 32) ? len : 32;
    for (size_t off = 0; off + 4 <= max_walk; off += 4) {
        uint32_t lse_net;
        memcpy(&lse_net, buf + off, sizeof(lse_net));
        if ((ntohl(lse_net) & MPLS_BOS_MASK_NET) != 0)
            return 1;
    }
    return 0;
}

static void
send_gre_mpls(int gre_sock, struct in_addr dst_nbma,
    const void *mpls_pkt, size_t mpls_len)
{
    if (mpls_pkt == NULL || mpls_len < 4 ||
        mpls_len > MAX_GRE_FRAME_BYTES - sizeof(struct gre_hdr) ||
        !mpls_stack_valid((const uint8_t *)mpls_pkt, mpls_len))
        return;

    uint8_t frame[MAX_GRE_FRAME_BYTES];
    struct gre_hdr *gre = (struct gre_hdr *)frame;
    gre->flags_ver = 0;
    gre->protocol  = htons(ETHERTYPE_MPLS_UC);
    memcpy(frame + sizeof(struct gre_hdr), mpls_pkt, mpls_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len    = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr   = dst_nbma;

    if (sendto(gre_sock, frame, sizeof(struct gre_hdr) + mpls_len, 0,
        (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto(GRE-MPLS)");
    }
}

static void
send_gre_multicast(int gre_sock, const void *ip_pkt, size_t ip_len)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peer_cache[i].active || peer_cache[i].is_shortcut)
            continue;
        if (peer_is_expired(&peer_cache[i], now)) {
            peer_cache[i].active = 0;
            continue;
        }
        send_gre_ipv4(gre_sock, peer_cache[i].nbma_ip, ip_pkt, ip_len);
    }
}

static int
same_overlay_subnet(struct in_addr a, struct in_addr b, struct in_addr mask)
{
    return (a.s_addr & mask.s_addr) == (b.s_addr & mask.s_addr);
}

static void
handle_nhrp_ctrl(int gre_sock, int is_hub, int strict_nbma_match,
    const char *auth_secret, struct in_addr my_nbma, struct in_addr my_tun,
    struct in_addr tun_mask, uint8_t my_prefix_len,
    int has_lan_cidr, struct in_addr my_lan_net, uint8_t my_lan_prefix,
    uint16_t my_mtu, struct in_addr hub_nbma, uint32_t *req_seq,
    struct in_addr outer_src, const uint8_t *nhrp_raw, size_t nhrp_len)
{
    const size_t base_len = sizeof(struct nhrp_fixed_hdr) + sizeof(struct nhrp_mand_ipv4);
    if (nhrp_raw == NULL || nhrp_len < base_len)
        return;

    const struct nhrp_fixed_hdr *hdr = (const struct nhrp_fixed_hdr *)nhrp_raw;
    const struct nhrp_mand_ipv4 *mand =
        (const struct nhrp_mand_ipv4 *)(nhrp_raw + sizeof(struct nhrp_fixed_hdr));

    uint16_t pktsz = ntohs(hdr->pktsz);
    uint16_t ext_off = ntohs(hdr->ext_offset);
    char o_str[INET_ADDRSTRLEN];
    fmt_ipv4(outer_src, o_str, sizeof(o_str));

    if (ntohs(hdr->afn) != NHRP_AFN_IP ||
        ntohs(hdr->pro_type) != ETHERTYPE_IPV4 ||
        hdr->version != NHRP_VERSION_1 ||
        hdr->src_nbma_tl != 4 ||
        mand->src_proto_len != 4 ||
        mand->dst_proto_len != 4 ||
        pktsz < base_len ||
        (size_t)pktsz > nhrp_len) {
        fprintf(stderr, "[SEC] Dropped malformed NHRP header from %s\n", o_str);
        return;
    }

    if (in_cksum(nhrp_raw, pktsz) != 0) {
        fprintf(stderr, "[SEC] Dropped bad NHRP checksum from %s\n", o_str);
        return;
    }

    if (!nhrp_auth_verify(nhrp_raw, pktsz, ext_off, auth_secret)) {
        fprintf(stderr, "[SEC] Dropped NHRP auth mismatch from %s\n", o_str);
        return;
    }

    struct in_addr src_nbma  = { .s_addr = mand->src_nbma };
    struct in_addr src_proto = { .s_addr = mand->src_proto };
    struct in_addr dst_proto = { .s_addr = mand->dst_proto };
    uint32_t req_id          = ntohl(mand->request_id);

    uint8_t  cie_prefix = 32;
    uint16_t cie_mtu    = my_mtu;
    uint16_t cie_hold   = NHRP_DEFAULT_HOLD_SEC;
    struct in_addr cie_nbma  = src_nbma;
    struct in_addr cie_proto = src_proto;
    int has_cie = 0;

    size_t cie_end = (ext_off > base_len && ext_off <= pktsz) ? (size_t)ext_off : (size_t)pktsz;
    if (cie_end >= base_len + sizeof(struct nhrp_cie_ipv4)) {
        const struct nhrp_cie_ipv4 *cie =
            (const struct nhrp_cie_ipv4 *)(nhrp_raw + base_len);
        has_cie = 1;
        if (cie->prefix_len <= 32)
            cie_prefix = cie->prefix_len;
        if (ntohs(cie->mtu) >= 68 && ntohs(cie->mtu) <= 9000)
            cie_mtu = ntohs(cie->mtu);
        cie_hold = ntohs(cie->holding_time);
        if (cie->nbma_addr != INADDR_ANY)
            cie_nbma.s_addr = cie->nbma_addr;
        if (cie->proto_addr != INADDR_ANY)
            cie_proto.s_addr = cie->proto_addr;
    }

    if (src_nbma.s_addr == INADDR_ANY || IN_MULTICAST(ntohl(src_nbma.s_addr)) ||
        src_proto.s_addr == INADDR_ANY || IN_MULTICAST(ntohl(src_proto.s_addr)) ||
        !same_overlay_subnet(src_proto, my_tun, tun_mask)) {
        return;
    }
/* ###### PART 7A: NHRP CONTROL SWITCH (PHASE 3 & CISCO AUTH) ##### */
    char s_tun[INET_ADDRSTRLEN], s_nbma[INET_ADDRSTRLEN], d_tun[INET_ADDRSTRLEN];
    fmt_ipv4(src_proto, s_tun, sizeof(s_tun));
    fmt_ipv4(src_nbma, s_nbma, sizeof(s_nbma));
    fmt_ipv4(dst_proto, d_tun, sizeof(d_tun));

    switch (hdr->type) {
    case NHRP_PKT_REGISTER_REQ:
        if (!is_hub) {
            fprintf(stderr, "[SEC] Rejected REGISTER_REQ on spoke from %s\n", o_str);
            return;
        }
        if (strict_nbma_match && outer_src.s_addr != src_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected REGISTER_REQ NBMA mismatch from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv REGISTER_REQ from %s (NBMA %s)\n", s_tun, s_nbma);
        cache_update(src_proto, src_nbma, 32, 0, cie_mtu, cie_hold);

        if (has_cie && cie_prefix < 32 &&
            !same_overlay_subnet(cie_proto, my_tun, tun_mask)) {
            cache_update(cie_proto, cie_nbma, cie_prefix, 1, cie_mtu, cie_hold);
        }

        send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_REGISTER_REP,
            req_id, my_nbma, my_tun, src_proto,
            my_nbma, my_tun, my_prefix_len, my_mtu, cie_hold,
            NHRP_CIE_FLAG_U, auth_secret);
        break;

    case NHRP_PKT_REGISTER_REP:
        if (is_hub || outer_src.s_addr != hub_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected REGISTER_REP from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv REGISTER_REP from Hub %s (NBMA %s)\n", s_tun, s_nbma);
        cache_update(src_proto, src_nbma, 32, 0, cie_mtu, cie_hold);
        hold_flush(gre_sock, src_proto, src_nbma);
        break;

    case NHRP_PKT_RESOLUTION_REQ:
        if (strict_nbma_match && outer_src.s_addr != src_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected RESOLUTION_REQ NBMA mismatch from %s\n", o_str);
            return;
        }
        printf("[NHRP] Recv RESOLUTION_REQ from %s asking for %s\n", s_tun, d_tun);
        cache_update(src_proto, src_nbma, 32, 0, cie_mtu, cie_hold);

        if (dst_proto.s_addr == my_tun.s_addr) {
            send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_RESOLUTION_REP,
                req_id, my_nbma, my_tun, src_proto,
                my_nbma, my_tun, 32, my_mtu, NHRP_DEFAULT_HOLD_SEC,
                NHRP_CIE_FLAG_U, auth_secret);
        } else if (!is_hub && has_lan_cidr &&
            ip_in_cidr(dst_proto, my_lan_net, my_lan_prefix)) {
            char lan_str[INET_ADDRSTRLEN];
            fmt_ipv4(my_lan_net, lan_str, sizeof(lan_str));
            printf("[PHASE3] Replying directly to %s (%s) with shortcut %s/%u\n",
                s_tun, s_nbma, lan_str, (unsigned)my_lan_prefix);
            send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_RESOLUTION_REP,
                req_id, my_nbma, my_tun, src_proto,
                my_nbma, my_lan_net, my_lan_prefix, my_mtu,
                NHRP_DEFAULT_HOLD_SEC, NHRP_CIE_FLAG_U, auth_secret);
        } else if (is_hub) {
            struct nhrp_peer *target = cache_lookup_lpm(dst_proto);
            if (target) {
                char t_nbma[INET_ADDRSTRLEN];
                fmt_ipv4(target->nbma_ip, t_nbma, sizeof(t_nbma));
                if (!target->is_shortcut && target->tun_ip.s_addr == dst_proto.s_addr) {
                    printf("[HUB] Answering %s: %s is at NBMA %s\n", s_tun, d_tun, t_nbma);
                    send_nhrp_ctrl_cie(gre_sock, src_nbma, NHRP_PKT_RESOLUTION_REP,
                        req_id, target->nbma_ip, target->tun_ip, src_proto,
                        target->nbma_ip, target->tun_ip, 32, target->mtu,
                        NHRP_DEFAULT_HOLD_SEC, NHRP_CIE_FLAG_U, auth_secret);
                } else {
                    printf("[PHASE3 HUB] Forwarding RESOLUTION_REQ for %s to %s\n",
                        d_tun, t_nbma);
                    forward_nhrp_raw(gre_sock, target->nbma_ip, nhrp_raw, pktsz);
                }
            } else {
                printf("[HUB] Target %s not registered yet\n", d_tun);
            }
        }
        break;

    case NHRP_PKT_RESOLUTION_REP:
        if (is_hub)
            return;
        if (strict_nbma_match && outer_src.s_addr != cie_nbma.s_addr &&
            outer_src.s_addr != hub_nbma.s_addr) {
            fprintf(stderr, "[SEC] Rejected untrusted RESOLUTION_REP from %s\n", o_str);
            return;
        }
        if (cie_prefix < 32 && !same_overlay_subnet(cie_proto, my_tun, tun_mask)) {
            char p_str[INET_ADDRSTRLEN], c_nbma[INET_ADDRSTRLEN];
            fmt_ipv4(cie_proto, p_str, sizeof(p_str));
            fmt_ipv4(cie_nbma, c_nbma, sizeof(c_nbma));
            printf("[PHASE3] Installed direct shortcut %s/%u -> NBMA %s!\n",
                p_str, (unsigned)cie_prefix, c_nbma);
            cache_update(cie_proto, cie_nbma, cie_prefix, 1, cie_mtu, cie_hold);
        } else {
            printf("[NHRP] Recv RESOLUTION_REP: %s is at NBMA %s!\n", s_tun, s_nbma);
            cache_update(src_proto, src_nbma, 32, 0, cie_mtu, cie_hold);
            hold_flush(gre_sock, src_proto, src_nbma);
        }
        break;

    case NHRP_PKT_TRAFFIC_IND:
        if (is_hub || outer_src.s_addr != hub_nbma.s_addr)
            return;
        if ((size_t)pktsz >= base_len + sizeof(struct ip)) {
            const struct ip *orig_ip = (const struct ip *)(nhrp_raw + base_len);
            if (orig_ip->ip_v == 4 && orig_ip->ip_hl >= 5 &&
                !cache_lookup_lpm(orig_ip->ip_dst)) {
                char orig_dst[INET_ADDRSTRLEN];
                fmt_ipv4(orig_ip->ip_dst, orig_dst, sizeof(orig_dst));
                printf("[PHASE3] Traffic Indication for %s -> Sending RESOLUTION_REQ\n",
                    orig_dst);
                send_nhrp_ctrl(gre_sock, hub_nbma, NHRP_PKT_RESOLUTION_REQ,
                    (*req_seq)++, my_nbma, my_tun, orig_ip->ip_dst, 32, auth_secret);
            }
        }
        break;

    default:
        printf("[NHRP] Unknown packet type %u\n", hdr->type);
        break;
    }
}
/* ###### PART 7B: BSD TUN SETUP & PRIVILEGE DROP ##### */
static int
validate_tun_name(const char *ifname)
{
    if (ifname == NULL || strncmp(ifname, "tun", 3) != 0 || ifname[3] == '\0')
        return -1;
    for (const char *p = ifname + 3; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p))
            return -1;
    }
    return 0;
}

static int
run_cmd(const char *path, char *const argv[])
{
    pid_t pid;
    int status = 0;

    if (path == NULL || argv == NULL || argv[0] == NULL)
        return -1;

    if (posix_spawn(&pid, path, NULL, NULL, argv, environ) != 0) {
        perror(path);
        return -1;
    }
    for (;;) {
        if (waitpid(pid, &status, 0) < 0) {
            if (errno == EINTR)
                continue;
            perror("waitpid");
            return -1;
        }
        break;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static ssize_t
tun_read_ipv4(int tun_fd, void *buf, size_t buf_len)
{
    if (buf == NULL || buf_len == 0)
        return -1;

#if TUN_HAS_AF_HDR
    uint8_t tmp[4100];
    size_t max_payload = sizeof(tmp) - 4;
    if (buf_len > max_payload)
        buf_len = max_payload;

    ssize_t n = read(tun_fd, tmp, buf_len + 4);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN)
            return 0;
        return -1;
    }
    if (n == 0 || (size_t)n <= 4)
        return 0;

    uint32_t af_net;
    memcpy(&af_net, tmp, sizeof(af_net));
    if (ntohl(af_net) != AF_INET)
        return 0;

    size_t payload_len = (size_t)n - 4;
    memcpy(buf, tmp + 4, payload_len);
    return (ssize_t)payload_len;
#else
    ssize_t n = read(tun_fd, buf, buf_len);
    if (n < 0 && (errno == EINTR || errno == EAGAIN))
        return 0;
    return n;
#endif
}

static ssize_t
tun_write_ipv4(int tun_fd, const void *pkt, size_t pkt_len)
{
    if (pkt == NULL || pkt_len == 0)
        return -1;

#if TUN_HAS_AF_HDR
    uint8_t tmp[4100];
    if (pkt_len > sizeof(tmp) - 4)
        return -1;

    uint32_t af_net = htonl(AF_INET);
    memcpy(tmp, &af_net, sizeof(af_net));
    memcpy(tmp + 4, pkt, pkt_len);

    ssize_t n = write(tun_fd, tmp, pkt_len + 4);
    if (n < 0)
        return -1;
    return ((size_t)n > 4) ? (ssize_t)((size_t)n - 4) : -1;
#else
    if (pkt_len > MAX_GRE_FRAME_BYTES)
        return -1;
    return write(tun_fd, pkt, pkt_len);
#endif
}

static int
setup_tun(const char *ifname, struct in_addr my_tun, int prefix_len, int tun_mtu)
{
    if (validate_tun_name(ifname) != 0 || prefix_len < 0 || prefix_len > 32)
        return -1;

    char dev_path[64];
    int n_dev = snprintf(dev_path, sizeof(dev_path), "/dev/%s", ifname);
    if (n_dev < 0 || (size_t)n_dev >= sizeof(dev_path))
        return -1;

    int tun_fd = open(dev_path, O_RDWR);
    if (tun_fd < 0) {
        perror(dev_path);
        return -1;
    }

#if defined(__NetBSD__)
    char *const link_argv[] = {
        "ifconfig", (char *)(uintptr_t)ifname, "link0", "up", NULL
    };
    if (run_cmd("/sbin/ifconfig", link_argv) != 0) {
        close(tun_fd);
        return -1;
    }
#elif defined(__FreeBSD__)
    int enable = 1;
    if (ioctl(tun_fd, TUNSIFHEAD, &enable) < 0 ||
        ioctl(tun_fd, TUNSIFMODE, &(int){IFF_BROADCAST | IFF_MULTICAST}) < 0) {
        perror("ioctl(tun)");
        close(tun_fd);
        return -1;
    }
#endif

    uint32_t mask_host = (prefix_len == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix_len));
    struct in_addr mask_addr = { .s_addr = htonl(mask_host) };
    struct in_addr net_addr  = { .s_addr = my_tun.s_addr & mask_addr.s_addr };

    char ip_str[INET_ADDRSTRLEN], mask_str[INET_ADDRSTRLEN];
    char net_str[INET_ADDRSTRLEN], net_cidr[64];
    fmt_ipv4(my_tun, ip_str, sizeof(ip_str));
    fmt_ipv4(mask_addr, mask_str, sizeof(mask_str));
    fmt_ipv4(net_addr, net_str, sizeof(net_str));
    snprintf(net_cidr, sizeof(net_cidr), "%s/%d", net_str, prefix_len);

    char *const inet_argv[] = {
        "ifconfig", (char *)(uintptr_t)ifname, "inet",
        ip_str, "netmask", mask_str, "up", NULL
    };
    if (run_cmd("/sbin/ifconfig", inet_argv) != 0) {
        close(tun_fd);
        return -1;
    }

    if (tun_mtu >= 576 && tun_mtu <= 9000) {
        char mtu_str[16];
        snprintf(mtu_str, sizeof(mtu_str), "%d", tun_mtu);
        char *const mtu_argv[] = {
            "ifconfig", (char *)(uintptr_t)ifname, "mtu", mtu_str, NULL
        };
        (void)run_cmd("/sbin/ifconfig", mtu_argv);
    }

    (void)run_cmd("/sbin/route",
        (char *const[]){"route", "-q", "delete", "-net", net_cidr, NULL});
    (void)run_cmd("/sbin/route",
        (char *const[]){"route", "-q", "delete", "-host", ip_str, NULL});

    if (run_cmd("/sbin/route",
        (char *const[]){"route", "add", "-host", ip_str, "127.0.0.1", NULL}) != 0) {
        close(tun_fd);
        return -1;
    }

    if (prefix_len < 32) {
#if defined(__OpenBSD__)
        char *const route_argv[] = {
            "route", "add", "-net", net_cidr, "-iface", "-ifp",
            (char *)(uintptr_t)ifname, ip_str, NULL
        };
#else
        char *const route_argv[] = {
            "route", "add", "-net", net_cidr, "-interface", ip_str, NULL
        };
#endif
        if (run_cmd("/sbin/route", route_argv) != 0) {
            close(tun_fd);
            return -1;
        }
    }

    printf("[TUN] Configured %s with %s/%d\n", ifname, ip_str, prefix_len);
    return tun_fd;
}

static int
drop_privileges(const char *ifname)
{
    if (validate_tun_name(ifname) != 0)
        return -1;

    struct passwd *pw = getpwnam("nobody");
    if (!pw || pw->pw_uid == 0 || pw->pw_gid == 0)
        return -1;

    char chroot_dir[64];
    int n_dir = snprintf(chroot_dir, sizeof(chroot_dir), "/var/chroot/nhrpd-%s", ifname);
    if (n_dir < 0 || (size_t)n_dir >= sizeof(chroot_dir))
        return -1;

    if (chroot(chroot_dir) != 0 || chdir("/") != 0 ||
        setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
        perror("drop_privileges");
        return -1;
    }
    return 0;
}
/* ###### PART 7C-1: ARG PARSING, SETUP & OUTBOUND LOOP ##### */
static int
parse_ip_prefix(const char *arg, struct in_addr *ip_out, int *prefix_out)
{
    if (arg == NULL || ip_out == NULL || prefix_out == NULL)
        return -1;

    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%s", arg);
    if (n < 0 || (size_t)n >= sizeof(buf))
        return -1;

    int prefix = 24;
    char *slash = strchr(buf, '/');
    if (slash != NULL) {
        *slash++ = '\0';
        if (*slash == '\0')
            return -1;
        char *endp = NULL;
        errno = 0;
        long val = strtol(slash, &endp, 10);
        if (errno != 0 || *endp != '\0' || val < 1 || val > 32)
            return -1;
        prefix = (int)val;
    }

    if (inet_pton(AF_INET, buf, ip_out) != 1)
        return -1;

    *prefix_out = prefix;
    return 0;
}

static void
usage(const char *prog)
{
    fprintf(stderr,
        "Usage:\n"
        "  Hub:   %s [-n] [-m mtu] [-a key] hub   <tunX> <nbma_ip> <tun_ip[/pfx]>\n"
        "  Spoke: %s [-n] [-m mtu] [-a key] [-s lan_cidr] spoke <tunX> <nbma_ip> <tun_ip[/pfx]> <hub_nbma> <hub_tun>\n",
        prog, prog);
    exit(1);
}

int
main(int argc, char *argv[])
{
    int strict_nbma_match = 1, tun_mtu = DEFAULT_PUBLIC_TUN_MTU, has_lan_cidr = 0;
    const char *auth_secret = NULL;
    struct in_addr my_lan_net = {0};
    uint8_t my_lan_prefix = 24;
    int ch;

    while ((ch = getopt(argc, argv, "nm:s:a:")) != -1) {
        switch (ch) {
        case 'n': strict_nbma_match = 0; break;
        case 'a': auth_secret = optarg; break;
        case 'm': {
            char *endp = NULL;
            long m = strtol(optarg, &endp, 10);
            if (*endp != '\0' || m < 576 || m > 9000) return 1;
            tun_mtu = (int)m;
            break;
        }
        case 's': {
            int pfx = 24;
            if (parse_ip_prefix(optarg, &my_lan_net, &pfx) != 0) return 1;
            my_lan_prefix = (uint8_t)pfx;
            my_lan_net.s_addr &= prefix_to_mask_net(my_lan_prefix);
            has_lan_cidr = 1;
            break;
        }
        default: usage(argv[0]);
        }
    }

    argc -= optind;
    argv += optind;
    if (argc < 4) usage(argv[-optind]);

    int is_hub = (strcmp(argv[0], "hub") == 0);
    if (!is_hub && (strcmp(argv[0], "spoke") != 0 || argc < 6))
        usage(argv[-optind]);

    const char *ifname = argv[1];
    struct in_addr my_nbma, my_tun, hub_nbma = {0}, hub_tun = {0};
    int prefix_len = 24;

    if (inet_pton(AF_INET, argv[2], &my_nbma) != 1 ||
        parse_ip_prefix(argv[3], &my_tun, &prefix_len) != 0)
        usage(argv[-optind]);
    if (!is_hub && (inet_pton(AF_INET, argv[4], &hub_nbma) != 1 ||
        inet_pton(AF_INET, argv[5], &hub_tun) != 1))
        usage(argv[-optind]);

    uint32_t mask_host = (prefix_len == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix_len));
    struct in_addr tun_mask = { .s_addr = htonl(mask_host) };

    int tun_fd = setup_tun(ifname, my_tun, prefix_len, tun_mtu);
    if (tun_fd < 0) return 1;

    int gre_sock = socket(AF_INET, SOCK_RAW, IPPROTO_GRE);
    if (gre_sock < 0) { close(tun_fd); return 1; }

    struct sockaddr_in local_bind = {
        .sin_len = sizeof(local_bind), .sin_family = AF_INET, .sin_addr = my_nbma
    };
    if (bind(gre_sock, (const struct sockaddr *)&local_bind, sizeof(local_bind)) < 0 ||
        drop_privileges(ifname) != 0) {
        close(gre_sock); close(tun_fd); return 1;
    }

    time_t last_reg = 0;
    uint32_t req_seq = 1;
    uint8_t buf[4096];
    printf("[START] %s running as %s (MTU=%d, Auth=%s) [Phase 3]\n",
        ifname, is_hub ? "HUB" : "SPOKE", tun_mtu, auth_secret ? "ON" : "OFF");
/* ###### PART 7C-2: EVENT LOOP & INBOUND GRE DISPATCH ##### */
    for (;;) {
        if (!is_hub) {
            time_t now = time(NULL);
            if (now - last_reg >= 15) {
                if (has_lan_cidr) {
                    send_nhrp_ctrl_cie(gre_sock, hub_nbma, NHRP_PKT_REGISTER_REQ,
                        req_seq++, my_nbma, my_tun, hub_tun, my_nbma, my_lan_net,
                        my_lan_prefix, (uint16_t)tun_mtu, NHRP_DEFAULT_HOLD_SEC,
                        NHRP_CIE_FLAG_U, auth_secret);
                } else {
                    send_nhrp_ctrl(gre_sock, hub_nbma, NHRP_PKT_REGISTER_REQ,
                        req_seq++, my_nbma, my_tun, hub_tun, 32, auth_secret);
                }
                last_reg = now;
            }
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(tun_fd, &rfds);
        FD_SET(gre_sock, &rfds);
        int maxfd = (tun_fd > gre_sock ? tun_fd : gre_sock) + 1;
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        if (select(maxfd, &rfds, NULL, NULL, &tv) < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (FD_ISSET(tun_fd, &rfds)) {
            ssize_t n = tun_read_ipv4(tun_fd, buf, sizeof(buf));
            if (n >= (ssize_t)sizeof(struct ip)) {
                const struct ip *ip = (const struct ip *)buf;
                size_t ip_hlen = (size_t)ip->ip_hl << 2;
                uint16_t ip_tot = ntohs(ip->ip_len);
                if (ip->ip_v == 4 && ip_hlen >= sizeof(struct ip) &&
                    ip_tot >= ip_hlen && ip_tot <= (size_t)n) {
                    if (IN_MULTICAST(ntohl(ip->ip_dst.s_addr))) {
                        send_gre_multicast(gre_sock, buf, (size_t)ip_tot);
                    } else {
                        struct nhrp_peer *peer = cache_lookup_lpm(ip->ip_dst);
                        if (peer) {
                            send_gre_ipv4(gre_sock, peer->nbma_ip, buf, (size_t)ip_tot);
                        } else if (!is_hub) {
                            if (same_overlay_subnet(ip->ip_dst, my_tun, tun_mask)) {
                                hold_enqueue(ip->ip_dst, buf, (size_t)ip_tot);
                                send_nhrp_ctrl(gre_sock, hub_nbma,
                                    NHRP_PKT_RESOLUTION_REQ, req_seq++,
                                    my_nbma, my_tun, ip->ip_dst, 32, auth_secret);
                            } else {
                                send_gre_ipv4(gre_sock, hub_nbma, buf, (size_t)ip_tot);
                            }
                        }
                    }
                }
            }
        }

        if (FD_ISSET(gre_sock, &rfds)) {
            struct sockaddr_in src_addr;
            socklen_t addrlen = sizeof(src_addr);
            ssize_t n = recvfrom(gre_sock, buf, sizeof(buf), 0,
                (struct sockaddr *)&src_addr, &addrlen);
            if (n < (ssize_t)(sizeof(struct ip) + sizeof(struct gre_hdr))) continue;

            const struct ip *outer_ip = (const struct ip *)buf;
            if (outer_ip->ip_v != 4 || outer_ip->ip_hl < 5 ||
                outer_ip->ip_dst.s_addr != my_nbma.s_addr) continue;

            size_t ip_hlen = (size_t)outer_ip->ip_hl << 2;
            if (ip_hlen < sizeof(struct ip) ||
                (size_t)n < ip_hlen + sizeof(struct gre_hdr)) continue;

            const struct gre_hdr *gre = (const struct gre_hdr *)(buf + ip_hlen);
            if (gre->flags_ver != 0) continue;

            uint16_t proto = ntohs(gre->protocol);
            const uint8_t *payload = buf + ip_hlen + sizeof(struct gre_hdr);
            size_t payload_len = (size_t)n - ip_hlen - sizeof(struct gre_hdr);

            if (proto == ETHERTYPE_NHRP) {
                handle_nhrp_ctrl(gre_sock, is_hub, strict_nbma_match, auth_secret,
                    my_nbma, my_tun, tun_mask, (uint8_t)prefix_len,
                    has_lan_cidr, my_lan_net, my_lan_prefix,
                    (uint16_t)tun_mtu, hub_nbma, &req_seq,
                    src_addr.sin_addr, payload, payload_len);
            } else if (proto == ETHERTYPE_IPV4 && payload_len >= sizeof(struct ip)) {
                const struct ip *inner_ip = (const struct ip *)payload;
                size_t inner_hlen = (size_t)inner_ip->ip_hl << 2;
                uint16_t inner_tot = ntohs(inner_ip->ip_len);
                if (inner_ip->ip_v == 4 && inner_hlen >= sizeof(struct ip) &&
                    inner_tot >= inner_hlen && inner_tot <= payload_len) {
                    if (is_hub && !same_overlay_subnet(inner_ip->ip_dst, my_tun, tun_mask) &&
                        !IN_MULTICAST(ntohl(inner_ip->ip_dst.s_addr))) {
                        struct nhrp_peer *dst_peer = cache_lookup_lpm(inner_ip->ip_dst);
                        if (dst_peer && dst_peer->nbma_ip.s_addr != src_addr.sin_addr.s_addr) {
                            send_gre_ipv4(gre_sock, dst_peer->nbma_ip,
                                payload, (size_t)inner_tot);
                            struct in_addr ingress_tun = {0};
                            time_t now = time(NULL);
                            for (int i = 0; i < MAX_PEERS; i++) {
                                if (peer_cache[i].active && !peer_cache[i].is_shortcut &&
                                    !peer_is_expired(&peer_cache[i], now) &&
                                    peer_cache[i].nbma_ip.s_addr == src_addr.sin_addr.s_addr) {
                                    ingress_tun = peer_cache[i].tun_ip;
                                    break;
                                }
                            }
                            if (ingress_tun.s_addr != INADDR_ANY) {
                                send_nhrp_traffic_ind(gre_sock, src_addr.sin_addr,
                                    req_seq++, my_nbma, my_tun, ingress_tun,
                                    payload, (size_t)inner_tot, auth_secret);
                            }
                            continue;
                        }
                    }
                    if (same_overlay_subnet(inner_ip->ip_dst, my_tun, tun_mask) ||
                        IN_MULTICAST(ntohl(inner_ip->ip_dst.s_addr)) ||
                        (has_lan_cidr && ip_in_cidr(inner_ip->ip_dst, my_lan_net, my_lan_prefix))) {
                        if (tun_write_ipv4(tun_fd, payload, (size_t)inner_tot) < 0)
                            perror("write(tun)");
                    }
                }
            } else if (proto == ETHERTYPE_MPLS_UC && mpls_stack_valid(payload, payload_len)) {
                if (!is_hub) {
                    send_gre_mpls(gre_sock, hub_nbma, payload, payload_len);
                } else {
                    time_t now = time(NULL);
                    for (int i = 0; i < MAX_PEERS; i++) {
                        if (!peer_cache[i].active || peer_cache[i].is_shortcut) continue;
                        if (peer_is_expired(&peer_cache[i], now)) {
                            peer_cache[i].active = 0; continue;
                        }
                        if (peer_cache[i].nbma_ip.s_addr != src_addr.sin_addr.s_addr)
                            send_gre_mpls(gre_sock, peer_cache[i].nbma_ip, payload, payload_len);
                    }
                }
            }
        }
    }

    close(gre_sock);
    close(tun_fd);
    return 0;
}
