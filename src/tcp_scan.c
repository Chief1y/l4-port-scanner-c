/**
 * @file tcp_scan.c
 * @author Yelysei Podolskyi (xpodol07)
 * @brief TCP SYN port scanner implementation
 * @version 1.0
 * @date 2026-03-29
 */

#define _POSIX_C_SOURCE 200112L
#define _DEFAULT_SOURCE

#include "tcp_scan.h"
#include "utils.h"

#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <sys/types.h>
#include <pcap.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TCP_SRC_PORT_MIN 49152U
#define TCP_SRC_PORT_MAX 65535U
#define PCAP_POLL_INTERVAL_MS 100

typedef struct {
    int family;
    int linktype;
    uint16_t src_port;
    uint16_t dst_port;
    int matched;
    port_state_t state;
    uint32_t peer_seq;
    uint32_t peer_ack;
} response_context_t;

/* ------------------------------------------------------------------ */
/*  Checksum helpers                                                  */
/* ------------------------------------------------------------------ */

/**
 * @brief Computes standard internet checksum (RFC 1071).
 */
static uint16_t compute_checksum(const void *data, size_t len)
{
    const uint16_t *words = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1U) {
        sum += *words++;
        len -= 2U;
    }

    if (len == 1U) {
        sum += *(const uint8_t *)words;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }

    return (uint16_t)(~sum);
}

/**
 * @brief Computes TCP checksum with IPv4 pseudo-header.
 */
static uint16_t tcp_checksum_ipv4(const struct iphdr *ip, const struct tcphdr *tcp)
{
    unsigned char buf[12U + sizeof(struct tcphdr)];
    uint16_t tcp_len = (uint16_t)sizeof(struct tcphdr);

    memset(buf, 0, sizeof(buf));
    memcpy(buf, &ip->saddr, 4U);
    memcpy(buf + 4U, &ip->daddr, 4U);
    buf[8] = 0;
    buf[9] = IPPROTO_TCP;
    buf[10] = (unsigned char)(tcp_len >> 8);
    buf[11] = (unsigned char)(tcp_len & 0xFFU);
    memcpy(buf + 12U, tcp, sizeof(struct tcphdr));

    return compute_checksum(buf, sizeof(buf));
}

/**
 * @brief Computes TCP checksum with IPv6 pseudo-header.
 */
static uint16_t tcp_checksum_ipv6(const struct in6_addr *src, const struct in6_addr *dst,
                                  const struct tcphdr *tcp)
{
    unsigned char buf[40U + sizeof(struct tcphdr)];
    uint32_t tcp_len = htonl((uint32_t)sizeof(struct tcphdr));

    memset(buf, 0, sizeof(buf));
    memcpy(buf, src, 16U);
    memcpy(buf + 16U, dst, 16U);
    memcpy(buf + 32U, &tcp_len, 4U);
    buf[39] = IPPROTO_TCP;
    memcpy(buf + 40U, tcp, sizeof(struct tcphdr));

    return compute_checksum(buf, sizeof(buf));
}

/* ------------------------------------------------------------------ */
/*  Socket helpers                                                    */
/* ------------------------------------------------------------------ */

/**
 * @brief Opens raw TCP socket with IP_HDRINCL for IPv4.
 */
static int create_raw_socket(int family)
{
    int raw_sock = socket(family, SOCK_RAW, IPPROTO_TCP);

    if (raw_sock < 0) {
        return -1;
    }

    if (family == AF_INET) {
        int hdrincl = 1;
        if (setsockopt(raw_sock, IPPROTO_IP, IP_HDRINCL, &hdrincl, sizeof(hdrincl)) != 0) {
            close(raw_sock);
            return -1;
        }
    }

    return raw_sock;
}

/**
 * @brief Discovers local source IP by connecting a UDP socket to the target.
 */
static int derive_source_address(int family, const resolved_addr_t *target, uint16_t dst_port,
                                 struct sockaddr_storage *source_addr)
{
    int sock = -1;
    int ret = -1;

    if (target == NULL || source_addr == NULL) {
        return -1;
    }

    sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0) {
        return -1;
    }

    if (family == AF_INET) {
        struct sockaddr_in dst4;
        struct sockaddr_in src4;
        socklen_t src_len = sizeof(src4);

        memset(&dst4, 0, sizeof(dst4));
        memcpy(&dst4, &target->addr, sizeof(struct sockaddr_in));
        dst4.sin_port = 0;

        if (connect(sock, (struct sockaddr *)&dst4, sizeof(dst4)) == 0 &&
            getsockname(sock, (struct sockaddr *)&src4, &src_len) == 0) {
            memset(source_addr, 0, sizeof(*source_addr));
            memcpy(source_addr, &src4, sizeof(src4));
            ret = 0;
        }
    } else if (family == AF_INET6) {
        struct sockaddr_in6 dst6;
        struct sockaddr_in6 src6;
        socklen_t src_len6 = sizeof(src6);

        memset(&dst6, 0, sizeof(dst6));
        memcpy(&dst6, &target->addr, sizeof(struct sockaddr_in6));
        dst6.sin6_port = htons(dst_port);

        if (connect(sock, (struct sockaddr *)&dst6, sizeof(dst6)) == 0 &&
            getsockname(sock, (struct sockaddr *)&src6, &src_len6) == 0) {
            memset(source_addr, 0, sizeof(*source_addr));
            memcpy(source_addr, &src6, sizeof(src6));
            ret = 0;
        }
    }

    close(sock);
    return ret;
}

/* ------------------------------------------------------------------ */
/*  TCP packet builders and senders                                   */
/* ------------------------------------------------------------------ */

/**
 * @brief Fills common TCP header fields shared by IPv4 and IPv6.
 */
static void fill_tcp_header(struct tcphdr *tcp, uint16_t src_port, uint16_t dst_port,
                            uint32_t seq, uint32_t ack, int syn_flag, int ack_flag, int rst_flag)
{
    tcp->source = htons(src_port);
    tcp->dest = htons(dst_port);
    tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ack);
    tcp->doff = sizeof(struct tcphdr) / 4U;
    tcp->syn = syn_flag ? 1U : 0U;
    tcp->ack = ack_flag ? 1U : 0U;
    tcp->rst = rst_flag ? 1U : 0U;
    tcp->window = htons(1024U);
    tcp->check = 0;
}

/**
 * @brief Builds and sends a raw IPv4 TCP packet with IP_HDRINCL.
 */
static int send_tcp_packet_ipv4(int raw_sock, const struct sockaddr_storage *source_addr,
                                const resolved_addr_t *target, uint16_t src_port, uint16_t dst_port,
                                uint32_t seq, uint32_t ack, int syn_flag, int ack_flag, int rst_flag)
{
    unsigned char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    struct sockaddr_in dst4;
    struct iphdr *ip = (struct iphdr *)packet;
    struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct iphdr));
    const struct sockaddr_in *src4 = (const struct sockaddr_in *)source_addr;
    const struct sockaddr_in *target4 = (const struct sockaddr_in *)&target->addr;

    memset(packet, 0, sizeof(packet));
    memset(&dst4, 0, sizeof(dst4));

    ip->version = 4;
    ip->ihl = 5;
    ip->tos = 0;
    ip->tot_len = htons((uint16_t)sizeof(packet));
    ip->id = htons((uint16_t)(rand() & 0xFFFF));
    ip->frag_off = 0;
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = src4->sin_addr.s_addr;
    ip->daddr = target4->sin_addr.s_addr;
    ip->check = compute_checksum(ip, sizeof(struct iphdr));

    fill_tcp_header(tcp, src_port, dst_port, seq, ack, syn_flag, ack_flag, rst_flag);
    tcp->check = tcp_checksum_ipv4(ip, tcp);

    dst4.sin_family = AF_INET;
    dst4.sin_port = 0;
    dst4.sin_addr = target4->sin_addr;

    return (sendto(raw_sock, packet, sizeof(packet), 0,
                   (struct sockaddr *)&dst4, sizeof(dst4)) >= 0) ? 0 : -1;
}

/**
 * @brief Builds and sends a raw IPv6 TCP packet (kernel builds IPv6 header).
 */
static int send_tcp_packet_ipv6(int raw_sock, const struct sockaddr_storage *source_addr,
                                const resolved_addr_t *target, uint16_t src_port, uint16_t dst_port,
                                uint32_t seq, uint32_t ack, int syn_flag, int ack_flag, int rst_flag)
{
    unsigned char packet[sizeof(struct tcphdr)];
    struct sockaddr_in6 dst6;
    struct tcphdr *tcp = (struct tcphdr *)packet;
    const struct sockaddr_in6 *src6 = (const struct sockaddr_in6 *)source_addr;
    const struct sockaddr_in6 *target6 = (const struct sockaddr_in6 *)&target->addr;

    memset(packet, 0, sizeof(packet));
    memset(&dst6, 0, sizeof(dst6));

    fill_tcp_header(tcp, src_port, dst_port, seq, ack, syn_flag, ack_flag, rst_flag);
    tcp->check = tcp_checksum_ipv6(&src6->sin6_addr, &target6->sin6_addr, tcp);

    dst6.sin6_family = AF_INET6;
    dst6.sin6_port = 0;
    dst6.sin6_addr = target6->sin6_addr;

    return (sendto(raw_sock, packet, sizeof(packet), 0,
                   (struct sockaddr *)&dst6, sizeof(dst6)) >= 0) ? 0 : -1;
}

/**
 * @brief Dispatches TCP packet send to the appropriate address family handler.
 */
static int send_tcp_packet(int raw_sock, int family, const struct sockaddr_storage *source_addr,
                           const resolved_addr_t *target, uint16_t src_port, uint16_t dst_port,
                           uint32_t seq, uint32_t ack, int syn_flag, int ack_flag, int rst_flag)
{
    if (family == AF_INET) {
        return send_tcp_packet_ipv4(raw_sock, source_addr, target, src_port, dst_port,
                                    seq, ack, syn_flag, ack_flag, rst_flag);
    }
    if (family == AF_INET6) {
        return send_tcp_packet_ipv6(raw_sock, source_addr, target, src_port, dst_port,
                                    seq, ack, syn_flag, ack_flag, rst_flag);
    }
    return -1;
}

/**
 * @brief Wrapper that sends SYN-only packet.
 */
static int send_syn(int raw_sock, int family, const struct sockaddr_storage *source_addr,
                    const resolved_addr_t *target, uint16_t src_port, uint16_t dst_port,
                    uint32_t seq)
{
    return send_tcp_packet(raw_sock, family, source_addr, target, src_port, dst_port,
                           seq, 0U, 1, 0, 0);
}

/**
 * @brief Wrapper that sends RST+ACK packet.
 */
static int send_rst(int raw_sock, int family, const struct sockaddr_storage *source_addr,
                    const resolved_addr_t *target, uint16_t src_port, uint16_t dst_port,
                    uint32_t seq, uint32_t ack)
{
    return send_tcp_packet(raw_sock, family, source_addr, target, src_port, dst_port,
                           seq, ack, 0, 1, 1);
}

/* ------------------------------------------------------------------ */
/*  Scan logic and orchestration                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Classifies a TCP response from an IPv4 packet.
 */
static void parse_tcp_response_ipv4(response_context_t *ctx, const u_char *packet,
                                    int l2_offset, uint32_t caplen)
{
    const u_char *ip_ptr = packet + l2_offset;
    const struct iphdr *ip;
    const struct tcphdr *tcp;
    size_t ip_len;

    if ((uint32_t)l2_offset + sizeof(struct iphdr) > caplen) {
        return;
    }

    ip = (const struct iphdr *)ip_ptr;
    if (ip->version != 4 || ip->protocol != IPPROTO_TCP) {
        return;
    }

    ip_len = (size_t)ip->ihl * 4U;
    if (ip_len < sizeof(struct iphdr) ||
        (uint32_t)(l2_offset + ip_len + sizeof(struct tcphdr)) > caplen) {
        return;
    }

    tcp = (const struct tcphdr *)(ip_ptr + ip_len);
    /*
    * Accept only packets that belong to the probe flow.
    * The probe was sent from src_port to dst_port, so valid replies
    * must have dst=src_port and src=dst_port.
    */
    if (ntohs(tcp->dest) != ctx->src_port || ntohs(tcp->source) != ctx->dst_port) {
        return;
    }

    /* SYN+ACK is the canonical reply to a SYN probe on an open TCP port. */
    if (tcp->syn && tcp->ack) {
        ctx->matched = 1;
        ctx->state = PORT_OPEN;
        ctx->peer_seq = ntohl(tcp->seq);
        ctx->peer_ack = ntohl(tcp->ack_seq);
        return;
    }

    /* RST marks closed port in SYN-scan model (target rejects connection attempt). */
    if (tcp->rst) {
        ctx->matched = 1;
        ctx->state = PORT_CLOSED;
        ctx->peer_seq = ntohl(tcp->seq);
        ctx->peer_ack = ntohl(tcp->ack_seq);
    }
}

/**
 * @brief Classifies a TCP response from an IPv6 packet.
 */
static void parse_tcp_response_ipv6(response_context_t *ctx, const u_char *packet,
                                    int l2_offset, uint32_t caplen)
{
    const u_char *ip_ptr6 = packet + l2_offset;
    const struct ip6_hdr *ip6;
    const struct tcphdr *tcp;

    if ((uint32_t)l2_offset + sizeof(struct ip6_hdr) + sizeof(struct tcphdr) > caplen) {
        return;
    }

    ip6 = (const struct ip6_hdr *)ip_ptr6;
    if (ip6->ip6_nxt != IPPROTO_TCP) {
        return;
    }

    tcp = (const struct tcphdr *)(ip_ptr6 + sizeof(struct ip6_hdr));
    /* Same flow validation as IPv4 parser to avoid unrelated TCP traffic. */
    if (ntohs(tcp->dest) != ctx->src_port || ntohs(tcp->source) != ctx->dst_port) {
        return;
    }

    /* SYN+ACK means the probed port accepted handshake start. */
    if (tcp->syn && tcp->ack) {
        ctx->matched = 1;
        ctx->state = PORT_OPEN;
        ctx->peer_seq = ntohl(tcp->seq);
        ctx->peer_ack = ntohl(tcp->ack_seq);
        return;
    }

    /* RST means closed port for SYN probe. */
    if (tcp->rst) {
        ctx->matched = 1;
        ctx->state = PORT_CLOSED;
        ctx->peer_seq = ntohl(tcp->seq);
        ctx->peer_ack = ntohl(tcp->ack_seq);
    }
}

/**
 * @brief pcap callback that classifies matching TCP response as open/closed.
 */
static void packet_handler(u_char *user, const struct pcap_pkthdr *hdr, const u_char *packet)
{
    response_context_t *ctx = (response_context_t *)user;
    int l2_offset;

    if (ctx == NULL || hdr == NULL || packet == NULL || ctx->matched) {
        return;
    }

    l2_offset = l2_offset_for_linktype(ctx->linktype, hdr->caplen);
    if (l2_offset < 0 || (uint32_t)l2_offset >= hdr->caplen) {
        return;
    }

    /*
     * Parser choice is strict by target family to keep state machine deterministic.
     * Mixed-family packets on interface are ignored.
     */
    if (ctx->family == AF_INET) {
        parse_tcp_response_ipv4(ctx, packet, l2_offset, hdr->caplen);
    } else if (ctx->family == AF_INET6) {
        parse_tcp_response_ipv6(ctx, packet, l2_offset, hdr->caplen);
    }
}

/* ------------------------------------------------------------------ */
/*  pcap capture helpers                                               */
/* ------------------------------------------------------------------ */

/**
 * @brief Polls pcap until matching response or timeout and returns state.
 */
static int wait_for_response(pcap_t *pcap_handle, response_context_t *ctx, uint32_t timeout_ms)
{
    uint64_t start = now_ms();

    if (start == 0U) {
        return -2;
    }

    while (now_ms() - start < (uint64_t)timeout_ms) {
        int dispatched = pcap_dispatch(pcap_handle, 1, packet_handler, (u_char *)ctx);

        if (dispatched < 0) {
            return -2;
        }

        if (ctx->matched) {
            return (int)ctx->state;
        }

        usleep(100U);
    }

    return -1;
}

/**
 * @brief Opens pcap capture with BPF filter for expected scanner response.
 */
static pcap_t *open_pcap(const char *interface, int family, const char *target_ip,
                         uint16_t src_port)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    char filter[256];
    pcap_t *handle = NULL;
    struct bpf_program program;

    memset(errbuf, 0, sizeof(errbuf));

    handle = pcap_create(interface, errbuf);
    if (handle == NULL) {
        return NULL;
    }

    if (pcap_set_snaplen(handle, 65535) != 0 ||
        pcap_set_promisc(handle, 0) != 0 ||
        pcap_set_timeout(handle, PCAP_POLL_INTERVAL_MS) != 0 ||
        pcap_activate(handle) != 0) {
        pcap_close(handle);
        return NULL;
    }

    if (pcap_setnonblock(handle, 1, errbuf) != 0) {
        pcap_close(handle);
        return NULL;
    }

    /*
     * Narrow capture to only expected reply direction and probe tuple.
     * This reduces noise from unrelated TCP packets and improves classification reliability.
     */
    if (family == AF_INET) {
        (void)snprintf(filter, sizeof(filter),
                       "ip and tcp and src host %s and dst port %u", target_ip, src_port);
    } else {
        (void)snprintf(filter, sizeof(filter),
                       "ip6 and tcp and src host %s and dst port %u", target_ip, src_port);
    }

    if (pcap_compile(handle, &program, filter, 1, PCAP_NETMASK_UNKNOWN) != 0) {
        pcap_close(handle);
        return NULL;
    }

    if (pcap_setfilter(handle, &program) != 0) {
        pcap_freecode(&program);
        pcap_close(handle);
        return NULL;
    }

    pcap_freecode(&program);
    return handle;
}

/* ------------------------------------------------------------------ */
/*  Public scan entry point                                            */
/* ------------------------------------------------------------------ */

/**
 * @brief Main TCP SYN scan function that sends probe and captures response.
 */
tcp_scan_result_t tcp_scan_port(const char *interface, const resolved_addr_t *target,
                                uint16_t port, uint32_t timeout_ms, scan_result_t *result)
{
    static int seeded = 0;
    struct sockaddr_storage source_addr;
    pcap_t *pcap_handle = NULL;
    response_context_t ctx;
    uint16_t src_port;
    uint32_t seq;
    int raw_sock = -1;
    int wait_state;
    tcp_scan_result_t status = TCP_SCAN_OK;

    if (interface == NULL || target == NULL || result == NULL ||
        (target->family != AF_INET && target->family != AF_INET6)) {
        return TCP_SCAN_ERR_SOCKET;
    }

    memset(result, 0, sizeof(*result));
    (void)snprintf(result->ip_str, sizeof(result->ip_str), "%s", target->ip_str);
    result->family = target->family;
    result->port = port;
    result->state = PORT_FILTERED;

    if (timeout_ms == 0U) {
        timeout_ms = 1U;
    }

    if (!seeded) {
        srand((unsigned int)(time(NULL) ^ (unsigned int)getpid()));
        seeded = 1;
    }

    src_port = (uint16_t)(TCP_SRC_PORT_MIN +
                          (uint16_t)(rand() % (TCP_SRC_PORT_MAX - TCP_SRC_PORT_MIN + 1U)));
    seq = (uint32_t)rand();

    if (derive_source_address(target->family, target, port, &source_addr) != 0) {
        return TCP_SCAN_ERR_SOCKET;
    }

    raw_sock = create_raw_socket(target->family);
    if (raw_sock < 0) {
        return TCP_SCAN_ERR_SOCKET;
    }

    pcap_handle = open_pcap(interface, target->family, target->ip_str, src_port);
    if (pcap_handle == NULL) {
        close(raw_sock);
        return TCP_SCAN_ERR_PCAP;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.family = target->family;
    ctx.linktype = pcap_datalink(pcap_handle);
    ctx.src_port = src_port;
    ctx.dst_port = port;

    /* First SYN attempt. */
    if (send_syn(raw_sock, target->family, &source_addr, target, src_port, port, seq) != 0) {
        status = TCP_SCAN_ERR_SEND;
        goto cleanup;
    }

    /* First response wait window. */
    wait_state = wait_for_response(pcap_handle, &ctx, timeout_ms);
    if (wait_state == -2) {
        status = TCP_SCAN_ERR_PCAP;
        goto cleanup;
    }

    /* Retry once before declaring filtered. */
    if (wait_state == -1) {
        ctx.matched = 0;
        if (send_syn(raw_sock, target->family, &source_addr, target,
                     src_port, port, seq + 1U) != 0) {
            status = TCP_SCAN_ERR_SEND;
            goto cleanup;
        }

        /* Second response wait window. */
        wait_state = wait_for_response(pcap_handle, &ctx, timeout_ms);
        if (wait_state == -2) {
            status = TCP_SCAN_ERR_PCAP;
            goto cleanup;
        }

        if (wait_state == -1) {
            result->state = PORT_FILTERED;
            goto cleanup;
        }
    }

    if (wait_state == (int)PORT_OPEN) {
        result->state = PORT_OPEN;
        (void)send_rst(raw_sock, target->family, &source_addr, target, src_port, port,
                       ctx.peer_ack, ctx.peer_seq + 1U);
    } else if (wait_state == (int)PORT_CLOSED) {
        result->state = PORT_CLOSED;
    } else {
        result->state = PORT_FILTERED;
    }

cleanup:
    if (pcap_handle != NULL) {
        pcap_close(pcap_handle);
    }
    if (raw_sock >= 0) {
        close(raw_sock);
    }

    return status;
}
