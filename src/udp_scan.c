/**
 * @file udp_scan.c
 * @author Yelysei Podolskyi (xpodol07)
 * @brief UDP port scanner implementation
 * @date 2026-03-29
 * @version 1.0
 */

#define _POSIX_C_SOURCE 200112L
#define _DEFAULT_SOURCE

#include "udp_scan.h"
#include "utils.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <netinet/udp.h>
#include <sys/types.h>
#include <pcap.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PCAP_POLL_INTERVAL_MS 100

typedef struct {
    int family;
    int linktype;
    int matched;
    port_state_t state;
} udp_response_context_t;

/* ------------------------------------------------------------------ */
/*  ICMP response parsing                                             */
/* ------------------------------------------------------------------ */

/**
 * @brief Checks IPv4 ICMP port unreachable (type 3, code 3).
 */
static void parse_icmp_response_ipv4(udp_response_context_t *ctx, const u_char *packet,
                                     int l2_offset, uint32_t caplen)
{
    const u_char *ip_ptr = packet + l2_offset;
    const struct iphdr *ip;
    size_t ip_len;
    const struct icmphdr *icmp;

    if ((uint32_t)l2_offset + sizeof(struct iphdr) + sizeof(struct icmphdr) > caplen) {
        return;
    }

    ip = (const struct iphdr *)ip_ptr;
    if (ip->version != 4 || ip->protocol != IPPROTO_ICMP) {
        return;
    }

    ip_len = (size_t)ip->ihl * 4U;
    if (ip_len < sizeof(struct iphdr) ||
        (uint32_t)(l2_offset + ip_len + sizeof(struct icmphdr)) > caplen) {
        return;
    }

    icmp = (const struct icmphdr *)(ip_ptr + ip_len);
    if (icmp->type == 3U && icmp->code == 3U) {
        ctx->matched = 1;
        ctx->state = PORT_CLOSED;
    }
}

/**
 * @brief Checks IPv6 ICMPv6 port unreachable (type 1, code 4).
 */
static void parse_icmp_response_ipv6(udp_response_context_t *ctx, const u_char *packet,
                                     int l2_offset, uint32_t caplen)
{
    const u_char *ip_ptr6 = packet + l2_offset;
    const struct ip6_hdr *ip6;
    const struct icmp6_hdr *icmp6;

    if ((uint32_t)l2_offset + sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr) > caplen) {
        return;
    }

    ip6 = (const struct ip6_hdr *)ip_ptr6;
    if (ip6->ip6_nxt != IPPROTO_ICMPV6) {
        return;
    }

    icmp6 = (const struct icmp6_hdr *)(ip_ptr6 + sizeof(struct ip6_hdr));
    if (icmp6->icmp6_type == 1U && icmp6->icmp6_code == 4U) {
        ctx->matched = 1;
        ctx->state = PORT_CLOSED;
    }
}

/**
 * @brief pcap callback that classifies ICMP/ICMPv6 response as closed.
 */
static void packet_handler_udp(u_char *user, const struct pcap_pkthdr *hdr, const u_char *packet)
{
    udp_response_context_t *ctx = (udp_response_context_t *)user;

    if (ctx == NULL || hdr == NULL || packet == NULL || ctx->matched) {
        return;
    }

    int l2_offset = l2_offset_for_linktype(ctx->linktype, hdr->caplen);

    if (l2_offset < 0 || (uint32_t)l2_offset >= hdr->caplen) {
        return;
    }

    if (ctx->family == AF_INET) {
        parse_icmp_response_ipv4(ctx, packet, l2_offset, hdr->caplen);
    } else if (ctx->family == AF_INET6) {
        parse_icmp_response_ipv6(ctx, packet, l2_offset, hdr->caplen);
    }
}

/* ------------------------------------------------------------------ */
/*  pcap capture helpers                                              */
/* ------------------------------------------------------------------ */

/**
 * @brief Polls pcap until ICMP match or timeout.
 */
static int wait_for_icmp(pcap_t *pcap_handle, udp_response_context_t *ctx, uint32_t timeout_ms)
{
    uint64_t start = now_ms();

    if (start == 0U) {
        return -2;
    }

    while (now_ms() - start < (uint64_t)timeout_ms) {
        int dispatched = pcap_dispatch(pcap_handle, -1, packet_handler_udp, (u_char *)ctx);

        if (dispatched < 0) {
            return -2;
        }

        if (ctx->matched) {
            return (int)ctx->state;
        }

        usleep(1000U);
    }

    return -1;
}

/**
 * @brief Opens pcap handle with expected ICMP response filter.
 */
static pcap_t *open_pcap_udp(const char *interface, int family, const char *target_ip)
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
    * Filter keeps only ICMP diagnostics coming from the scanned target.
    * For IPv4, the filter also matches type/code 3/3 (port unreachable)
    * because that is the explicit "closed" signal for UDP.
    */
    if (family == AF_INET) {
        (void)snprintf(filter, sizeof(filter),
                       "icmp and src host %s and icmp[0]=3 and icmp[1]=3", target_ip);
    } else {
        /* For IPv6, parser validates ICMPv6 type/code later in packet callback. */
        (void)snprintf(filter, sizeof(filter), "icmp6 and src host %s", target_ip);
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
/*  UDP probe send                                                    */
/* ------------------------------------------------------------------ */

/**
 * @brief Sends an empty UDP datagram to the target port.
 */
static int send_udp_probe(int udp_sock, const resolved_addr_t *target, uint16_t port)
{
    if (target->family == AF_INET) {
        struct sockaddr_in dst4;

        memset(&dst4, 0, sizeof(dst4));
        memcpy(&dst4, &target->addr, sizeof(dst4));
        dst4.sin_port = htons(port);

        return (sendto(udp_sock, "", 0, 0,
                       (struct sockaddr *)&dst4, sizeof(dst4)) >= 0) ? 0 : -1;
    }

    if (target->family == AF_INET6) {
        struct sockaddr_in6 dst6;

        memset(&dst6, 0, sizeof(dst6));
        memcpy(&dst6, &target->addr, sizeof(dst6));
        dst6.sin6_port = htons(port);

        return (sendto(udp_sock, "", 0, 0,
                       (struct sockaddr *)&dst6, sizeof(dst6)) >= 0) ? 0 : -1;
    }

    return -1;
}

/* ------------------------------------------------------------------ */
/*  Public scan entry point                                           */
/* ------------------------------------------------------------------ */

/**
 * @brief Main UDP scan function that sends probe and captures response.
 */
udp_scan_result_t udp_scan_port(const char *interface, const resolved_addr_t *target,
                                uint16_t port, uint32_t timeout_ms, scan_result_t *result)
{
    int udp_sock = -1;
    pcap_t *pcap_handle = NULL;
    udp_response_context_t ctx;
    int wait_state;

    if (interface == NULL || target == NULL || result == NULL ||
        (target->family != AF_INET && target->family != AF_INET6)) {
        return UDP_SCAN_ERR_SOCKET;
    }

    memset(result, 0, sizeof(*result));
    (void)snprintf(result->ip_str, sizeof(result->ip_str), "%s", target->ip_str);
    result->family = target->family;
    result->port = port;
    result->state = PORT_OPEN;

    if (timeout_ms == 0U) {
        timeout_ms = 1U;
    }

    udp_sock = socket(target->family, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_sock < 0) {
        return UDP_SCAN_ERR_SOCKET;
    }

    pcap_handle = open_pcap_udp(interface, target->family, target->ip_str);
    if (pcap_handle == NULL) {
        close(udp_sock);
        return UDP_SCAN_ERR_PCAP;
    }

    if (send_udp_probe(udp_sock, target, port) != 0) {
        pcap_close(pcap_handle);
        close(udp_sock);
        return UDP_SCAN_ERR_SEND;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.family = target->family;
    ctx.linktype = pcap_datalink(pcap_handle);

    wait_state = wait_for_icmp(pcap_handle, &ctx, timeout_ms);
    if (wait_state == -2) {
        pcap_close(pcap_handle);
        close(udp_sock);
        return UDP_SCAN_ERR_PCAP;
    }

    if (wait_state == (int)PORT_CLOSED) {
        result->state = PORT_CLOSED;
    } else {
        /*
         * UDP usually has no positive ACK for open ports.
         * If no ICMP "port unreachable" arrives within timeout, scanner reports open
         * in this project's model (often interpreted as open|filtered in classic Nmap terms).
         */
        result->state = PORT_OPEN;
    }

    pcap_close(pcap_handle);
    close(udp_sock);
    return UDP_SCAN_OK;
}
