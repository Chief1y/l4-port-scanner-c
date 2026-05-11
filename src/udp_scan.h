/**
 * @file udp_scan.h
 * @author Yelysei Podolskyi (xpodol07)
 * @brief UDP scanner public interface
 * @date 2026-03-29
 * @version 1.0
 */

#ifndef UDP_SCAN_H
#define UDP_SCAN_H

#include "tcp_scan.h"

#include <stdint.h>

/**
 * @brief Return status for low-level UDP scan execution.
 */
typedef enum {
    UDP_SCAN_OK = 0,
    UDP_SCAN_ERR_SOCKET,
    UDP_SCAN_ERR_PCAP,
    UDP_SCAN_ERR_SEND
} udp_scan_result_t;

/**
 * @brief Scan one UDP port using probe and ICMP/ICMPv6 response capture.
 */
udp_scan_result_t udp_scan_port(
    const char *interface,
    const resolved_addr_t *target,
    uint16_t port,
    uint32_t timeout_ms,
    scan_result_t *result
);

#endif
