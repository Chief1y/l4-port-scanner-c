/**
 * @file tcp_scan.h
 * @author Yelysei Podolskyi (xpodol07)
 * @brief TCP SYN scanner public interface
 * @version 1.0
 * @date 2026-03-29
 */

#ifndef TCP_SCAN_H
#define TCP_SCAN_H

#include "resolve.h"

#include <stdint.h>

/**
 * @brief Port state reported by scanner.
 */
typedef enum {
    PORT_OPEN = 0,
    PORT_CLOSED,
    PORT_FILTERED
} port_state_t;

/**
 * @brief Normalized result for a scanned port.
 */
typedef struct {
    char ip_str[INET6_ADDRSTRLEN];
    int family;
    uint16_t port;
    port_state_t state;
} scan_result_t;

/**
 * @brief Return status for low-level TCP scan execution.
 */
typedef enum {
    TCP_SCAN_OK = 0,
    TCP_SCAN_ERR_SOCKET,
    TCP_SCAN_ERR_PCAP,
    TCP_SCAN_ERR_SEND
} tcp_scan_result_t;

/**
 * @brief Scan one TCP port using SYN probe and response capture.
 */
tcp_scan_result_t tcp_scan_port(
    const char *interface,
    const resolved_addr_t *target,
    uint16_t port,
    uint32_t timeout_ms,
    scan_result_t *result
);

#endif
