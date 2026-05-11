/**
 * @file resolve.h
 * @author Yelysei Podolskyi (xpodol07)
 * @brief Header for hostname resolution in IPK L4 port scanner
 * @version 1.0
 * @date 2026-03-29
 */

#ifndef RESOLVE_H
#define RESOLVE_H

#include <arpa/inet.h>
#include <stddef.h>
#include <sys/socket.h>

#define MAX_RESOLVED_ADDRS 32U

/**
 * @brief Single resolved host address entry.
 */
typedef struct {
    struct sockaddr_storage addr;
    int family;
    char ip_str[INET6_ADDRSTRLEN];
} resolved_addr_t;

/**
 * @brief Result codes returned by host resolver.
 */
typedef enum {
    RESOLVE_OK = 0,
    RESOLVE_ERR_INVALID_INPUT,
    RESOLVE_ERR_GETADDRINFO,
    RESOLVE_ERR_NO_RESULTS
} resolve_result_t;

/**
 * @brief Resolve host string into IPv4/IPv6 address list.
 */
resolve_result_t resolve_host(const char *host, resolved_addr_t *addrs, size_t *count);

#endif
