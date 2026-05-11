/**
 * @file resolve.c
 * @author Yelysei Podolskyi (xpodol07)
 * @brief Hostname resolution for IPK L4 port scanner
 * @version 1.0
 * @date 2026-03-29
 */

#define _POSIX_C_SOURCE 200112L

#include "resolve.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>

/**
 * @brief Resolve host into a bounded list of IPv4/IPv6 addresses.
 */
resolve_result_t resolve_host(const char *host, resolved_addr_t *addrs, size_t *count)
{
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    size_t out_count = 0;
    int gai_status;

    if (host == NULL || host[0] == '\0' || addrs == NULL || count == NULL) {
        return RESOLVE_ERR_INVALID_INPUT;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_RAW;

    gai_status = getaddrinfo(host, NULL, &hints, &results);
    if (gai_status != 0) {
        return RESOLVE_ERR_GETADDRINFO;
    }

    /* Collect only address families required and cap the output list. */
    for (struct addrinfo *it = results; it != NULL && out_count < MAX_RESOLVED_ADDRS; it = it->ai_next) {
        const void *src = NULL;

        if (it->ai_family != AF_INET && it->ai_family != AF_INET6) {
            continue;
        }
        if (it->ai_addr == NULL || (size_t)it->ai_addrlen > sizeof(addrs[out_count].addr)) {
            continue;
        }

        memset(&addrs[out_count], 0, sizeof(addrs[out_count]));
        memcpy(&addrs[out_count].addr, it->ai_addr, (size_t)it->ai_addrlen);
        addrs[out_count].family = it->ai_family;

        /* Pick proper source field for inet_ntop based on family. */
        if (it->ai_family == AF_INET) {
            const struct sockaddr_in *addr4 = (const struct sockaddr_in *)it->ai_addr;
            src = &addr4->sin_addr;
        } else {
            const struct sockaddr_in6 *addr6 = (const struct sockaddr_in6 *)it->ai_addr;
            src = &addr6->sin6_addr;
        }

        /* Skip entries that can't be converted to printable text form. */
        if (inet_ntop(it->ai_family, src, addrs[out_count].ip_str, sizeof(addrs[out_count].ip_str)) == NULL) {
            continue;
        }

        /* Skip duplicate addresses */
        int duplicate = 0;
        for (size_t d = 0; d < out_count; ++d) {
            if (addrs[d].family == it->ai_family &&
                strcmp(addrs[d].ip_str, addrs[out_count].ip_str) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate) {
            continue;
        }

        ++out_count;
    }

    freeaddrinfo(results);
    *count = out_count;

    if (out_count == 0U) {
        return RESOLVE_ERR_NO_RESULTS;
    }

    return RESOLVE_OK;
}
