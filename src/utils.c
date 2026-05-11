/**
 * @file utils.c
 * @author Yelysei Podolskyi (xpodol07)
 * @brief Shared utility functions for IPK L4 port scanner
 * @version 1.0
 * @date 2026-04-04
 */

#define _POSIX_C_SOURCE 200112L
#define _DEFAULT_SOURCE

#include "utils.h"

#include <net/ethernet.h>
#include <time.h>

/**
 * @brief Returns current monotonic time in milliseconds.
 */
uint64_t now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }

    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

/**
 * @brief Returns byte offset after L2 header for current pcap link type.
 */
int l2_offset_for_linktype(int linktype, uint32_t caplen)
{
    switch (linktype) {
    case DLT_EN10MB:
        return (caplen >= (uint32_t)ETH_HLEN) ? ETH_HLEN : -1;
    case DLT_LINUX_SLL:
        return (caplen >= 16U) ? 16 : -1;
#ifdef DLT_LINUX_SLL2
    case DLT_LINUX_SLL2:
        return (caplen >= 20U) ? 20 : -1;
#endif
    case DLT_RAW:
        return 0;
    default:
        return -1;
    }
}