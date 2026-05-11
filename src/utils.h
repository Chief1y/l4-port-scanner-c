/**
 * @file utils.h
 * @author Yelysei Podolskyi (xpodol07)
 * @brief Shared utility functions header for IPK L4 port scanner
 * @version 1.0
 * @date 2026-04-04
 */

#ifndef UTILS_H
#define UTILS_H

#include <stdint.h>
#include <pcap.h>

/**
 * @brief Returns current monotonic time in milliseconds.
 */
uint64_t now_ms(void);

/**
 * @brief Returns byte offset after L2 header for given pcap link type.
 */
int l2_offset_for_linktype(int linktype, uint32_t caplen);

#endif