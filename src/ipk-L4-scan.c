/**
 * @file ipk-L4-scan.c
 * @author Yelysei Podolskyi (xpodol07)
 * @brief Main entry point for IPK L4 port scanner
 * @version 1.0
 * @date 2026-03-29
 * 
 */

#define _DEFAULT_SOURCE

#include "cli.h"
#include "resolve.h"
#include "tcp_scan.h"
#include "udp_scan.h"

#include <sys/types.h>
#include <pcap.h>
#include <signal.h>
#include <stdio.h>

static volatile sig_atomic_t g_stop = 0;

/**
 * @brief Signal handler for graceful shutdown.
 */
static void handle_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

/**
 * @brief Lists all available network interfaces via pcap.
 */
static int list_interfaces(void)
{
    pcap_if_t *devs = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&devs, errbuf) != 0) {
        fprintf(stderr, "Failed to list interfaces: %s\n", errbuf);
        return 1;
    }

    for (pcap_if_t *dev = devs; dev != NULL; dev = dev->next) {
        printf("%s\n", dev->name);
    }

    pcap_freealldevs(devs);
    return 0;
}

/**
 * @brief Converts port_state_t enum to printable string.
 */
static const char *state_to_string(port_state_t state)
{
    switch (state) {
    case PORT_OPEN:
        return "open";
    case PORT_CLOSED:
        return "closed";
    case PORT_FILTERED:
        return "filtered";
    default:
        return "filtered";
    }
}

/**
 * @brief Scans all configured TCP and UDP ports for a single resolved address.
 */
static void scan_address(const scanner_config_t *config, const resolved_addr_t *addr)
{
    for (size_t j = 0; j < config->tcp_port_count; ++j) {
        if (g_stop) {
            return;
        }

        scan_result_t scan_result;
        tcp_scan_result_t scan_status;

        scan_status = tcp_scan_port(config->interface_name, addr,
                                    config->tcp_ports[j], config->timeout_ms,
                                    &scan_result);
        if (scan_status == TCP_SCAN_OK) {
            printf("%s %u tcp %s\n",
                   scan_result.ip_str,
                   (unsigned int)scan_result.port,
                   state_to_string(scan_result.state));
        } else {
            fprintf(stderr, "TCP scan failed for %s:%u (code %d)\n",
                    addr->ip_str,
                    (unsigned int)config->tcp_ports[j],
                    (int)scan_status);
        }
    }

    for (size_t j = 0; j < config->udp_port_count; ++j) {
        if (g_stop) {
            return;
        }

        scan_result_t scan_result;
        udp_scan_result_t scan_status;

        scan_status = udp_scan_port(config->interface_name, addr,
                                    config->udp_ports[j], config->timeout_ms,
                                    &scan_result);
        if (scan_status == UDP_SCAN_OK) {
            printf("%s %u udp %s\n",
                   scan_result.ip_str,
                   (unsigned int)scan_result.port,
                   state_to_string(scan_result.state));
        } else {
            fprintf(stderr, "UDP scan failed for %s:%u (code %d)\n",
                    addr->ip_str,
                    (unsigned int)config->udp_ports[j],
                    (int)scan_status);
        }
    }
}

/**
 * @brief Resolves the target host and scans all addresses.
 */
static int run_scan(const scanner_config_t *config)
{
    resolved_addr_t addrs[MAX_RESOLVED_ADDRS];
    size_t addr_count = 0;
    resolve_result_t resolve_result;

    if (config->tcp_port_count == 0 && config->udp_port_count == 0) {
        fprintf(stderr, "Error: at least one of -t or -u must be specified\n");
        return 1;
    }

    resolve_result = resolve_host(config->host, addrs, &addr_count);
    if (resolve_result == RESOLVE_ERR_GETADDRINFO) {
        fprintf(stderr, "Failed to resolve host: %s\n", config->host);
        return 1;
    }
    if (resolve_result == RESOLVE_ERR_NO_RESULTS) {
        fprintf(stderr, "No addresses found\n");
        return 1;
    }
    if (resolve_result != RESOLVE_OK) {
        fprintf(stderr, "Resolution error\n");
        return 1;
    }

    for (size_t i = 0; i < addr_count; ++i) {
        if (g_stop) {
            break;
        }
        scan_address(config, &addrs[i]);
    }

    return 0;
}

/**
 * @brief Main function for the L4 scanner.
 */
int main(int argc, char **argv)
{
    static scanner_config_t config;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    parse_result_t result = parse_cli_args(argc, argv, &config);

    if (result == PARSE_OK) {
        if (config.mode == MODE_HELP) {
            print_usage(argv[0]);
            return 0;
        }

        if (config.mode == MODE_LIST_INTERFACES) {
            return list_interfaces();
        }

        if (config.mode == MODE_SCAN) {
            return run_scan(&config);
        }
    }

    fprintf(stderr, "Argument parsing error: %s\n", parse_result_to_string(result));
    print_usage(argv[0]);
    return 1;
}
