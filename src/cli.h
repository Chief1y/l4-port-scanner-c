/**
 * @file cli.h
 * @author Yelysei Podolskyi (xpodol07)
 * @brief Header for CLI argument parsing of IPK L4 port scanner
 * @version 1.0
 * @date 2026-03-29
 */

#ifndef CLI_H
#define CLI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IPK_MAX_PORTS 65535U
#define IPK_DEFAULT_TIMEOUT_MS 1000U
#define IPK_MAX_INTERFACE_LEN 128U
#define IPK_MAX_HOST_LEN 256U

typedef enum {
    MODE_HELP = 0,
    MODE_LIST_INTERFACES,
    MODE_SCAN
} scanner_mode_t;

/**
 * @brief CLI parser result codes.
 */
typedef enum {
    PARSE_OK = 0,
    PARSE_ERR_INVALID_ARGUMENT,
    PARSE_ERR_MISSING_VALUE,
    PARSE_ERR_TOO_MANY_PORTS,
    PARSE_ERR_INVALID_PORT_FORMAT,
    PARSE_ERR_INVALID_TIMEOUT,
    PARSE_ERR_MISSING_INTERFACE,
    PARSE_ERR_MISSING_HOST,
    PARSE_ERR_DUPLICATE_OPTION
} parse_result_t;

/**
 * @brief Parsed runtime configuration.
 */
typedef struct {
    char interface_name[IPK_MAX_INTERFACE_LEN];

    uint16_t tcp_ports[IPK_MAX_PORTS];
    size_t tcp_port_count;

    uint16_t udp_ports[IPK_MAX_PORTS];
    size_t udp_port_count;

    uint32_t timeout_ms;
    char host[IPK_MAX_HOST_LEN];

    scanner_mode_t mode;
} scanner_config_t;

/**
 * @brief Initialize config with defaults.
 */
void scanner_config_init(scanner_config_t *config);

/**
 * @brief Parse CLI args into scanner_config_t.
 */
parse_result_t parse_cli_args(int argc, char **argv, scanner_config_t *config);

/**
 * @brief Print usage text to stdout.
 */
void print_usage(const char *program_name);

/**
 * @brief Convert parse_result_t to readable text.
 */
const char *parse_result_to_string(parse_result_t result);

#endif
