/**
 * @file cli.c
 * @author Yelysei Podolskyi (xpodol07)
 * @brief CLI argument parsing for IPK L4 port scanner
 * @version 1.0
 * @date 2026-03-29
 */

#include "cli.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Check whether argument token looks like an option.
 */
static int is_option(const char *arg)
{
    return arg != NULL && arg[0] == '-';
}

/**
 * @brief Parse a single TCP/UDP port number in range 1..65535.
 */
static parse_result_t parse_u16(const char *text, uint16_t *value)
{
    char *end = NULL;
    unsigned long parsed = strtoul(text, &end, 10);

    if (text == NULL || text[0] == '\0' || end == text || *end != '\0') {
        return PARSE_ERR_INVALID_PORT_FORMAT;
    }
    if (parsed == 0UL || parsed > 65535UL) {
        return PARSE_ERR_INVALID_PORT_FORMAT;
    }

    *value = (uint16_t)parsed;
    return PARSE_OK;
}

/**
 * @brief Parse a port specification into an output array.
 *
 * Supported forms:
 * - single: "22"
 * - range: "1-1024"
 * - list: "22,23,24"
 */
static parse_result_t parse_ports(const char *spec, uint16_t *ports, size_t *count)
{
    char buffer[1024];
    size_t out_count = 0;

    if (spec == NULL || ports == NULL || count == NULL) {
        return PARSE_ERR_INVALID_ARGUMENT;
    }

    if (strlen(spec) >= sizeof(buffer)) {
        return PARSE_ERR_INVALID_PORT_FORMAT;
    }

    if (strchr(spec, ',') != NULL && strchr(spec, '-') != NULL) {
        return PARSE_ERR_INVALID_PORT_FORMAT;
    }

    memcpy(buffer, spec, strlen(spec) + 1U);

    /* List mode: split by comma and parse each item as a standalone port. */
    if (strchr(buffer, ',') != NULL) {
        char *token = strtok(buffer, ",");
        while (token != NULL) {
            uint16_t port = 0;
            parse_result_t result = parse_u16(token, &port);
            if (result != PARSE_OK) {
                return result;
            }
            if (out_count >= IPK_MAX_PORTS) {
                return PARSE_ERR_TOO_MANY_PORTS;
            }
            ports[out_count++] = port;
            token = strtok(NULL, ",");
        }

        if (out_count == 0U) {
            return PARSE_ERR_INVALID_PORT_FORMAT;
        }

        *count = out_count;
        return PARSE_OK;
    }

    /* Range mode: parse both bounds and generate inclusive sequence. */
    if (strchr(buffer, '-') != NULL) {
        char *dash = strchr(buffer, '-');
        uint16_t start = 0;
        uint16_t end = 0;
        parse_result_t result;

        *dash = '\0';
        result = parse_u16(buffer, &start);
        if (result != PARSE_OK) {
            return result;
        }
        result = parse_u16(dash + 1, &end);
        if (result != PARSE_OK) {
            return result;
        }
        if (start > end) {
            return PARSE_ERR_INVALID_PORT_FORMAT;
        }

        if ((size_t)(end - start + 1U) > IPK_MAX_PORTS) {
            return PARSE_ERR_TOO_MANY_PORTS;
        }

        for (uint16_t port = start; port <= end; ++port) {
            ports[out_count++] = port;
            if (port == 65535U) {
                break;
            }
        }

        *count = out_count;
        return PARSE_OK;
    }

    /* Single value mode. */
    {
        uint16_t single = 0;
        parse_result_t result = parse_u16(buffer, &single);
        if (result != PARSE_OK) {
            return result;
        }
        ports[0] = single;
        *count = 1U;
        return PARSE_OK;
    }
}

/**
 * @brief Initialize config with parser defaults.
 */
void scanner_config_init(scanner_config_t *config)
{
    if (config == NULL) {
        return;
    }

    memset(config, 0, sizeof(*config));
    config->timeout_ms = IPK_DEFAULT_TIMEOUT_MS;
    config->mode = MODE_SCAN;
}

/**
 * @brief Parse all supported CLI options and positional host value.
 */
parse_result_t parse_cli_args(int argc, char **argv, scanner_config_t *config)
{
    int has_interface = 0;
    int has_host = 0;
    int has_timeout = 0;
    int has_t = 0;
    int has_u = 0;

    if (argv == NULL || config == NULL || argc < 1) {
        return PARSE_ERR_INVALID_ARGUMENT;
    }

    scanner_config_init(config);

    /* Special assignment mode where binary called only with -i. */
    if (argc == 2 && strcmp(argv[1], "-i") == 0) {
        config->mode = MODE_LIST_INTERFACES;
        return PARSE_OK;
    }

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];

        if (arg == NULL) {
            return PARSE_ERR_INVALID_ARGUMENT;
        }

        /* Help has priority and exits parser immediately. */
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            config->mode = MODE_HELP;
            return PARSE_OK;
        }

        if (strcmp(arg, "-i") == 0) {
            if (has_interface) {
                return PARSE_ERR_DUPLICATE_OPTION;
            }
            if (i + 1 >= argc) {
                return PARSE_ERR_MISSING_VALUE;
            }
            if (is_option(argv[i + 1])) {
                return PARSE_ERR_MISSING_VALUE;
            }

            strncpy(config->interface_name, argv[i + 1], IPK_MAX_INTERFACE_LEN - 1U);
            config->interface_name[IPK_MAX_INTERFACE_LEN - 1U] = '\0';
            has_interface = 1;
            ++i;
            continue;
        }

        if (strcmp(arg, "-t") == 0) {
            parse_result_t result;

            if (has_t) {
                return PARSE_ERR_DUPLICATE_OPTION;
            }
            if (i + 1 >= argc) {
                return PARSE_ERR_MISSING_VALUE;
            }
            if (is_option(argv[i + 1])) {
                return PARSE_ERR_MISSING_VALUE;
            }

            result = parse_ports(argv[i + 1], config->tcp_ports, &config->tcp_port_count);
            if (result != PARSE_OK) {
                return result;
            }
            has_t = 1;
            ++i;
            continue;
        }

        if (strcmp(arg, "-u") == 0) {
            parse_result_t result;

            if (has_u) {
                return PARSE_ERR_DUPLICATE_OPTION;
            }
            if (i + 1 >= argc) {
                return PARSE_ERR_MISSING_VALUE;
            }
            if (is_option(argv[i + 1])) {
                return PARSE_ERR_MISSING_VALUE;
            }

            result = parse_ports(argv[i + 1], config->udp_ports, &config->udp_port_count);
            if (result != PARSE_OK) {
                return result;
            }
            has_u = 1;
            ++i;
            continue;
        }

        if (strcmp(arg, "-w") == 0) {
            char *end = NULL;
            unsigned long timeout = 0UL;

            if (has_timeout) {
                return PARSE_ERR_DUPLICATE_OPTION;
            }
            if (i + 1 >= argc) {
                return PARSE_ERR_MISSING_VALUE;
            }
            if (is_option(argv[i + 1])) {
                return PARSE_ERR_MISSING_VALUE;
            }

            timeout = strtoul(argv[i + 1], &end, 10);
            if (argv[i + 1][0] == '\0' || end == argv[i + 1] || *end != '\0') {
                return PARSE_ERR_INVALID_TIMEOUT;
            }
            if (timeout == 0UL || timeout > (unsigned long)UINT_MAX) {
                return PARSE_ERR_INVALID_TIMEOUT;
            }

            config->timeout_ms = (uint32_t)timeout;
            has_timeout = 1;
            ++i;
            continue;
        }

        if (is_option(arg)) {
            return PARSE_ERR_INVALID_ARGUMENT;
        }

        /* First non-option token is treated as HOST positional argument. */
        if (has_host) {
            return PARSE_ERR_INVALID_ARGUMENT;
        }

        strncpy(config->host, arg, IPK_MAX_HOST_LEN - 1U);
        config->host[IPK_MAX_HOST_LEN - 1U] = '\0';
        has_host = 1;
    }

    if (!has_interface) {
        return PARSE_ERR_MISSING_INTERFACE;
    }
    if (!has_host) {
        return PARSE_ERR_MISSING_HOST;
    }

    config->mode = MODE_SCAN;
    return PARSE_OK;
}

/**
 * @brief Print command usage and options summary.
 */
void print_usage(const char *program_name)
{
    const char *name = (program_name != NULL) ? program_name : "ipk-L4-scan";

    printf("Usage:\n");
    printf("  %s -i INTERFACE [-t PORTS] [-u PORTS] [-w TIMEOUT] HOST\n", name);
    printf("  %s -i\n", name);
    printf("  %s -h | --help\n\n", name);

    printf("Options:\n");
    printf("  -h, --help      Print this help and exit\n");
    printf("  -i INTERFACE    Network interface name\n");
    printf("  -t PORTS        TCP ports: 22 | 1-1024 | 22,23,24\n");
    printf("  -u PORTS        UDP ports: 22 | 1-1024 | 22,23,24\n");
    printf("  -w TIMEOUT      Timeout in milliseconds (default 1000)\n");
    printf("  HOST            Hostname or IPv4/IPv6 address\n");
}

/**
 * @brief Map parser result code to static error text.
 */
const char *parse_result_to_string(parse_result_t result)
{
    switch (result) {
    case PARSE_OK:
        return "ok";
    case PARSE_ERR_INVALID_ARGUMENT:
        return "invalid argument";
    case PARSE_ERR_MISSING_VALUE:
        return "missing value";
    case PARSE_ERR_TOO_MANY_PORTS:
        return "too many ports";
    case PARSE_ERR_INVALID_PORT_FORMAT:
        return "invalid port format";
    case PARSE_ERR_INVALID_TIMEOUT:
        return "invalid timeout";
    case PARSE_ERR_MISSING_INTERFACE:
        return "missing interface";
    case PARSE_ERR_MISSING_HOST:
        return "missing host";
    case PARSE_ERR_DUPLICATE_OPTION:
        return "duplicate option";
    default:
        return "unknown parse error";
    }
}
