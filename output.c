#include "sniffer.h"
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

void log_info(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    if (!g_no_color) printf("%s[*]%s ", CLR_CYAN, CLR_RESET);
    else printf("[*] ");
    vprintf(fmt, ap); putchar('\n');
    va_end(ap);
}

void log_warn(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    if (!g_no_color) printf("%s[!]%s ", CLR_YELLOW, CLR_RESET);
    else printf("[!] ");
    vprintf(fmt, ap); putchar('\n');
    va_end(ap);
}

void log_crit(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    if (!g_no_color) printf("%s[CRITICAL]%s ", CLR_RED, CLR_RESET);
    else printf("[CRITICAL] ");
    vprintf(fmt, ap); putchar('\n');
    va_end(ap);
}

void print_packet(const parsed_packet_t* pkt) {
    char src[32], dst[32];
    snprintf(src, sizeof(src), "%u.%u.%u.%u",
             pkt->src_ip & 0xFF, (pkt->src_ip >> 8) & 0xFF,
             (pkt->src_ip >> 16) & 0xFF, (pkt->src_ip >> 24) & 0xFF);
    snprintf(dst, sizeof(dst), "%u.%u.%u.%u",
             pkt->dst_ip & 0xFF, (pkt->dst_ip >> 8) & 0xFF,
             (pkt->dst_ip >> 16) & 0xFF, (pkt->dst_ip >> 24) & 0xFF);

    const char* proto = "???";
    if (pkt->protocol == PROTO_TCP)  proto = "TCP";
    if (pkt->protocol == PROTO_UDP)  proto = "UDP";
    if (pkt->protocol == PROTO_ICMP) proto = "ICMP";

    printf("  [%s] %s:%u -> %s:%u", proto, src, pkt->src_port, dst, pkt->dst_port);

    if (pkt->url[0])
        printf(" | %sURL: %s%s", g_no_color ? "" : CLR_GREEN, pkt->url, g_no_color ? "" : CLR_RESET);
    if (pkt->domain[0])
        printf(" | %sDNS: %s%s", g_no_color ? "" : CLR_GREEN, pkt->domain, g_no_color ? "" : CLR_RESET);
    if (pkt->payload_strings[0]) {
        char preview[80];
        strncpy(preview, pkt->payload_strings, sizeof(preview) - 1);
        preview[sizeof(preview) - 1] = '\0';
        printf(" | %s", preview);
    }
    putchar('\n');
}
