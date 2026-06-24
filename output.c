#include "sniffer.h"
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include <stdlib.h> // for qsort

FILE* g_log_fp = NULL;

device_freq_t g_devices[MAX_TRACKED_DEVICES];
int g_device_count = 0;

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

    printf("  [%s] %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x | %s:%u -> %s:%u",
           proto,
           pkt->src_mac[0], pkt->src_mac[1], pkt->src_mac[2], pkt->src_mac[3], pkt->src_mac[4], pkt->src_mac[5],
           pkt->dst_mac[0], pkt->dst_mac[1], pkt->dst_mac[2], pkt->dst_mac[3], pkt->dst_mac[4], pkt->dst_mac[5],
           src, pkt->src_port, dst, pkt->dst_port);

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

void track_mac(const uint8_t* mac) {
    if (!mac) return;
    // Ignore broadcast/multicast MACs
    if (mac[0] == 0xff && mac[1] == 0xff && mac[2] == 0xff && mac[3] == 0xff && mac[4] == 0xff && mac[5] == 0xff) {
        return;
    }
    // Ignore null MACs
    if (mac[0] == 0x00 && mac[1] == 0x00 && mac[2] == 0x00 && mac[3] == 0x00 && mac[4] == 0x00 && mac[5] == 0x00) {
        return;
    }

    for (int i = 0; i < g_device_count; i++) {
        if (memcmp(g_devices[i].mac, mac, 6) == 0) {
            g_devices[i].packet_count++;
            return;
        }
    }

    if (g_device_count < MAX_TRACKED_DEVICES) {
        memcpy(g_devices[g_device_count].mac, mac, 6);
        g_devices[g_device_count].packet_count = 1;
        g_device_count++;
    }
}

/* Track addr1 (receiver) and addr2 (transmitter) from any 802.11 frame.
 * Called for management frames and encrypted data frames where we have
 * no payload but can still see who is transmitting. */
void track_80211_frame_macs(const uint8_t* frame) {
    if (!frame) return;
    track_mac(frame + 4);  /* addr1 = receiver  */
    track_mac(frame + 10); /* addr2 = transmitter */
}

void packet_handler(const parsed_packet_t* pkt) {
    if (!pkt) return;

    /* Track MAC frequencies */
    track_mac(pkt->src_mac);
    track_mac(pkt->dst_mac);

    // 3. Log to packets.log
    if (g_log_fp) {
        char src_ip[32], dst_ip[32];
        snprintf(src_ip, sizeof(src_ip), "%u.%u.%u.%u",
                 pkt->src_ip & 0xFF, (pkt->src_ip >> 8) & 0xFF,
                 (pkt->src_ip >> 16) & 0xFF, (pkt->src_ip >> 24) & 0xFF);
        snprintf(dst_ip, sizeof(dst_ip), "%u.%u.%u.%u",
                 pkt->dst_ip & 0xFF, (pkt->dst_ip >> 8) & 0xFF,
                 (pkt->dst_ip >> 16) & 0xFF, (pkt->dst_ip >> 24) & 0xFF);

        const char* proto = "OTHER";
        if (pkt->protocol == PROTO_TCP)  proto = "TCP";
        if (pkt->protocol == PROTO_UDP)  proto = "UDP";
        if (pkt->protocol == PROTO_ICMP) proto = "ICMP";

        struct tm* tm_info = localtime(&pkt->timestamp);
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);

        fprintf(g_log_fp, "%s | %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x | %s %s:%u -> %s:%u | LEN: %u",
                time_str,
                pkt->src_mac[0], pkt->src_mac[1], pkt->src_mac[2],
                pkt->src_mac[3], pkt->src_mac[4], pkt->src_mac[5],
                pkt->dst_mac[0], pkt->dst_mac[1], pkt->dst_mac[2],
                pkt->dst_mac[3], pkt->dst_mac[4], pkt->dst_mac[5],
                proto, src_ip, pkt->src_port, dst_ip, pkt->dst_port,
                pkt->packet_len);

        if (pkt->url[0]) {
            fprintf(g_log_fp, " | URL: %s", pkt->url);
        }
        if (pkt->domain[0]) {
            fprintf(g_log_fp, " | DNS: %s", pkt->domain);
        }
        if (pkt->payload_strings[0]) {
            fprintf(g_log_fp, " | STR: %s", pkt->payload_strings);
        }
        fprintf(g_log_fp, "\n");
        fflush(g_log_fp);
    }
}

static int compare_devices(const void* a, const void* b) {
    const device_freq_t* da = (const device_freq_t*)a;
    const device_freq_t* db = (const device_freq_t*)b;
    return (db->packet_count - da->packet_count);
}

void print_device_report(void) {
    qsort(g_devices, g_device_count, sizeof(device_freq_t), compare_devices);

    const char* c = g_no_color ? "" : CLR_CYAN;
    const char* r = g_no_color ? "" : CLR_RESET;
    const char* y = g_no_color ? "" : CLR_YELLOW;

    printf("\n%s===========================================%s\n", c, r);
    printf("         %sDEVICE PACKET FREQUENCY%s           \n", y, r);
    printf("%s===========================================%s\n", c, r);
    printf("Rank   MAC Address         Packet Count    \n");
    printf("-------------------------------------------\n");
    for (int i = 0; i < g_device_count; i++) {
        printf("%-4d   %02x:%02x:%02x:%02x:%02x:%02x   %-12u\n",
               i + 1,
               g_devices[i].mac[0], g_devices[i].mac[1], g_devices[i].mac[2],
               g_devices[i].mac[3], g_devices[i].mac[4], g_devices[i].mac[5],
               g_devices[i].packet_count);
    }
    printf("%s===========================================%s\n", c, r);
}

void write_device_report_to_file(void) {
    FILE* fp = fopen("devices.log", "w");
    if (!fp) return;

    fprintf(fp, "===========================================\n");
    fprintf(fp, "         DEVICE PACKET FREQUENCY           \n");
    fprintf(fp, "===========================================\n");
    fprintf(fp, "Rank   MAC Address         Packet Count    \n");
    fprintf(fp, "-------------------------------------------\n");
    for (int i = 0; i < g_device_count; i++) {
        fprintf(fp, "%-4d   %02x:%02x:%02x:%02x:%02x:%02x   %-12u\n",
               i + 1,
               g_devices[i].mac[0], g_devices[i].mac[1], g_devices[i].mac[2],
               g_devices[i].mac[3], g_devices[i].mac[4], g_devices[i].mac[5],
               g_devices[i].packet_count);
    }
    fprintf(fp, "===========================================\n");
    fclose(fp);
}
