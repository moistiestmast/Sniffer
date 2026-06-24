#include "sniffer.h"
#include <stdio.h>
#include <string.h>

/* ── IP to dotted decimal ────────────────────────────────────── */
static void ip_str(uint32_t ip, char* buf, size_t max) {
    snprintf(buf, max, "%u.%u.%u.%u",
             ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
}

/* ── Escape a string for JSON output ─────────────────────────── */
static void json_escape(const char* src, char* dst, size_t max) {
    size_t d = 0;
    for (size_t s = 0; src[s] && d < max - 2; s++) {
        char c = src[s];
        if (c == '"' || c == '\\') {
            if (d + 2 >= max) break;
            dst[d++] = '\\'; dst[d++] = c;
        } else if (c == '\n') {
            if (d + 2 >= max) break;
            dst[d++] = '\\'; dst[d++] = 'n';
        } else if (c == '\r') {
            if (d + 2 >= max) break;
            dst[d++] = '\\'; dst[d++] = 'r';
        } else if (c == '\t') {
            if (d + 2 >= max) break;
            dst[d++] = '\\'; dst[d++] = 't';
        } else if ((unsigned char)c < 0x20) {
            /* skip other control chars */
        } else {
            dst[d++] = c;
        }
    }
    dst[d] = '\0';
}

/* ── Write all captured packets to a JSON file ───────────────── */
int write_packets_to_json(const char* filepath) {
    FILE* fp = fopen(filepath, "w");
    if (!fp) return -1;

    char src[32], dst[32];
    char esc_url[MAX_URL * 2];
    char esc_domain[MAX_DOMAIN * 2];
    char esc_payload[MAX_PAYLOAD_STR * 2];

    fprintf(fp, "{\n");
    fprintf(fp, "  \"capture_interface\": \"%s\",\n", g_interface);
    fprintf(fp, "  \"total_packets\": %d,\n", g_packet_count);
    fprintf(fp, "  \"packets\": [\n");

    for (int i = 0; i < g_packet_count; i++) {
        const parsed_packet_t* p = &g_packets[i];

        ip_str(p->src_ip, src, sizeof(src));
        ip_str(p->dst_ip, dst, sizeof(dst));
        json_escape(p->url, esc_url, sizeof(esc_url));
        json_escape(p->domain, esc_domain, sizeof(esc_domain));
        json_escape(p->payload_strings, esc_payload, sizeof(esc_payload));

        const char* proto = "OTHER";
        if (p->protocol == PROTO_TCP)  proto = "TCP";
        if (p->protocol == PROTO_UDP)  proto = "UDP";
        if (p->protocol == PROTO_ICMP) proto = "ICMP";

        fprintf(fp, "    {\n");
        fprintf(fp, "      \"timestamp\": %ld,\n",    (long)p->timestamp);
        fprintf(fp, "      \"protocol\": \"%s\",\n",  proto);
        fprintf(fp, "      \"src_mac\": \"%02x:%02x:%02x:%02x:%02x:%02x\",\n",
                p->src_mac[0], p->src_mac[1], p->src_mac[2], p->src_mac[3], p->src_mac[4], p->src_mac[5]);
        fprintf(fp, "      \"dst_mac\": \"%02x:%02x:%02x:%02x:%02x:%02x\",\n",
                p->dst_mac[0], p->dst_mac[1], p->dst_mac[2], p->dst_mac[3], p->dst_mac[4], p->dst_mac[5]);
        fprintf(fp, "      \"src_ip\": \"%s\",\n",    src);
        fprintf(fp, "      \"dst_ip\": \"%s\",\n",    dst);
        fprintf(fp, "      \"src_port\": %u,\n",      p->src_port);
        fprintf(fp, "      \"dst_port\": %u,\n",      p->dst_port);
        fprintf(fp, "      \"packet_len\": %u,\n",    p->packet_len);
        fprintf(fp, "      \"url\": \"%s\",\n",       esc_url);
        fprintf(fp, "      \"domain\": \"%s\",\n",    esc_domain);
        fprintf(fp, "      \"payload\": \"%s\"\n",    esc_payload);
        fprintf(fp, "    }%s\n", (i < g_packet_count - 1) ? "," : "");
    }

    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");
    fclose(fp);
    return 0;
}
