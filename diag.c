/*
 * diag.c — standalone pcap diagnostic tool
 *
 * Builds independently:
 *   gcc -O0 -g -o diag diag.c -lpcap && sudo ./diag wlp4s0
 *
 * This intentionally bypasses ALL sniffer filter logic.
 * It proves or disproves whether the hardware/driver is working.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <pcap.h>

/* ────────────────────────────────────────────────────────────── */

static volatile int g_stop = 0;
static uint64_t     g_raw  = 0;

/* Datalink names */
static const char* dl_name(int dl) {
    switch (dl) {
        case 1:   return "DLT_EN10MB (Ethernet)";
        case 105: return "DLT_IEEE802_11 (raw 802.11)";
        case 127: return "DLT_IEEE802_11_RADIO (Radiotap + 802.11)";
        case 113: return "DLT_LINUX_SLL (Linux cooked)";
        default:  return "(unknown)";
    }
}

static void sig(int s) { (void)s; g_stop = 1; }

/* Called for EVERY packet pcap receives, no filtering */
static void on_any(u_char* user, const struct pcap_pkthdr* hdr,
                   const u_char* data) {
    (void)user; (void)hdr; (void)data;
    g_raw++;

    if (g_raw <= 5) {
        /* Print frame type for the first 5 packets so we see what's arriving */
        printf("  [pkt #%llu] caplen=%u  ", (unsigned long long)g_raw, hdr->caplen);

        /* If it looks like radiotap, show the 802.11 frame control field */
        if (hdr->caplen >= 4) {
            uint16_t rtlen = data[2] | ((uint16_t)data[3] << 8);
            if (hdr->caplen > rtlen + 1) {
                uint16_t fc = data[rtlen] | ((uint16_t)data[rtlen + 1] << 8);
                int type    = (fc >> 2) & 0x03;
                int subtype = (fc >> 4) & 0x0F;
                const char* tname[] = {"Mgmt", "Ctrl", "Data", "Ext"};
                printf("FC=0x%04x  type=%s(%d)  subtype=%d  protected=%s",
                       fc, tname[type], type, subtype,
                       (fc & 0x4000) ? "YES" : "no");
            }
        }
        printf("\n");
    }
}

/* ────────────────────────────────────────────────────────────── */

int main(int argc, char* argv[]) {
    const char* iface = (argc > 1) ? argv[1] : "wlp4s0";

    printf("\n=== pcap hardware diagnostic ===\n");
    printf("Interface : %s\n", iface);

    /* ── Step 1: verify iface exists ───────────────────────── */
    {
        char cmd[256];
        printf("\n[1] Interface state:\n");
        snprintf(cmd, sizeof(cmd), "iw dev %s info 2>&1 | head -20", iface);
        system(cmd);
    }

    /* ── Step 2: check monitor mode ────────────────────────── */
    {
        printf("\n[2] Mode check (iwconfig/iw):\n");
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "iw dev %s info 2>&1 | grep -E 'type|channel'", iface);
        system(cmd);
    }

    /* ── Step 3: pcap_create + pcap_set_rfmon + activate ───── */
    printf("\n[3] Opening pcap handle...\n");
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* ph = pcap_create(iface, errbuf);
    if (!ph) {
        printf("  FAIL: pcap_create: %s\n", errbuf);
        return 1;
    }
    printf("  pcap_create: OK\n");

    pcap_set_snaplen(ph, 65535);
    pcap_set_promisc(ph, 1);
    pcap_set_timeout(ph, 500);

    int rfmon_ret = pcap_set_rfmon(ph, 1);
    printf("  pcap_set_rfmon(1) returned: %d", rfmon_ret);
    if (rfmon_ret == 0)       printf("  (OK)\n");
    else if (rfmon_ret > 0)   printf("  (warning — rfmon already set or not needed)\n");
    else                      printf("  (ERROR)\n");

    int act = pcap_activate(ph);
    printf("  pcap_activate returned: %d", act);
    if (act == 0)      printf("  (OK)\n");
    else if (act > 0)  printf("  (warning: %s — continuing)\n", pcap_geterr(ph));
    else {
        printf("  (HARD ERROR: %s)\n", pcap_geterr(ph));
        printf("  >>> Hardware/driver does not support this mode on '%s'.\n", iface);
        pcap_close(ph);
        return 1;
    }

    /* ── Step 4: check datalink ─────────────────────────────── */
    int dl = pcap_datalink(ph);
    printf("\n[4] Datalink type: %d = %s\n", dl, dl_name(dl));

    if (dl != 127 && dl != 105 && dl != 1) {
        printf("  WARNING: sniffer only handles DLT 1/105/127.\n");
        printf("  Trying to set preferred datalink to 127 (radiotap)...\n");
        if (pcap_set_datalink(ph, 127) == 0)
            printf("  Switched to DLT_IEEE802_11_RADIO (127) — OK\n");
        else
            printf("  Could not switch: %s\n", pcap_geterr(ph));
        dl = pcap_datalink(ph);
        printf("  Datalink now: %d = %s\n", dl, dl_name(dl));
    }

    /* ── Step 5: pcap_stats before loop ────────────────────── */
    {
        struct pcap_stat ps;
        if (pcap_stats(ph, &ps) == 0)
            printf("\n[5] pcap_stats: recv=%u  drop=%u  ifdrop=%u\n",
                   ps.ps_recv, ps.ps_drop, ps.ps_ifdrop);
    }

    /* ── Step 6: capture loop (5 seconds, no filter) ────────── */
    printf("\n[6] Capturing raw packets for 5 seconds (no filter)...\n");
    printf("    First 5 packets will be decoded.\n\n");

    signal(SIGINT, sig);
    time_t end = time(NULL) + 5;

    while (!g_stop && time(NULL) < end) {
        int r = pcap_dispatch(ph, 64, on_any, NULL);
        if (r < 0 && r != -2) {
            printf("  pcap_dispatch error: %s\n", pcap_geterr(ph));
            break;
        }
    }

    /* ── Step 7: final stats ────────────────────────────────── */
    printf("\n[7] Results:\n");
    printf("  Raw packets delivered by pcap: %llu\n", (unsigned long long)g_raw);

    struct pcap_stat ps;
    if (pcap_stats(ph, &ps) == 0)
        printf("  pcap_stats: recv=%u  drop=%u  ifdrop=%u\n",
               ps.ps_recv, ps.ps_drop, ps.ps_ifdrop);

    if (g_raw == 0) {
        printf("\n  DIAGNOSIS: pcap opened OK but delivered ZERO packets.\n");
        printf("  Possible causes:\n");
        printf("    a) Interface not in monitor mode (check [2] above)\n");
        printf("    b) No Wi-Fi traffic on current channel — try: sudo iw dev %s set channel 6\n", iface);
        printf("    c) Driver does not support monitor mode capture\n");
        printf("    d) NetworkManager put interface back to managed while running\n");
        printf("    e) Try: sudo airmon-ng check kill && sudo airmon-ng start %s\n", iface);
    } else {
        printf("\n  DIAGNOSIS: pcap hardware layer is WORKING.\n");
        printf("  The issue is in the sniffer's packet filter logic.\n");
        printf("  If all packets showed type=Mgmt or protected=YES,\n");
        printf("  the sniffer's on_packet handler is dropping them intentionally.\n");
    }

    pcap_close(ph);

    /* ── Step 8: channel info ───────────────────────────────── */
    printf("\n[8] Current channel:\n");
    {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "iw dev %s info 2>&1", iface);
        system(cmd);
    }

    printf("\n================================\n\n");
    return 0;
}
