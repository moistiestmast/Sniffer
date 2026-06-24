#include "sniffer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <time.h>

/* ── Global State ────────────────────────────────────────────── */
volatile sig_atomic_t g_shutdown    = 0;
int          g_verbose              = 0;
int          g_no_color             = 0;
int          g_no_monitor           = 0;
char         g_interface[256]       = "";
char         g_output_file[512]     = "captured_packets.json";
int          g_duration             = 0;
int          g_debug                = 0;

parsed_packet_t  g_packets[MAX_PACKETS];
int              g_packet_count     = 0;
pthread_mutex_t  g_packets_mutex    = PTHREAD_MUTEX_INITIALIZER;

/* ── Signal Handler ──────────────────────────────────────────── */
static void sig_handler(int sig) {
    (void)sig;
    g_shutdown = 1;
    stop_capture();
}

/* ── Banner ──────────────────────────────────────────────────── */
static void print_banner(void) {
    const char* c = g_no_color ? "" : CLR_CYAN;
    const char* r = g_no_color ? "" : CLR_RESET;
    const char* y = g_no_color ? "" : CLR_YELLOW;

    printf("%s", c);
    printf("███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗ \n");
    printf("██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗\n");
    printf("███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝\n");
    printf("╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗\n");
    printf("███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║\n");
    printf("╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝\n");
    printf("%s\n", r);
    printf("%s[!] For use on networks you own or have explicit permission to monitor.%s\n\n", y, r);
}

/* ── Usage ───────────────────────────────────────────────────── */
static void print_usage(const char* prog) {
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Options:\n");
    printf("  -i <iface>     Network interface (default: wlp4s0)\n");
    printf("  -o <file>      Output JSON file (default: captured_packets.json)\n");
    printf("  -d <seconds>   Capture duration (default: indefinite, Ctrl-C to stop)\n");
    printf("  --no-color     Disable ANSI color output\n");
    printf("  --no-monitor   Capture in managed mode (skip monitor setup)\n");
    printf("  -s <ssid>      Wi-Fi SSID (enables WPA2 decryption)\n");
    printf("  -p <password>  Wi-Fi password (use with -s)\n");
    printf("  -g, --debug    Enable WPA2 handshake debug output\n");
    printf("  -h             Show this help\n");
}

/* ── Live Device Display Thread ──────────────────────────────── */
#define DISPLAY_ROWS  20      /* max device rows shown live     */
#define REFRESH_MS    1000    /* redraw interval in ms          */

static int g_live_lines = 0;  /* lines printed by last draw     */

static void draw_device_table(void) {
    const char* c  = g_no_color ? "" : CLR_CYAN;
    const char* r  = g_no_color ? "" : CLR_RESET;
    const char* y  = g_no_color ? "" : CLR_YELLOW;
    const char* gr = g_no_color ? "" : CLR_GREEN;

    /* Snapshot under the packets mutex to keep reads consistent */
    pthread_mutex_lock(&g_packets_mutex);
    int count     = g_device_count;
    int total_pkts = g_packet_count;
    device_freq_t snap[MAX_TRACKED_DEVICES];
    if (count > 0)
        memcpy(snap, g_devices, sizeof(device_freq_t) * (size_t)count);
    pthread_mutex_unlock(&g_packets_mutex);

    /* Simple insertion sort on the snapshot */
    for (int i = 1; i < count; i++) {
        device_freq_t key = snap[i];
        int j = i - 1;
        while (j >= 0 && snap[j].packet_count < key.packet_count) {
            snap[j + 1] = snap[j];
            j--;
        }
        snap[j + 1] = key;
    }

    int show  = count < DISPLAY_ROWS ? count : DISPLAY_ROWS;
    int lines = 0;

    printf("%s╔══════╦═══════════════════╦══════════════╗%s\n", c, r); lines++;
    printf("%s║%s %-4s %s║%s %-17s %s║%s %-12s %s║%s\n",
           c, y, "Rank", c, y, "MAC Address", c, y, "Packets", c, r);  lines++;
    printf("%s╠══════╬═══════════════════╬══════════════╣%s\n", c, r); lines++;

    for (int i = 0; i < show; i++) {
        const char* col = (i == 0) ? gr : r;
        printf("%s║%s %-4d %s║%s %02x:%02x:%02x:%02x:%02x:%02x %s║%s %-12u %s║%s\n",
               c, col, i + 1, c, col,
               snap[i].mac[0], snap[i].mac[1], snap[i].mac[2],
               snap[i].mac[3], snap[i].mac[4], snap[i].mac[5],
               c, col, snap[i].packet_count, c, r);
        lines++;
    }

    if (count == 0) {
        printf("%s║%s  --  %s║%s  (no devices yet)   %s║%s  --           %s║%s\n",
               c, r, c, r, c, r, c, r);
        lines++;
    }

    printf("%s╚══════╩═══════════════════╩══════════════╝%s\n", c, r); lines++;
    printf("  %sTotal packets: %s%d%s   Devices: %s%d%s   Log: packets.log%s\n",
           c, y, total_pkts, c, y, count, c, r);
    lines++;
    printf("  %s[raw:%lu  non-data:%lu  encrypted:%lu  no-LLC:%lu  stored:%d]%s\n",
           c,
           g_raw_packet_count, g_non_data_count,
           g_protected_count, g_llc_snap_fail,
           total_pkts, r);
    lines++;

    /* WPA2 active handshake session tracking display */
    if (g_ssid[0] != '\0') {
        printf("\n  %sWPA2 Handshake Status (SSID: %s)%s\n", y, g_ssid, r); lines++;
        printf("  ---------------------------------------------------------\n"); lines++;
        
        pthread_mutex_lock(&g_packets_mutex);
        int sess_count = g_wpa2_session_count;
        wpa2_session_t sess_snap[MAX_WPA2_SESSIONS];
        if (sess_count > 0) {
            memcpy(sess_snap, g_wpa2_sessions, sizeof(wpa2_session_t) * (size_t)sess_count);
        }
        pthread_mutex_unlock(&g_packets_mutex);

        if (sess_count == 0) {
            printf("    (no active clients/sessions registered yet)\n"); lines++;
        } else {
            for (int i = 0; i < sess_count; i++) {
                const char* status = sess_snap[i].ptk_valid ? "DECRYPTING" : "Handshake Pending";
                const char* status_color = sess_snap[i].ptk_valid ? gr : y;
                printf("    Client: %02x:%02x:%02x:%02x:%02x:%02x | %s%s%s (msg bits: %d)\n",
                       sess_snap[i].client_mac[0], sess_snap[i].client_mac[1], sess_snap[i].client_mac[2],
                       sess_snap[i].client_mac[3], sess_snap[i].client_mac[4], sess_snap[i].client_mac[5],
                       status_color, status, r, sess_snap[i].handshake_state);
                lines++;
            }
        }
    }

    if (total_pkts == 0 && g_protected_count > 0) {
        printf("\n  %s💡 Tip: Encrypted packets detected but WPA2 keys are missing.%s\n", y, r); lines++;
        printf("     Please disconnect and reconnect a client on SSID \"%s\"%s\n", g_ssid, r); lines++;
        printf("     to capture the 4-way handshake (EAPOL) and begin decryption.%s\n", r); lines++;
    }

    g_live_lines = lines;
}

static void erase_live_block(void) {
    for (int i = 0; i < g_live_lines; i++)
        printf("\033[1A\033[2K");   /* move up 1 line, clear it */
}

static void* display_thread_func(void* arg) {
    (void)arg;
    g_live_lines = 0;
    draw_device_table();
    fflush(stdout);

    while (!g_shutdown) {
        usleep(REFRESH_MS * 1000);
        erase_live_block();
        draw_device_table();
        fflush(stdout);
    }

    /* Final redraw after capture stops */
    erase_live_block();
    draw_device_table();
    fflush(stdout);
    return NULL;
}

/* ── Main ────────────────────────────────────────────────────── */
int main(int argc, char* argv[]) {

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            strncpy(g_interface, argv[++i], sizeof(g_interface) - 1);
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            strncpy(g_output_file, argv[++i], sizeof(g_output_file) - 1);
        } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            g_duration = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--no-color") == 0) {
            g_no_color = 1;
        } else if (strcmp(argv[i], "--no-monitor") == 0) {
            g_no_monitor = 1;
        } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            strncpy(g_ssid, argv[++i], sizeof(g_ssid) - 1);
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            strncpy(g_psk, argv[++i], sizeof(g_psk) - 1);
        } else if (strcmp(argv[i], "-g") == 0 || strcmp(argv[i], "--debug") == 0) {
            g_debug = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (strlen(g_interface) == 0)
        strncpy(g_interface, "wlp4s0", sizeof(g_interface) - 1);

    print_banner();
    wpa2_init();

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (!g_no_monitor) {
        if (setup_monitor_mode(g_interface) != 0)
            log_warn("Could not set monitor mode. Attempting capture anyway...");
    } else {
        log_info("Monitor mode skipped (managed mode).");
    }

    log_info("Interface : %s", g_interface);
    log_info("Output    : %s", g_output_file);
    if (g_pmk_valid)
        log_info("WPA2 Mode : SSID='%s' (PMK ready)", g_ssid);
    else if (g_ssid[0] != '\0')
        log_warn("WPA2 Mode : SSID provided but PMK derivation failed");
    if (g_duration > 0)
        log_info("Duration  : %d seconds", g_duration);
    else
        log_info("Duration  : indefinite (Ctrl-C to stop)");
    log_info("Packets   : streaming silently to packets.log");
    printf("\n");   /* blank line before live table */

    g_log_fp = fopen("packets.log", "w");
    if (!g_log_fp)
        log_warn("Failed to open packets.log for writing!");

    pthread_t cap_tid;
    if (pthread_create(&cap_tid, NULL, capture_thread_func, NULL) != 0) {
        log_crit("Failed to start capture thread.");
        return 1;
    }

    pthread_t disp_tid;
    pthread_create(&disp_tid, NULL, display_thread_func, NULL);

    if (g_duration > 0) {
        time_t start = time(NULL);
        while (!g_shutdown && (time(NULL) - start) < g_duration)
            usleep(100000);
        g_shutdown = 1;
        stop_capture();
    }

    pthread_join(cap_tid,  NULL);
    pthread_join(disp_tid, NULL);

    if (g_log_fp) {
        fclose(g_log_fp);
        g_log_fp = NULL;
    }

    printf("\n");
    log_info("Capture stopped. Total packets: %d", g_packet_count);
    log_info("Writing JSON to %s ...", g_output_file);

    if (write_packets_to_json(g_output_file) == 0) {
        log_info("Done. %d packets written.", g_packet_count);
    } else {
        log_crit("Failed to write output file!");
        return 1;
    }

    write_device_report_to_file();
    log_info("Device frequency saved to devices.log");

    pthread_mutex_destroy(&g_packets_mutex);
    return 0;
}
