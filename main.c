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
    printf("Usage: %s -i <interface> [OPTIONS]\n\n", prog);
    printf("Options:\n");
    printf("  -i <iface>     Network interface to capture on (required)\n");
    printf("  -o <file>      Output JSON file (default: captured_packets.json)\n");
    printf("  -d <seconds>   Capture duration in seconds (default: indefinite, Ctrl-C to stop)\n");
    printf("  -v             Verbose: print each packet to terminal as captured\n");
    printf("  --no-color     Disable ANSI color output\n");
    printf("  --no-monitor   Do not configure monitor mode (capture in managed mode)\n");
    printf("  -s <ssid>      Wi-Fi network SSID (enables WPA2 decryption in monitor mode)\n");
    printf("  -p <password>  Wi-Fi network password (use with -s)\n");
    printf("  -g, --debug    Enable verbose WPA2 decryption/handshake debugging\n");
    printf("  -h             Show this help\n");
}

/* ── Main ────────────────────────────────────────────────────── */
int main(int argc, char* argv[]) {

    /* Parse CLI args */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            strncpy(g_interface, argv[++i], sizeof(g_interface) - 1);
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            strncpy(g_output_file, argv[++i], sizeof(g_output_file) - 1);
        } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            g_duration = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-v") == 0) {
            g_verbose = 1;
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

    if (strlen(g_interface) == 0) {
        fprintf(stderr, "Error: interface is required (-i flag)\n");
        print_usage(argv[0]);
        return 1;
    }

    print_banner();
    wpa2_init();

    /* Install signal handlers */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* Set monitor mode */
    if (!g_no_monitor) {
        if (setup_monitor_mode(g_interface) != 0) {
            log_warn("Could not set monitor mode. Attempting capture anyway...");
        }
    } else {
        log_info("Monitor mode configuration skipped (managed mode).");
    }

    log_info("Interface : %s", g_interface);
    log_info("Output    : %s", g_output_file);
    if (g_pmk_valid)
        log_info("WPA2 Mode : SSID='%s' (PMK ready — will decrypt monitor traffic)", g_ssid);
    else if (g_ssid[0] != '\0')
        log_warn("WPA2 Mode : SSID provided but PMK derivation failed");
    if (g_duration > 0)
        log_info("Duration  : %d seconds", g_duration);
    else
        log_info("Duration  : indefinite (Ctrl-C to stop)");
    log_info("Capture started...\n");

    /* Launch capture thread */
    pthread_t cap_tid;
    if (pthread_create(&cap_tid, NULL, capture_thread_func, NULL) != 0) {
        log_crit("Failed to start capture thread.");
        return 1;
    }

    /* Wait for duration or signal */
    if (g_duration > 0) {
        time_t start = time(NULL);
        while (!g_shutdown && (time(NULL) - start) < g_duration) {
            usleep(100000); /* 100ms tick */
        }
        g_shutdown = 1;
        stop_capture();
    }

    /* Block until capture finishes */
    pthread_join(cap_tid, NULL);

    /* Write results */
    printf("\n");
    log_info("Capture stopped. Total packets: %d", g_packet_count);
    log_info("Writing JSON to %s ...", g_output_file);

    if (write_packets_to_json(g_output_file) == 0) {
        log_info("Done. %d packets written.", g_packet_count);
    } else {
        log_crit("Failed to write output file!");
        return 1;
    }

    pthread_mutex_destroy(&g_packets_mutex);
    return 0;
}
