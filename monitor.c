#include "sniffer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int run_cmd(const char* cmd) {
    int rc = system(cmd);
    return (rc == 0) ? 0 : -1;
}

int setup_monitor_mode(const char* iface) {
    if (geteuid() != 0) {
        log_warn("Not running as root — cannot configure monitor mode.");
        return -1;
    }

    char cmd[512];

    /* ── Step 1: stop services that fight for the interface ─── */
    log_info("Stopping NetworkManager and wpa_supplicant...");
    run_cmd("systemctl stop NetworkManager 2>/dev/null");
    run_cmd("systemctl stop wpa_supplicant  2>/dev/null");
    run_cmd("pkill -9 wpa_supplicant        2>/dev/null");
    run_cmd("pkill -9 hostapd               2>/dev/null");
    usleep(600000); /* give services time to die */

    /* ── Step 2: bring interface down ────────────────────────── */
    snprintf(cmd, sizeof(cmd), "ip link set %s down 2>/dev/null", iface);
    if (run_cmd(cmd) != 0)
        log_warn("Could not bring %s down (continuing anyway).", iface);

    usleep(200000);

    /* ── Step 3: set monitor mode ────────────────────────────── */
    /* Try 'iw dev <iface> set type monitor' first (most reliable) */
    snprintf(cmd, sizeof(cmd), "iw dev %s set type monitor 2>/dev/null", iface);
    int ok = run_cmd(cmd);

    if (ok != 0) {
        /* fallback: legacy iwconfig */
        snprintf(cmd, sizeof(cmd), "iwconfig %s mode monitor 2>/dev/null", iface);
        ok = run_cmd(cmd);
    }

    if (ok != 0) {
        log_warn("Could not set monitor mode on %s — check driver support.", iface);
        snprintf(cmd, sizeof(cmd), "ip link set %s up 2>/dev/null", iface);
        run_cmd(cmd);
        return -1;
    }

    /* ── Step 4: bring interface back up ─────────────────────── */
    snprintf(cmd, sizeof(cmd), "ip link set %s up 2>/dev/null", iface);
    run_cmd(cmd);
    usleep(400000); /* let the interface fully initialise */

    /* ── Step 5: verify the mode actually changed ────────────── */
    snprintf(cmd, sizeof(cmd),
             "iw dev %s info 2>/dev/null | grep -q 'type monitor'", iface);
    if (run_cmd(cmd) != 0) {
        log_warn("Interface %s is still NOT in monitor mode after setup!", iface);
        log_warn("Your driver may not support monitor mode.");
        return -1;
    }

    log_info("Monitor mode confirmed on %s", iface);
    return 0;
}
