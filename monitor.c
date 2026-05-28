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

    /* Bring interface down */
    snprintf(cmd, sizeof(cmd), "ip link set %s down 2>/dev/null", iface);
    run_cmd(cmd);

    /* Try iw first (modern) */
    snprintf(cmd, sizeof(cmd), "iw dev %s set monitor none 2>/dev/null", iface);
    if (run_cmd(cmd) != 0) {
        /* Fallback to iwconfig (legacy) */
        snprintf(cmd, sizeof(cmd), "iwconfig %s mode monitor 2>/dev/null", iface);
        if (run_cmd(cmd) != 0) {
            log_warn("Could not set monitor mode via iw or iwconfig.");
            /* Bring it back up anyway */
            snprintf(cmd, sizeof(cmd), "ip link set %s up 2>/dev/null", iface);
            run_cmd(cmd);
            return -1;
        }
    }

    /* Bring interface back up */
    snprintf(cmd, sizeof(cmd), "ip link set %s up 2>/dev/null", iface);
    run_cmd(cmd);

    log_info("Monitor mode set on %s", iface);
    return 0;
}
