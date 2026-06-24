#ifndef SNIFFER_H
#define SNIFFER_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <signal.h>
#include <pthread.h>

#include <stdio.h>

/* ── ANSI Colors ─────────────────────────────────────────────── */
#define CLR_RESET   "\x1b[0m"
#define CLR_RED     "\x1b[31m"
#define CLR_GREEN   "\x1b[32m"
#define CLR_YELLOW  "\x1b[33m"
#define CLR_BLUE    "\x1b[34m"
#define CLR_CYAN    "\x1b[36m"
#define CLR_WHITE   "\x1b[37m"

/* ── Protocol Constants ──────────────────────────────────────── */
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP  0x0806
#define ETHERTYPE_IPV6 0x86DD
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_EAPOL 0x888E

#define PROTO_ICMP 1
#define PROTO_TCP  6
#define PROTO_UDP  17

/* ── Limits ──────────────────────────────────────────────────── */
#define MAX_PACKETS       65536
#define MAX_PAYLOAD_STR   1024
#define MAX_URL           512
#define MAX_DOMAIN        256
#define MAX_WPA2_SESSIONS 32

/* ── WPA2 Session (one per client-AP pair seen in handshake) ─── */
typedef struct {
    uint8_t  ptk[64];          /* KCK(16)+KEK(16)+TK(16)+unused(16)  */
    uint8_t  tk[16];           /* Temporal Key = ptk[32..47]          */
    uint8_t  kck[16];          /* Key Confirmation Key = ptk[0..15]   */
    uint8_t  client_mac[6];
    uint8_t  ap_mac[6];
    uint8_t  anonce[32];
    uint8_t  snonce[32];
    int      handshake_state;  /* bit0=got_anonce, bit1=got_snonce    */
    int      ptk_valid;
    uint8_t  _pad[4];
} wpa2_session_t;              /* 64+16+16+6+6+32+32+4+4+4 = 184 B  */

/* ── Structs filled by Assembly ──────────────────────────────── */
typedef struct {
    uint8_t  src_mac[6];
    uint8_t  dst_mac[6];
    uint16_t ethertype;
    uint32_t payload_offset;
} eth_header_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t  protocol;
    uint16_t total_len;
    uint32_t header_len;
} ip_header_t;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  flags;
    uint32_t header_len;
    uint32_t option_len;
} tcp_header_t;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
} udp_header_t;

/* ── Parsed packet record written to JSON ────────────────────── */
typedef struct {
    char     url[MAX_URL];
    char     domain[MAX_DOMAIN];
    char     payload_strings[MAX_PAYLOAD_STR];
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    uint32_t packet_len;
    time_t   timestamp;
    uint8_t  src_mac[6];
    uint8_t  dst_mac[6];
    uint8_t  _pad2[4]; // pad to 1840 bytes
} parsed_packet_t;

/* ── Global State ────────────────────────────────────────────── */
extern volatile sig_atomic_t g_shutdown;
extern int          g_verbose;
extern int          g_no_color;
extern int          g_no_monitor;
extern char         g_interface[256];
extern char         g_output_file[512];
extern int          g_duration;        /* 0 = indefinite until Ctrl-C */

extern parsed_packet_t  g_packets[];
extern int              g_packet_count;
extern pthread_mutex_t  g_packets_mutex;

extern uint64_t g_raw_packet_count;
extern uint64_t g_non_data_count;
extern uint64_t g_protected_count;
extern uint64_t g_llc_snap_fail;
extern uint64_t g_not_ipv4;
extern uint64_t g_parse_ipv4_fail;

/* ── WPA2 Decryption State ───────────────────────────────────── */
extern char           g_ssid[64];
extern char           g_psk[64];
extern uint8_t        g_pmk[32];
extern int            g_pmk_valid;
extern wpa2_session_t g_wpa2_sessions[MAX_WPA2_SESSIONS];
extern int            g_wpa2_session_count;
extern int            g_debug;

void wpa2_debug_log_session(const char* action, const wpa2_session_t* session);
void wpa2_debug_log_decrypt_fail(int reason, const uint8_t* ap_mac, const uint8_t* cli_mac, int len);
void wpa2_debug_log_eapol(int msg_num, const uint8_t* ap_mac, const uint8_t* cli_mac, const uint8_t* nonce);
void wpa2_log_got_anonce(const uint8_t* ap_mac);
void wpa2_log_got_snonce(const uint8_t* sta_mac);
void wpa2_log_decrypt_ok(int len);


/* ── Assembly Functions (SysV AMD64 ABI) ─────────────────────── */
int      parse_ethernet(const uint8_t* frame, size_t len, eth_header_t* out);
int      parse_ipv4(const uint8_t* ip_start, size_t len, ip_header_t* out);
int      parse_tcp(const uint8_t* tcp_start, size_t len, tcp_header_t* out);
int      parse_udp(const uint8_t* udp_start, size_t len, udp_header_t* out);
int      extract_http_url(const uint8_t* payload, size_t len, char* url_buf, size_t buf_len);
int      extract_dns_query(const uint8_t* payload, size_t len, char* domain_buf, size_t buf_len);
int      extract_payload_strings(const uint8_t* payload, size_t len, char* out_buf, size_t buf_len);
uint16_t compute_packet_checksum(const uint8_t* data, size_t len);

/* ── C Module Functions ──────────────────────────────────────── */
/* monitor.c */
int  setup_monitor_mode(const char* iface);

/* capture.c */
void* capture_thread_func(void* arg);
void  stop_capture(void);

extern FILE* g_log_fp;

typedef struct {
    uint8_t  mac[6];
    uint32_t packet_count;
} device_freq_t;

#define MAX_TRACKED_DEVICES 2048
extern device_freq_t g_devices[MAX_TRACKED_DEVICES];
extern int g_device_count;

void log_info(const char* fmt, ...);
void log_warn(const char* fmt, ...);
void log_crit(const char* fmt, ...);
void packet_handler(const parsed_packet_t* pkt);
void print_packet(const parsed_packet_t* pkt);
void track_mac(const uint8_t* mac);
void track_80211_frame_macs(const uint8_t* frame);
void print_device_report(void);
void write_device_report_to_file(void);

/* json.c */
int  write_packets_to_json(const char* filepath);

/* wpa2.c */
void wpa2_init(void);
void wpa2_derive_ptk_c(wpa2_session_t* session);
int  wpa2_decrypt_ccmp_c(const uint8_t* tk,
                          const uint8_t* frame_hdr, size_t hdr_len,
                          const uint8_t* ccmp_data, size_t ccmp_len,
                          uint8_t* plaintext_out);

/* wpa2.asm */
wpa2_session_t* wpa2_find_or_create_session(const uint8_t* mac1,
                                             const uint8_t* mac2);
void  wpa2_process_eapol(const uint8_t* frame, size_t frame_len,
                          size_t mac_hdr_len, size_t llc_offset);
int   wpa2_try_decrypt_frame(const uint8_t* raw_frame, size_t frame_len,
                              size_t mac_hdr_len,
                              uint8_t* out_buf, size_t* out_ip_len);

#endif /* SNIFFER_H */
