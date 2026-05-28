#include "sniffer.h"
#include <pcap.h>

pcap_t* g_handle = NULL;
int g_datalink = -1;
uint64_t g_raw_packet_count = 0;
uint64_t g_non_data_count = 0;
uint64_t g_protected_count = 0;
uint64_t g_llc_snap_fail = 0;
uint64_t g_not_ipv4 = 0;
uint64_t g_parse_ipv4_fail = 0;
