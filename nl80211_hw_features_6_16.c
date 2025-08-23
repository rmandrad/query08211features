// nl80211_hw_features_6_16.c — enumerate feature flags & extended features (Linux 6.16)
// Build: gcc -Wall -Wextra -O2 nl80211_hw_features_6_16.c -o nl80211-hw-features $(pkg-config --cflags --libs libnl-3.0 libnl-genl-3.0)
// Usage:
//   ./nl80211-hw-features            # list features for all phys
//   ./nl80211-hw-features -p <phy>   # only this phy index
//   ./nl80211-hw-features -i <ifname># infer phy from interface name
//   ./nl80211-hw-features -h         # help
//
// Prints (kernel headers >= 6.16):
//   - NL80211_ATTR_FEATURE_FLAGS (complete 6.16 set)
//   - NL80211_ATTR_EXT_FEATURES  (complete through SPP_AMSDU_SUPPORT)
//   - MLO capability via NL80211_ATTR_MAX_NUM_LINKS* if present
//   - Supported interface types
//   - Protocol features
//
// License: CC0 / Public Domain

#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#include <netlink/msg.h>
#include <netlink/attr.h>

#include <linux/nl80211.h>

static int nl80211_id = -1;

static const struct option long_opts[] = {
    {"phy", required_argument, 0, 'p'},
    {"ifname", required_argument, 0, 'i'},
    {"help", no_argument, 0, 'h'},
    {0, 0, 0, 0}
};

static const char *iftype_name(enum nl80211_iftype t)
{
    switch (t) {
    case NL80211_IFTYPE_ADHOC: return "IBSS";
    case NL80211_IFTYPE_STATION: return "station";
    case NL80211_IFTYPE_AP: return "AP";
    case NL80211_IFTYPE_AP_VLAN: return "AP_VLAN";
    case NL80211_IFTYPE_WDS: return "WDS";
    case NL80211_IFTYPE_MONITOR: return "monitor";
    case NL80211_IFTYPE_MESH_POINT: return "mesh point";
    case NL80211_IFTYPE_P2P_CLIENT: return "P2P-client";
    case NL80211_IFTYPE_P2P_GO: return "P2P-GO";
    case NL80211_IFTYPE_P2P_DEVICE: return "P2P-device";
    case NL80211_IFTYPE_OCB: return "OCB";
    case NL80211_IFTYPE_NAN: return "NAN";
    case NL80211_IFTYPE_UNSPECIFIED: default: return "unspecified";
    }
}

// ---------------- Feature flags (NL80211_ATTR_FEATURE_FLAGS) -----------------
// Complete for Linux 6.16; guarded by #ifdef for portability across headers.
struct feat_map { uint32_t bit; const char *name; };
static const struct feat_map feature_flags[] = {
#ifdef NL80211_FEATURE_SK_TX_STATUS
    { NL80211_FEATURE_SK_TX_STATUS, "SK_TX_STATUS" },
#endif
#ifdef NL80211_FEATURE_HT_IBSS
    { NL80211_FEATURE_HT_IBSS, "HT_IBSS" },
#endif
#ifdef NL80211_FEATURE_INACTIVITY_TIMER
    { NL80211_FEATURE_INACTIVITY_TIMER, "INACTIVITY_TIMER" },
#endif
#ifdef NL80211_FEATURE_CELL_BASE_REG_HINTS
    { NL80211_FEATURE_CELL_BASE_REG_HINTS, "CELL_BASE_REG_HINTS" },
#endif
#ifdef NL80211_FEATURE_P2P_DEVICE_NEEDS_CHANNEL
    { NL80211_FEATURE_P2P_DEVICE_NEEDS_CHANNEL, "P2P_DEVICE_NEEDS_CHANNEL" },
#endif
#ifdef NL80211_FEATURE_SAE
    { NL80211_FEATURE_SAE, "SAE" },
#endif
#ifdef NL80211_FEATURE_LOW_PRIORITY_SCAN
    { NL80211_FEATURE_LOW_PRIORITY_SCAN, "LOW_PRIORITY_SCAN" },
#endif
#ifdef NL80211_FEATURE_SCAN_FLUSH
    { NL80211_FEATURE_SCAN_FLUSH, "SCAN_FLUSH" },
#endif
#ifdef NL80211_FEATURE_AP_SCAN
    { NL80211_FEATURE_AP_SCAN, "AP_SCAN" },
#endif
#ifdef NL80211_FEATURE_VIF_TXPOWER
    { NL80211_FEATURE_VIF_TXPOWER, "VIF_TXPOWER" },
#endif
#ifdef NL80211_FEATURE_NEED_OBSS_SCAN
    { NL80211_FEATURE_NEED_OBSS_SCAN, "NEED_OBSS_SCAN" },
#endif
#ifdef NL80211_FEATURE_P2P_GO_CTWIN
    { NL80211_FEATURE_P2P_GO_CTWIN, "P2P_GO_CTWIN" },
#endif
#ifdef NL80211_FEATURE_P2P_GO_OPPPS
    { NL80211_FEATURE_P2P_GO_OPPPS, "P2P_GO_OPPPS" },
#endif
#ifdef NL80211_FEATURE_ADVERTISE_CHAN_LIMITS
    { NL80211_FEATURE_ADVERTISE_CHAN_LIMITS, "ADVERTISE_CHAN_LIMITS" },
#endif
#ifdef NL80211_FEATURE_FULL_AP_CLIENT_STATE
    { NL80211_FEATURE_FULL_AP_CLIENT_STATE, "FULL_AP_CLIENT_STATE" },
#endif
#ifdef NL80211_FEATURE_USERSPACE_MPM
    { NL80211_FEATURE_USERSPACE_MPM, "USERSPACE_MPM" },
#endif
#ifdef NL80211_FEATURE_ACTIVE_MONITOR
    { NL80211_FEATURE_ACTIVE_MONITOR, "ACTIVE_MONITOR" },
#endif
#ifdef NL80211_FEATURE_AP_MODE_CHAN_WIDTH_CHANGE
    { NL80211_FEATURE_AP_MODE_CHAN_WIDTH_CHANGE, "AP_MODE_CHAN_WIDTH_CHANGE" },
#endif
#ifdef NL80211_FEATURE_DS_PARAM_SET_IE_IN_PROBES
    { NL80211_FEATURE_DS_PARAM_SET_IE_IN_PROBES, "DS_PARAM_SET_IE_IN_PROBES" },
#endif
#ifdef NL80211_FEATURE_WFA_TPC_IE_IN_PROBES
    { NL80211_FEATURE_WFA_TPC_IE_IN_PROBES, "WFA_TPC_IE_IN_PROBES" },
#endif
#ifdef NL80211_FEATURE_QUIET
    { NL80211_FEATURE_QUIET, "QUIET" },
#endif
#ifdef NL80211_FEATURE_TX_POWER_INSERTION
    { NL80211_FEATURE_TX_POWER_INSERTION, "TX_POWER_INSERTION" },
#endif
#ifdef NL80211_FEATURE_ACKTO_ESTIMATION
    { NL80211_FEATURE_ACKTO_ESTIMATION, "ACKTO_ESTIMATION" },
#endif
#ifdef NL80211_FEATURE_STATIC_SMPS
    { NL80211_FEATURE_STATIC_SMPS, "STATIC_SMPS" },
#endif
#ifdef NL80211_FEATURE_DYNAMIC_SMPS
    { NL80211_FEATURE_DYNAMIC_SMPS, "DYNAMIC_SMPS" },
#endif
#ifdef NL80211_FEATURE_SUPPORTS_WMM_ADMISSION
    { NL80211_FEATURE_SUPPORTS_WMM_ADMISSION, "SUPPORTS_WMM_ADMISSION" },
#endif
#ifdef NL80211_FEATURE_MAC_ON_CREATE
    { NL80211_FEATURE_MAC_ON_CREATE, "MAC_ON_CREATE" },
#endif
#ifdef NL80211_FEATURE_TDLS_CHANNEL_SWITCH
    { NL80211_FEATURE_TDLS_CHANNEL_SWITCH, "TDLS_CHANNEL_SWITCH" },
#endif
#ifdef NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR
    { NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR, "SCAN_RANDOM_MAC_ADDR" },
#endif
#ifdef NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR
    { NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR, "SCHED_SCAN_RANDOM_MAC_ADDR" },
#endif
#ifdef NL80211_FEATURE_ND_RANDOM_MAC_ADDR
    { NL80211_FEATURE_ND_RANDOM_MAC_ADDR, "ND_RANDOM_MAC_ADDR" },
#endif
    { 0, NULL } // sentinel to avoid empty array on older headers
};

// --------------- Extended features (NL80211_ATTR_EXT_FEATURES) ---------------
// Complete mapping for Linux 6.16; ensure array has a fixed size to avoid
// zero-sized array errors when building against older headers.
#ifndef NUM_NL80211_EXT_FEATURES
#define NUM_NL80211_EXT_FEATURES 256
#endif
static const char *const ext_feature_names[NUM_NL80211_EXT_FEATURES] = {
#ifdef NL80211_EXT_FEATURE_VHT_IBSS
    [NL80211_EXT_FEATURE_VHT_IBSS] = "VHT_IBSS",
#endif
#ifdef NL80211_EXT_FEATURE_RRM
    [NL80211_EXT_FEATURE_RRM] = "RRM",
#endif
#ifdef NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER
    [NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER] = "MU_MIMO_AIR_SNIFFER",
#endif
#ifdef NL80211_EXT_FEATURE_SCAN_START_TIME
    [NL80211_EXT_FEATURE_SCAN_START_TIME] = "SCAN_START_TIME",
#endif
#ifdef NL80211_EXT_FEATURE_BSS_PARENT_TSF
    [NL80211_EXT_FEATURE_BSS_PARENT_TSF] = "BSS_PARENT_TSF",
#endif
#ifdef NL80211_EXT_FEATURE_SET_SCAN_DWELL
    [NL80211_EXT_FEATURE_SET_SCAN_DWELL] = "SET_SCAN_DWELL",
#endif
#ifdef NL80211_EXT_FEATURE_BEACON_RATE_LEGACY
    [NL80211_EXT_FEATURE_BEACON_RATE_LEGACY] = "BEACON_RATE_LEGACY",
#endif
#ifdef NL80211_EXT_FEATURE_BEACON_RATE_HT
    [NL80211_EXT_FEATURE_BEACON_RATE_HT] = "BEACON_RATE_HT",
#endif
#ifdef NL80211_EXT_FEATURE_BEACON_RATE_VHT
    [NL80211_EXT_FEATURE_BEACON_RATE_VHT] = "BEACON_RATE_VHT",
#endif
#ifdef NL80211_EXT_FEATURE_FILS_STA
    [NL80211_EXT_FEATURE_FILS_STA] = "FILS_STA",
#endif
#ifdef NL80211_EXT_FEATURE_MGMT_TX_RANDOM_TA
    [NL80211_EXT_FEATURE_MGMT_TX_RANDOM_TA] = "MGMT_TX_RANDOM_TA",
#endif
#ifdef NL80211_EXT_FEATURE_MGMT_TX_RANDOM_TA_CONNECTED
    [NL80211_EXT_FEATURE_MGMT_TX_RANDOM_TA_CONNECTED] = "MGMT_TX_RANDOM_TA_CONNECTED",
#endif
#ifdef NL80211_EXT_FEATURE_SCHED_SCAN_RELATIVE_RSSI
    [NL80211_EXT_FEATURE_SCHED_SCAN_RELATIVE_RSSI] = "SCHED_SCAN_RELATIVE_RSSI",
#endif
#ifdef NL80211_EXT_FEATURE_CQM_RSSI_LIST
    [NL80211_EXT_FEATURE_CQM_RSSI_LIST] = "CQM_RSSI_LIST",
#endif
#ifdef NL80211_EXT_FEATURE_FILS_SK_OFFLOAD
    [NL80211_EXT_FEATURE_FILS_SK_OFFLOAD] = "FILS_SK_OFFLOAD",
#endif
#ifdef NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK
    [NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK] = "4WAY_HANDSHAKE_STA_PSK",
#endif
#ifdef NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_1X
    [NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_1X] = "4WAY_HANDSHAKE_STA_1X",
#endif
#ifdef NL80211_EXT_FEATURE_FILS_MAX_CHANNEL_TIME
    [NL80211_EXT_FEATURE_FILS_MAX_CHANNEL_TIME] = "FILS_MAX_CHANNEL_TIME",
#endif
#ifdef NL80211_EXT_FEATURE_ACCEPT_BCAST_PROBE_RESP
    [NL80211_EXT_FEATURE_ACCEPT_BCAST_PROBE_RESP] = "ACCEPT_BCAST_PROBE_RESP",
#endif
#ifdef NL80211_EXT_FEATURE_OCE_PROBE_REQ_HIGH_TX_RATE
    [NL80211_EXT_FEATURE_OCE_PROBE_REQ_HIGH_TX_RATE] = "OCE_PROBE_REQ_HIGH_TX_RATE",
#endif
#ifdef NL80211_EXT_FEATURE_OCE_PROBE_REQ_DEFERRAL_SUPPRESSION
    [NL80211_EXT_FEATURE_OCE_PROBE_REQ_DEFERRAL_SUPPRESSION] = "OCE_PROBE_REQ_DEFERRAL_SUPPRESSION",
#endif
#ifdef NL80211_EXT_FEATURE_MFP_OPTIONAL
    [NL80211_EXT_FEATURE_MFP_OPTIONAL] = "MFP_OPTIONAL",
#endif
#ifdef NL80211_EXT_FEATURE_LOW_SPAN_SCAN
    [NL80211_EXT_FEATURE_LOW_SPAN_SCAN] = "LOW_SPAN_SCAN",
#endif
#ifdef NL80211_EXT_FEATURE_LOW_POWER_SCAN
    [NL80211_EXT_FEATURE_LOW_POWER_SCAN] = "LOW_POWER_SCAN",
#endif
#ifdef NL80211_EXT_FEATURE_HIGH_ACCURACY_SCAN
    [NL80211_EXT_FEATURE_HIGH_ACCURACY_SCAN] = "HIGH_ACCURACY_SCAN",
#endif
#ifdef NL80211_EXT_FEATURE_DFS_OFFLOAD
    [NL80211_EXT_FEATURE_DFS_OFFLOAD] = "DFS_OFFLOAD",
#endif
#ifdef NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211
    [NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211] = "CONTROL_PORT_OVER_NL80211",
#endif
#ifdef NL80211_EXT_FEATURE_ACK_SIGNAL_SUPPORT
    [NL80211_EXT_FEATURE_ACK_SIGNAL_SUPPORT] = "ACK_SIGNAL_SUPPORT",
#endif
#ifdef NL80211_EXT_FEATURE_DATA_ACK_SIGNAL_SUPPORT
    [NL80211_EXT_FEATURE_DATA_ACK_SIGNAL_SUPPORT] = "DATA_ACK_SIGNAL_SUPPORT",
#endif
#ifdef NL80211_EXT_FEATURE_TXQS
    [NL80211_EXT_FEATURE_TXQS] = "TXQS",
#endif
#ifdef NL80211_EXT_FEATURE_SCAN_RANDOM_SN
    [NL80211_EXT_FEATURE_SCAN_RANDOM_SN] = "SCAN_RANDOM_SN",
#endif
#ifdef NL80211_EXT_FEATURE_SCAN_MIN_PREQ_CONTENT
    [NL80211_EXT_FEATURE_SCAN_MIN_PREQ_CONTENT] = "SCAN_MIN_PREQ_CONTENT",
#endif
#ifdef NL80211_EXT_FEATURE_CAN_REPLACE_PTK0
    [NL80211_EXT_FEATURE_CAN_REPLACE_PTK0] = "CAN_REPLACE_PTK0",
#endif
#ifdef NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER
    [NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER] = "ENABLE_FTM_RESPONDER",
#endif
#ifdef NL80211_EXT_FEATURE_AIRTIME_FAIRNESS
    [NL80211_EXT_FEATURE_AIRTIME_FAIRNESS] = "AIRTIME_FAIRNESS",
#endif
#ifdef NL80211_EXT_FEATURE_AP_PMKSA_CACHING
    [NL80211_EXT_FEATURE_AP_PMKSA_CACHING] = "AP_PMKSA_CACHING",
#endif
#ifdef NL80211_EXT_FEATURE_SCHED_SCAN_BAND_SPECIFIC_RSSI_THOLD
    [NL80211_EXT_FEATURE_SCHED_SCAN_BAND_SPECIFIC_RSSI_THOLD] = "SCHED_SCAN_BAND_SPECIFIC_RSSI_THOLD",
#endif
#ifdef NL80211_EXT_FEATURE_EXT_KEY_ID
    [NL80211_EXT_FEATURE_EXT_KEY_ID] = "EXT_KEY_ID",
#endif
#ifdef NL80211_EXT_FEATURE_STA_TX_PWR
    [NL80211_EXT_FEATURE_STA_TX_PWR] = "STA_TX_PWR",
#endif
#ifdef NL80211_EXT_FEATURE_SAE_OFFLOAD
    [NL80211_EXT_FEATURE_SAE_OFFLOAD] = "SAE_OFFLOAD",
#endif
#ifdef NL80211_EXT_FEATURE_VLAN_OFFLOAD
    [NL80211_EXT_FEATURE_VLAN_OFFLOAD] = "VLAN_OFFLOAD",
#endif
#ifdef NL80211_EXT_FEATURE_AQL
    [NL80211_EXT_FEATURE_AQL] = "AQL",
#endif
#ifdef NL80211_EXT_FEATURE_BEACON_PROTECTION
    [NL80211_EXT_FEATURE_BEACON_PROTECTION] = "BEACON_PROTECTION",
#endif
#ifdef NL80211_EXT_FEATURE_CONTROL_PORT_NO_PREAUTH
    [NL80211_EXT_FEATURE_CONTROL_PORT_NO_PREAUTH] = "CONTROL_PORT_NO_PREAUTH",
#endif
#ifdef NL80211_EXT_FEATURE_PROTECTED_TWT
    [NL80211_EXT_FEATURE_PROTECTED_TWT] = "PROTECTED_TWT",
#endif
#ifdef NL80211_EXT_FEATURE_DEL_IBSS_STA
    [NL80211_EXT_FEATURE_DEL_IBSS_STA] = "DEL_IBSS_STA",
#endif
#ifdef NL80211_EXT_FEATURE_MULTICAST_REGISTRATIONS
    [NL80211_EXT_FEATURE_MULTICAST_REGISTRATIONS] = "MULTICAST_REGISTRATIONS",
#endif
#ifdef NL80211_EXT_FEATURE_BEACON_PROTECTION_CLIENT
    [NL80211_EXT_FEATURE_BEACON_PROTECTION_CLIENT] = "BEACON_PROTECTION_CLIENT",
#endif
#ifdef NL80211_EXT_FEATURE_SCAN_FREQ_KHZ
    [NL80211_EXT_FEATURE_SCAN_FREQ_KHZ] = "SCAN_FREQ_KHZ",
#endif
#ifdef NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211_TX_STATUS
    [NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211_TX_STATUS] = "CONTROL_PORT_OVER_NL80211_TX_STATUS",
#endif
#ifdef NL80211_EXT_FEATURE_OPERATING_CHANNEL_VALIDATION
    [NL80211_EXT_FEATURE_OPERATING_CHANNEL_VALIDATION] = "OPERATING_CHANNEL_VALIDATION",
#endif
#ifdef NL80211_EXT_FEATURE_4WAY_HANDSHAKE_AP_PSK
    [NL80211_EXT_FEATURE_4WAY_HANDSHAKE_AP_PSK] = "4WAY_HANDSHAKE_AP_PSK",
#endif
#ifdef NL80211_EXT_FEATURE_SAE_OFFLOAD_AP
    [NL80211_EXT_FEATURE_SAE_OFFLOAD_AP] = "SAE_OFFLOAD_AP",
#endif
#ifdef NL80211_EXT_FEATURE_FILS_DISCOVERY
    [NL80211_EXT_FEATURE_FILS_DISCOVERY] = "FILS_DISCOVERY",
#endif
#ifdef NL80211_EXT_FEATURE_UNSOL_BCAST_PROBE_RESP
    [NL80211_EXT_FEATURE_UNSOL_BCAST_PROBE_RESP] = "UNSOL_BCAST_PROBE_RESP",
#endif
#ifdef NL80211_EXT_FEATURE_BEACON_RATE_HE
    [NL80211_EXT_FEATURE_BEACON_RATE_HE] = "BEACON_RATE_HE",
#endif
#ifdef NL80211_EXT_FEATURE_SECURE_LTF
    [NL80211_EXT_FEATURE_SECURE_LTF] = "SECURE_LTF",
#endif
#ifdef NL80211_EXT_FEATURE_SECURE_RTT
    [NL80211_EXT_FEATURE_SECURE_RTT] = "SECURE_RTT",
#endif
#ifdef NL80211_EXT_FEATURE_PROT_RANGE_NEGO_AND_MEASURE
    [NL80211_EXT_FEATURE_PROT_RANGE_NEGO_AND_MEASURE] = "PROT_RANGE_NEGO_AND_MEASURE",
#endif
#ifdef NL80211_EXT_FEATURE_BSS_COLOR
    [NL80211_EXT_FEATURE_BSS_COLOR] = "BSS_COLOR",
#endif
#ifdef NL80211_EXT_FEATURE_FILS_CRYPTO_OFFLOAD
    [NL80211_EXT_FEATURE_FILS_CRYPTO_OFFLOAD] = "FILS_CRYPTO_OFFLOAD",
#endif
#ifdef NL80211_EXT_FEATURE_RADAR_BACKGROUND
    [NL80211_EXT_FEATURE_RADAR_BACKGROUND] = "RADAR_BACKGROUND",
#endif
#ifdef NL80211_EXT_FEATURE_POWERED_ADDR_CHANGE
    [NL80211_EXT_FEATURE_POWERED_ADDR_CHANGE] = "POWERED_ADDR_CHANGE",
#endif
#ifdef NL80211_EXT_FEATURE_PUNCT
    [NL80211_EXT_FEATURE_PUNCT] = "PUNCT",
#endif
#ifdef NL80211_EXT_FEATURE_SECURE_NAN
    [NL80211_EXT_FEATURE_SECURE_NAN] = "SECURE_NAN",
#endif
#ifdef NL80211_EXT_FEATURE_AUTH_AND_DEAUTH_RANDOM_TA
    [NL80211_EXT_FEATURE_AUTH_AND_DEAUTH_RANDOM_TA] = "AUTH_AND_DEAUTH_RANDOM_TA",
#endif
#ifdef NL80211_EXT_FEATURE_OWE_OFFLOAD
    [NL80211_EXT_FEATURE_OWE_OFFLOAD] = "OWE_OFFLOAD",
#endif
#ifdef NL80211_EXT_FEATURE_OWE_OFFLOAD_AP
    [NL80211_EXT_FEATURE_OWE_OFFLOAD_AP] = "OWE_OFFLOAD_AP",
#endif
#ifdef NL80211_EXT_FEATURE_DFS_CONCURRENT
    [NL80211_EXT_FEATURE_DFS_CONCURRENT] = "DFS_CONCURRENT",
#endif
#ifdef NL80211_EXT_FEATURE_SPP_AMSDU_SUPPORT
    [NL80211_EXT_FEATURE_SPP_AMSDU_SUPPORT] = "SPP_AMSDU_SUPPORT",
#endif
};

static void print_feature_flags(uint32_t flags)
{
    printf("  feature-flags: 0x%08x\n", flags);
    for (const struct feat_map *p = feature_flags; p->name; ++p) {
        if (flags & p->bit)
            printf("    - %s\n", p->name);
    }
}

static void print_ext_features_attr(struct nlattr *attr)
{
    int rem; struct nlattr *cur; unsigned idx = 0;
    printf("  ext-features:\n");
    nla_for_each_nested(cur, attr, rem) {
        uint8_t byte = nla_get_u8(cur);
        for (int b = 0; b < 8; b++, idx++) {
            if (byte & (1 << b)) {
                const char *name = NULL;
                if (idx < NUM_NL80211_EXT_FEATURES)
                    name = ext_feature_names[idx];
                if (name) printf("    - %s (bit %u)\n", name, idx);
                else      printf("    - EXT_FEATURE_%u\n", idx);
            }
        }
    }
}

static void print_supported_iftypes(struct nlattr *attr)
{
    int rem; struct nlattr *cur;
    printf("  supported-iftypes:\n");
    nla_for_each_nested(cur, attr, rem) {
        int t = nla_type(cur);
        if (t <= NL80211_IFTYPE_MAX) printf("    - %s\n", iftype_name((enum nl80211_iftype)t));
        else                         printf("    - iftype(%d)\n", t);
    }
}

#ifdef NL80211_ATTR_PROTOCOL_FEATURES
static void print_protocol_features(uint32_t pf)
{
    printf("  protocol-features: 0x%08x\n", pf);
#ifdef NL80211_PROTOCOL_FEATURE_SPLIT_WIPHY_DUMP
    if (pf & NL80211_PROTOCOL_FEATURE_SPLIT_WIPHY_DUMP)
        printf("    - SPLIT_WIPHY_DUMP\n");
#endif
}
#endif

static int wiphy_dump_handler(struct nl_msg *msg, void *arg)
{
    (void)arg;
    struct nlattr *attrs[NL80211_ATTR_MAX + 1] = {0};
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));

    nla_parse(attrs, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
              genlmsg_attrlen(gnlh, 0), NULL);

    if (attrs[NL80211_ATTR_WIPHY]) {
        uint32_t phy = nla_get_u32(attrs[NL80211_ATTR_WIPHY]);
        const char *name = attrs[NL80211_ATTR_WIPHY_NAME] ? nla_get_string(attrs[NL80211_ATTR_WIPHY_NAME]) : NULL;
        if (name) printf("\nphy#%u (%s)\n", phy, name);
        else      printf("\nphy#%u\n", phy);
    }

    if (attrs[NL80211_ATTR_SUPPORTED_IFTYPES])
        print_supported_iftypes(attrs[NL80211_ATTR_SUPPORTED_IFTYPES]);

#ifdef NL80211_ATTR_PROTOCOL_FEATURES
    if (attrs[NL80211_ATTR_PROTOCOL_FEATURES])
        print_protocol_features(nla_get_u32(attrs[NL80211_ATTR_PROTOCOL_FEATURES]));
#endif

    if (attrs[NL80211_ATTR_FEATURE_FLAGS])
        print_feature_flags(nla_get_u32(attrs[NL80211_ATTR_FEATURE_FLAGS]));

    if (attrs[NL80211_ATTR_EXT_FEATURES])
        print_ext_features_attr(attrs[NL80211_ATTR_EXT_FEATURES]);

    // MLO support is NOT an ext-feature bit; look for explicit caps
#ifdef NL80211_ATTR_MAX_NUM_LINKS
    if (attrs[NL80211_ATTR_MAX_NUM_LINKS]) {
        printf("  MLO: supported (max_links=%u)\n", nla_get_u8(attrs[NL80211_ATTR_MAX_NUM_LINKS]));
    }
#endif
#ifdef NL80211_ATTR_MAX_NUM_MLO_LINKS
    if (attrs[NL80211_ATTR_MAX_NUM_MLO_LINKS]) {
        printf("  MLO: supported (max_links=%u)\n", nla_get_u8(attrs[NL80211_ATTR_MAX_NUM_MLO_LINKS]));
    }
#endif

    return NL_OK;
}

static int error_handler(struct sockaddr_nl *nla, struct nlmsgerr *err, void *arg)
{
    (void)nla; int *ret = arg; *ret = err->error; return NL_STOP;
}
static int finish_handler(struct nl_msg *msg, void *arg)
{ (void)msg; int *ret = arg; *ret = 0; return NL_SKIP; }
static int ack_handler(struct nl_msg *msg, void *arg)
{ (void)msg; int *ret = arg; *ret = 0; return NL_STOP; }

static int do_get_wiphy(struct nl_sock *sk, int ifidx, int phy)
{
    int rc = -1; int done = 1; struct nl_msg *msg = nlmsg_alloc();
    if (!msg) { fprintf(stderr, "nlmsg_alloc failed\n"); return -ENOMEM; }

    void *hdr = genlmsg_put(msg, 0, 0, nl80211_id, 0, NLM_F_REQUEST | NLM_F_DUMP,
                            NL80211_CMD_GET_WIPHY, 0);
    if (!hdr) { fprintf(stderr, "genlmsg_put failed\n"); nlmsg_free(msg); return -ENOBUFS; }

    if (ifidx > 0) NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, (uint32_t)ifidx);
    if (phy >= 0)  NLA_PUT_U32(msg, NL80211_ATTR_WIPHY,   (uint32_t)phy);

    rc = nl_send_auto(sk, msg);
    if (rc < 0) { fprintf(stderr, "nl_send_auto: %s\n", nl_geterror(rc)); nlmsg_free(msg); return rc; }

    struct nl_cb *cb = nl_cb_alloc(NL_CB_DEFAULT);
    if (!cb) { fprintf(stderr, "nl_cb_alloc failed\n"); nlmsg_free(msg); return -ENOMEM; }
    nl_cb_set(cb, NL_CB_VALID,  NL_CB_CUSTOM, wiphy_dump_handler, NULL);
    nl_cb_err(cb, NL_CB_CUSTOM, error_handler, &done);
    nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, finish_handler, &done);
    nl_cb_set(cb, NL_CB_ACK,    NL_CB_CUSTOM, ack_handler, &done);

    while (done > 0) {
        int res = nl_recvmsgs(sk, cb);
        if (res < 0) { fprintf(stderr, "nl_recvmsgs: %s\n", nl_geterror(res)); break; }
    }

nla_put_failure:
    nl_cb_put(cb);
    nlmsg_free(msg);
    return done;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [-p phy] [-i ifname] [-h]\n\n"
        "List nl80211 hardware features (feature flags + extended features).\n",
        prog);
}

int main(int argc, char **argv)
{
    int phy = -1; int ifidx = 0; int opt;
    while ((opt = getopt_long(argc, argv, "p:i:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'p': phy = atoi(optarg); break;
        case 'i': ifidx = if_nametoindex(optarg); if (!ifidx) { perror("if_nametoindex"); return 2; } break;
        case 'h': default: usage(argv[0]); return opt == 'h' ? 0 : 1;
        }
    }

    struct nl_sock *sk = nl_socket_alloc();
    if (!sk) { fprintf(stderr, "nl_socket_alloc failed\n"); return 1; }
    if (genl_connect(sk)) { fprintf(stderr, "genl_connect failed\n"); nl_socket_free(sk); return 1; }

    nl80211_id = genl_ctrl_resolve(sk, NL80211_GENL_NAME);
    if (nl80211_id < 0) { fprintf(stderr, "genl_ctrl_resolve(nl80211): %s\n", nl_geterror(nl80211_id)); nl_socket_free(sk); return 1; }

    int err = do_get_wiphy(sk, ifidx, phy);
    nl_socket_free(sk);
    return err ? 1 : 0;
}