// nl80211_hw_features_dump.c
// Build (desktop):
//   gcc -Wall -Wextra -Wpedantic -std=c11 -O2 -I/usr/include/libnl3 \
//       nl80211_hw_features_dump.c -o nl80211-hw-features -lnl-genl-3 -lnl-3
// Build (OpenWrt SDK):
//   $(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra \
//       -I$(STAGING_DIR)/usr/include/libnl-tiny \
//       nl80211_hw_features_dump.c -o nl80211-hw-features \
//       $(TARGET_LDFLAGS) -lnl-tiny
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#include <netlink/msg.h>
#include <netlink/attr.h>
#include <linux/nl80211.h>

/* Debug toggle: runtime-controlled. Set env NL_HW_FEATURES_DEBUG=1 to enable */
static int g_debug_ext_features = 0;

/* Debug toggle: set to 1 to print raw ext-feature bytes and merge info to stderr */
/* Removed compile-time DEBUG_EXT_FEATURES */

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#endif

/* Fallbacks so we work with older SDK headers */
#ifndef NL80211_ATTR_EXT_FEATURES
#define NL80211_ATTR_EXT_FEATURES 217 /* upstream value */
#endif
#ifndef NL80211_ATTR_SPLIT_WIPHY_DUMP
#define NL80211_ATTR_SPLIT_WIPHY_DUMP 174 /* upstream value */
#endif
/* Parse with a very large maxtype so new attrs aren't dropped */
#ifndef MA_NL80211
#define MA_NL80211 1024
#endif

/* ---------- Pretty names ---------- */

/* Feature flags (u32 bitfield) */
struct feat_map { uint32_t bit; const char *name; };
static const struct feat_map feature_flags_map[] = {
    { NL80211_FEATURE_SK_TX_STATUS,               "SK_TX_STATUS" },
    { NL80211_FEATURE_HT_IBSS,                    "HT_IBSS" },
    { NL80211_FEATURE_INACTIVITY_TIMER,           "INACTIVITY_TIMER" },
    { NL80211_FEATURE_CELL_BASE_REG_HINTS,        "CELL_BASE_REG_HINTS" },
    { NL80211_FEATURE_SAE,                        "SAE" },
    { NL80211_FEATURE_LOW_PRIORITY_SCAN,          "LOW_PRIORITY_SCAN" },
    { NL80211_FEATURE_SCAN_FLUSH,                 "SCAN_FLUSH" },
    { NL80211_FEATURE_AP_SCAN,                    "AP_SCAN" },
    { NL80211_FEATURE_VIF_TXPOWER,                "VIF_TXPOWER" },
    { NL80211_FEATURE_NEED_OBSS_SCAN,             "NEED_OBSS_SCAN" },
    { NL80211_FEATURE_P2P_GO_CTWIN,               "P2P_GO_CTWIN" },
    { NL80211_FEATURE_P2P_GO_OPPPS,               "P2P_GO_OPPPS" },
    { NL80211_FEATURE_ADVERTISE_CHAN_LIMITS,      "ADVERTISE_CHAN_LIMITS" },
    { NL80211_FEATURE_FULL_AP_CLIENT_STATE,       "FULL_AP_CLIENT_STATE" },
    { NL80211_FEATURE_USERSPACE_MPM,              "USERSPACE_MPM" },
    { NL80211_FEATURE_ACTIVE_MONITOR,             "ACTIVE_MONITOR" },
    { NL80211_FEATURE_AP_MODE_CHAN_WIDTH_CHANGE,  "AP_MODE_CHAN_WIDTH_CHANGE" },
    { NL80211_FEATURE_DS_PARAM_SET_IE_IN_PROBES,  "DS_PARAM_SET_IE_IN_PROBES" },
    { NL80211_FEATURE_WFA_TPC_IE_IN_PROBES,       "WFA_TPC_IE_IN_PROBES" },
    { NL80211_FEATURE_QUIET,                      "QUIET" },
    { NL80211_FEATURE_TX_POWER_INSERTION,         "TX_POWER_INSERTION" },
    { NL80211_FEATURE_ACKTO_ESTIMATION,           "ACKTO_ESTIMATION" },
    { NL80211_FEATURE_STATIC_SMPS,                "STATIC_SMPS" },
    { NL80211_FEATURE_DYNAMIC_SMPS,               "DYNAMIC_SMPS" },
    { NL80211_FEATURE_SUPPORTS_WMM_ADMISSION,     "SUPPORTS_WMM_ADMISSION" },
    { NL80211_FEATURE_MAC_ON_CREATE,              "MAC_ON_CREATE" },
    { NL80211_FEATURE_TDLS_CHANNEL_SWITCH,        "TDLS_CHANNEL_SWITCH" },
    { NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR,       "SCAN_RANDOM_MAC_ADDR" },
    { NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR, "SCHED_SCAN_RANDOM_MAC_ADDR" },
    { NL80211_FEATURE_ND_RANDOM_MAC_ADDR,         "ND_RANDOM_MAC_ADDR" },
};

/* Extended feature index → name (Linux 6.16 ordering subset; unknowns fallback) */
#ifndef NUM_NL80211_EXT_FEATURES
#define NUM_NL80211_EXT_FEATURES 128
#endif
static const char *const ext_feature_names[NUM_NL80211_EXT_FEATURES] = {
    /*  0 */ "VHT_IBSS",
    /*  1 */ "RRM",
    /*  2 */ "MU_MIMO_AIR_SNIFFER",
    /*  3 */ "SCAN_START_TIME",
    /*  4 */ "BSS_PARENT_TSF",
    /*  5 */ "SET_SCAN_DWELL",
    /*  6 */ "BEACON_RATE_LEGACY",
    /*  7 */ "BEACON_RATE_HT",
    /*  8 */ "BEACON_RATE_VHT",
    /*  9 */ "FILS_STA",
    /* 10 */ "MGMT_TX_RANDOM_TA",
    /* 11 */ "MGMT_TX_RANDOM_TA_CONNECTED",
    /* 12 */ "SCHED_SCAN_RELATIVE_RSSI",
    /* 13 */ "CQM_RSSI_LIST",
    /* 14 */ "FILS_SK_OFFLOAD",
    /* 15 */ "4WAY_HANDSHAKE_STA_PSK",
    /* 16 */ "4WAY_HANDSHAKE_STA_1X",
    /* 17 */ "FILS_MAX_CHANNEL_TIME",
    /* 18 */ "ACCEPT_BCAST_PROBE_RESP",
    /* 19 */ "OCE_PROBE_REQ_HIGH_TX_RATE",
    /* 20 */ "OCE_PROBE_REQ_DEFERRAL_SUPPRESSION",
    /* 21 */ "MFP_OPTIONAL",
    /* 22 */ "LOW_SPAN_SCAN",
    /* 23 */ "LOW_POWER_SCAN",
    /* 24 */ "HIGH_ACCURACY_SCAN",
    /* 25 */ "DFS_OFFLOAD",
    /* 26 */ "CONTROL_PORT_OVER_NL80211",
    /* 27 */ "ACK_SIGNAL_SUPPORT",
    /* 28 */ "DATA_ACK_SIGNAL_SUPPORT",
    /* 29 */ "TXQS",
    /* 30 */ "SCAN_RANDOM_SN",
    /* 31 */ "SCAN_MIN_PREQ_CONTENT",
    /* 32 */ "CAN_REPLACE_PTK0",
    /* 33 */ "ENABLE_FTM_RESPONDER",
    /* 34 */ "AIRTIME_FAIRNESS",
    /* 35 */ "AP_PMKSA_CACHING",
    /* 36 */ "SCHED_SCAN_BAND_SPECIFIC_RSSI_THOLD",
    /* 37 */ "EXT_KEY_ID",
    /* 38 */ "STA_TX_PWR",
    /* 39 */ "SAE_OFFLOAD",
    /* 40 */ "VLAN_OFFLOAD",
    /* 41 */ "AQL",
    /* 42 */ "BEACON_PROTECTION",
    /* 43 */ "CONTROL_PORT_NO_PREAUTH",
    /* 44 */ "PROTECTED_TWT",
    /* 45 */ "DEL_IBSS_STA",
    /* 46 */ "MULTICAST_REGISTRATIONS",
    /* 47 */ "BEACON_PROTECTION_CLIENT",
    /* 48 */ "SCAN_FREQ_KHZ",
    /* 49 */ "CONTROL_PORT_OVER_NL80211_TX_STATUS",
    /* 50 */ "OPERATING_CHANNEL_VALIDATION",
    /* 51 */ "4WAY_HANDSHAKE_AP_PSK",
    /* 52 */ "SAE_OFFLOAD_AP",
    /* 53 */ "FILS_DISCOVERY",
    /* 54 */ "UNSOL_BCAST_PROBE_RESP",
    /* 55 */ "BEACON_RATE_HE",
    /* 56 */ "SECURE_LTF",
    /* 57 */ "SECURE_RTT",
    /* 58 */ "PROT_RANGE_NEGO_AND_MEASURE",
    /* 59 */ "BSS_COLOR",
    /* 60 */ "FILS_CRYPTO_OFFLOAD",
    /* 61 */ "RADAR_BACKGROUND",
    /* 62 */ "POWERED_ADDR_CHANGE",
    /* 63 */ "PUNCT",
    /* 64 */ "SECURE_NAN",
    /* 65 */ "AUTH_AND_DEAUTH_RANDOM_TA",
    /* 66 */ "OWE_OFFLOAD",
    /* 67 */ "OWE_OFFLOAD_AP",
    /* 68 */ "DFS_CONCURRENT",
    /* 69 */ "SPP_AMSDU_SUPPORT",
    /* >=70 will be printed as EXT_FEATURE_<n> */
};

/* iftype name */
static const char *iftype_name(uint32_t t)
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
    default: return "unknown";
    }
}

/* ---------- Per-PHY aggregation ---------- */
struct iftype_list { uint32_t *v; size_t n, cap; };

struct phy_agg {
    uint32_t wiphy;
    char     name[64];
    bool     have_name;

    struct iftype_list iftypes;
    uint32_t feat_flags;
    bool     have_feat;

    uint8_t *ext;
    size_t   ext_len;
    bool     have_ext;

    uint8_t  max_links;
    bool     have_max_links;
};

static struct { struct phy_agg *a; size_t n, cap; } G = {0};

static struct phy_agg *get_phy(uint32_t wiphy)
{
    for (size_t i = 0; i < G.n; i++) if (G.a[i].wiphy == wiphy) return &G.a[i];
    if (G.n == G.cap) {
        size_t nc = G.cap ? G.cap*2 : 4;
        void *np = realloc(G.a, nc*sizeof(*G.a));
        if (!np) return NULL;
        G.a = np; G.cap = nc;
    }
    struct phy_agg *p = &G.a[G.n++];
    memset(p, 0, sizeof(*p));
    p->wiphy = wiphy;
    return p;
}

static void iftypes_add(struct phy_agg *p, uint32_t t)
{
    for (size_t i = 0; i < p->iftypes.n; i++) if (p->iftypes.v[i] == t) return;
    if (p->iftypes.n == p->iftypes.cap) {
        size_t nc = p->iftypes.cap ? p->iftypes.cap*2 : 8;
        void *nv = realloc(p->iftypes.v, nc*sizeof(uint32_t));
        if (!nv) return;
        p->iftypes.v = nv; p->iftypes.cap = nc;
    }
    p->iftypes.v[p->iftypes.n++] = t;
}

static void ext_or(struct phy_agg *p, const uint8_t *d, size_t len)
{
    if (!d || !len) return;
    if (len > p->ext_len) {
        uint8_t *n = realloc(p->ext, len);
        if (!n) return;
        if (len > p->ext_len) memset(n + p->ext_len, 0, len - p->ext_len);
        p->ext = n; p->ext_len = len;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t before = p->ext[i];
        uint8_t after = before | d[i];
        p->ext[i] = after;
        if (g_debug_ext_features && before != after) {
            fprintf(stderr, "DEBUG: merged ext byte[%zu]: %02x -> %02x\n", i, before, after);
        }
    }
    p->have_ext = true;
}

/* ---------- Printing ---------- */
static void print_iftypes(const struct phy_agg *p)
{
    if (!p->iftypes.n) return;
    printf("  supported-iftypes:\n");
    for (size_t i = 0; i < p->iftypes.n; i++)
        printf("    - %s\n", iftype_name(p->iftypes.v[i]));
}

static void print_feat(uint32_t ff)
{
    printf("  feature-flags: 0x%08x\n", ff);
    for (size_t i = 0; i < ARRAY_SIZE(feature_flags_map); i++) {
        unsigned bitpos = 0; uint32_t b = feature_flags_map[i].bit;
        while (b >>= 1) bitpos++;
        const char *status = (ff & feature_flags_map[i].bit) ? "enabled" : "disabled";
        printf("    - %s (bit %u): %s\n", feature_flags_map[i].name, bitpos, status);
    }
}

static const char *ext_name(unsigned idx, char *buf, size_t n)
{
    if (idx < NUM_NL80211_EXT_FEATURES && ext_feature_names[idx])
        return ext_feature_names[idx];
    snprintf(buf, n, "EXT_FEATURE_%u", idx);
    return buf;
}

static void print_ext(const struct phy_agg *p)
{
    /* Print all known extended features, marking enabled/disabled */
    printf("  ext-features:\n");
    for (unsigned idx = 0; idx < NUM_NL80211_EXT_FEATURES; idx++) {
        unsigned byte = idx / 8;
        unsigned bit = idx % 8;
        int enabled = 0;
        if (p->have_ext && p->ext && p->ext_len > byte) {
            if (p->ext[byte] & (1u << bit)) enabled = 1;
        }
        char tmp[64];
        const char *name = ext_name(idx, tmp, sizeof(tmp));
        printf("    - %s [idx %u]: %s\n", name, idx, enabled ? "enabled" : "disabled");
    }
}

static void print_one(const struct phy_agg *p)
{
    printf("\nphy#%u (%s)\n", p->wiphy, p->have_name ? p->name : "?");
    print_iftypes(p);
    if (p->have_feat) print_feat(p->feat_flags);
    print_ext(p);
    if (p->have_max_links) printf("  MLO:\n    - max_links: %u\n", p->max_links);
}

/* ---------- Netlink callbacks ---------- */
static int valid_cb(struct nl_msg *msg, void *arg)
{
    (void)arg;
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    struct nlattr *tb[MA_NL80211 + 1];
    memset(tb, 0, sizeof(tb));

    nla_parse(tb, MA_NL80211, genlmsg_attrdata(gnlh, 0),
              genlmsg_attrlen(gnlh, 0), NULL);

    if (!tb[NL80211_ATTR_WIPHY]) return NL_OK;
    uint32_t wiphy = nla_get_u32(tb[NL80211_ATTR_WIPHY]);
    struct phy_agg *p = get_phy(wiphy);
    if (!p) return NL_STOP;

    if (tb[NL80211_ATTR_WIPHY_NAME]) {
        const char *s = nla_get_string(tb[NL80211_ATTR_WIPHY_NAME]);
        if (s) { snprintf(p->name, sizeof(p->name), "%s", s); p->have_name = true; }
    }

    if (tb[NL80211_ATTR_SUPPORTED_IFTYPES]) {
        struct nlattr *nl_it; int rem;
        nla_for_each_nested(nl_it, tb[NL80211_ATTR_SUPPORTED_IFTYPES], rem)
            iftypes_add(p, nla_type(nl_it));
    }

    if (tb[NL80211_ATTR_FEATURE_FLAGS]) {
        p->feat_flags |= nla_get_u32(tb[NL80211_ATTR_FEATURE_FLAGS]);
        p->have_feat = true;
    }

    if (tb[NL80211_ATTR_EXT_FEATURES]) {
        const uint8_t *d = nla_data(tb[NL80211_ATTR_EXT_FEATURES]);
        int len = nla_len(tb[NL80211_ATTR_EXT_FEATURES]);
        if (len > 0) {
            if (g_debug_ext_features) {
                fprintf(stderr, "DEBUG: wiphy %u EXT_FEATURES len=%d:", wiphy, len);
                for (int _i = 0; _i < len; _i++) fprintf(stderr, " %02x", d[_i]);
                fprintf(stderr, "\n");
            }
            ext_or(p, d, (size_t)len);
        }
    }

#ifdef NL80211_ATTR_MAX_NUM_MLO_LINKS
    if (tb[NL80211_ATTR_MAX_NUM_MLO_LINKS]) {
        p->max_links = nla_get_u8(tb[NL80211_ATTR_MAX_NUM_MLO_LINKS]);
        p->have_max_links = true;
    }
#endif
#ifdef NL80211_ATTR_MAX_NUM_LINKS
    if (tb[NL80211_ATTR_MAX_NUM_LINKS]) {
        p->max_links = nla_get_u8(tb[NL80211_ATTR_MAX_NUM_LINKS]);
        p->have_max_links = true;
    }
#endif

    return NL_OK;
}

struct dump_state { bool done; int err; };
static int finish_cb(struct nl_msg *msg, void *arg) { (void)msg; ((struct dump_state*)arg)->done = true; return NL_OK; }
static int ack_cb(struct nl_msg *msg, void *arg)     { (void)msg; (void)arg; return NL_OK; }
static int err_cb(struct sockaddr_nl *nla, struct nlmsgerr *err, void *arg)
{ (void)nla; ((struct dump_state*)arg)->err = err->error; return NL_STOP; }

/* do one dump; if force_split is true, add SPLIT_WIPHY_DUMP flag */
static int do_dump(struct nl_sock *sk, int nl80211_id, bool force_split)
{
    struct dump_state st = {0};
    struct nl_msg *msg = nlmsg_alloc();
    if (!msg) { fprintf(stderr, "nlmsg_alloc failed\n"); return -ENOMEM; }

    if (!genlmsg_put(msg, 0, 0, nl80211_id, 0, NLM_F_DUMP, NL80211_CMD_GET_WIPHY, 0)) {
        nlmsg_free(msg); return -NLE_MSGSIZE;
    }
    if (force_split) {
        if (nla_put_flag(msg, NL80211_ATTR_SPLIT_WIPHY_DUMP) < 0) {
            nlmsg_free(msg); return -NLE_MSGSIZE;
        }
    }

    int rc = nl_send_auto_complete(sk, msg); /* libnl-tiny/libnl-3 */
    if (rc < 0) { fprintf(stderr, "nl_send: %s\n", nl_geterror(rc)); nlmsg_free(msg); return rc; }

    struct nl_cb *cb = nl_cb_alloc(NL_CB_DEFAULT);
    if (!cb) { nlmsg_free(msg); return -ENOMEM; }
    nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, valid_cb, NULL);
    nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, finish_cb, &st);
    nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, ack_cb, &st);
    nl_cb_err(cb, NL_CB_CUSTOM, err_cb, &st);

    while (!st.done) {
        rc = nl_recvmsgs(sk, cb);
        if (rc < 0) { if (!st.err) st.err = rc; break; }
    }

    nl_cb_put(cb);
    nlmsg_free(msg);
    return st.err;
}

int main(void)
{
    int rc;
    /* Read runtime debug toggle from environment early so callbacks can use it. */
    const char *env = getenv("NL_HW_FEATURES_DEBUG");
    if (env && env[0] != '\0' && !(env[0] == '0' && env[1] == '\0')) {
        g_debug_ext_features = 1;
        fprintf(stderr, "DEBUG: NL_HW_FEATURES_DEBUG=%s -> debug enabled\n", env);
    }
    struct nl_sock *sk = nl_socket_alloc();
    if (!sk) { fprintf(stderr, "nl_socket_alloc failed\n"); return 1; }
    rc = genl_connect(sk);
    if (rc < 0) { fprintf(stderr, "genl_connect: %s\n", nl_geterror(rc)); nl_socket_free(sk); return 1; }

    int nl80211_id = genl_ctrl_resolve(sk, NL80211_GENL_NAME);
    if (nl80211_id < 0) { fprintf(stderr, "resolve nl80211: %s\n", nl_geterror(nl80211_id)); nl_socket_free(sk); return 1; }

    /* Pass 1: normal dump. If no ext-features gathered, Pass 2: force split */
    /* Always try split dump first to ensure extended features arrive */
    rc = do_dump(sk, nl80211_id, true);
    /* For robustness also perform a normal dump to merge any attributes from both styles */
    (void)do_dump(sk, nl80211_id, false);

    /* Print once per PHY */
    for (size_t i = 0; i < G.n; i++) print_one(&G.a[i]);

    /* cleanup */
    for (size_t i = 0; i < G.n; i++) { free(G.a[i].iftypes.v); free(G.a[i].ext); }
    free(G.a);
    nl_socket_free(sk);
    return 0;
}