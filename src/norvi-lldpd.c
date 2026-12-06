/*
 * norvi-lldpd — Minimal static IEEE 802.1AB LLDP tx/rx daemon for NETGEAR RS700S.
 * Transmits AP identity on eth0 and parses upstream switch neighbor into JSON
 * at /var/run/norvi-lldp/neighbor.json for norvi-ap-ctl / Omada topology.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define NORVI_LLDPD_VERSION "1.0.0"
#define ETH_P_LLDP 0x88CC
#define DEFAULT_CONF "/data/norvi/lldp.conf"
#define DEFAULT_AP_CONF "/data/norvi/ap.conf"
#define DEFAULT_RELEASE "/etc/norvi/release"
#define DEFAULT_OUT "/var/run/norvi-lldp/neighbor.json"
#define DEFAULT_PID "/var/run/norvi-lldp/lldpd.pid"

static const uint8_t LLDP_MCAST[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

static void on_sigterm(int sig) { (void)sig; g_stop = 1; }
static void on_sighup(int sig)  { (void)sig; g_reload = 1; }

struct lldp_cfg {
    int enabled;
    int tx_enabled;
    char iface[IFNAMSIZ];
    char mgmt_iface[IFNAMSIZ];
    int interval_s;
    int ttl_s;
    int chassis_auto;
    uint8_t chassis_mac[6];
    int src_mode; /* 0=iface, 1=chassis, 2=explicit */
    uint8_t src_mac[6];
    char port_id[64];
    char port_desc[96];
    char sys_name[64];
    char sys_desc[128];
};

struct lldp_neighbor {
    int valid;
    uint8_t src_mac[6];
    int chassis_subtype;
    char chassis_id[128];
    int port_subtype;
    char port_id[128];
    uint16_t ttl;
    char port_desc[128];
    char sys_name[128];
    char sys_desc[256];
    char mgmt_ip[64];
    int pvid;
    time_t last_seen;
};

static int parse_mac(const char *s, uint8_t out[6]) {
    unsigned int b[6];
    if (!s) return -1;
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6 ||
        sscanf(s, "%2x-%2x-%2x-%2x-%2x-%2x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        for (int i = 0; i < 6; i++) {
            if (b[i] > 0xFF) return -1;
            out[i] = (uint8_t)b[i];
        }
        return 0;
    }
    return -1;
}

static void fmt_mac(const uint8_t m[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void sanitize_str(const uint8_t *src, size_t len, char *dst, size_t dst_sz) {
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1 < dst_sz; i++) {
        unsigned char c = src[i];
        if (c >= 0x20 && c <= 0x7E) {
            dst[j++] = (char)c;
        } else if (c == '\t') {
            dst[j++] = ' ';
        }
    }
    dst[j] = '\0';
}

static void json_write_escaped(FILE *f, const char *s) {
    fputc('"', f);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '"' || *p == '\\') {
                fputc('\\', f);
                fputc(*p, f);
            } else if (*p >= 0x20 && *p <= 0x7E) {
                fputc(*p, f);
            }
        }
    }
    fputc('"', f);
}

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strnlen(src, dst_sz - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void trim_crlf(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static int read_first_line(const char *path, char *buf, size_t sz) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(buf, (int)sz, f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    trim_crlf(buf);
    return 0;
}

static void load_ap_conf_defaults(struct lldp_cfg *c) {
    copy_str(c->sys_name, sizeof(c->sys_name), "RS700S");
    FILE *f = fopen(DEFAULT_AP_CONF, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        trim_crlf(line);
        if (strncmp(line, "SYS_NAME=", 9) == 0 && line[9] != '\0') {
            copy_str(c->sys_name, sizeof(c->sys_name), line + 9);
        } else if (strncmp(line, "LLDP_CHASSIS_MAC=", 17) == 0 && line[17] != '\0') {
            if (strcmp(line + 17, "auto") != 0 && parse_mac(line + 17, c->chassis_mac) == 0) {
                c->chassis_auto = 0;
            }
        }
    }
    fclose(f);
}

static void load_config(const char *path, struct lldp_cfg *c) {
    memset(c, 0, sizeof(*c));
    c->enabled = 1;
    c->tx_enabled = 1;
    snprintf(c->iface, sizeof(c->iface), "eth0");
    snprintf(c->mgmt_iface, sizeof(c->mgmt_iface), "br0");
    c->interval_s = 30;
    c->ttl_s = 120;
    c->chassis_auto = 1;
    c->src_mode = 0;
    snprintf(c->port_id, sizeof(c->port_id), "eth0");
    snprintf(c->port_desc, sizeof(c->port_desc), "RS700S Uplink");
    load_ap_conf_defaults(c);

    char rel[64] = {0};
    if (read_first_line(DEFAULT_RELEASE, rel, sizeof(rel)) == 0 && rel[0]) {
        snprintf(c->sys_desc, sizeof(c->sys_desc), "NETGEAR Nighthawk RS700S (%s)", rel);
    } else {
        snprintf(c->sys_desc, sizeof(c->sys_desc), "NETGEAR Nighthawk RS700S (Norvi)");
    }

    FILE *f = fopen(path, "r");
    if (!f) return;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        trim_crlf(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "ENABLED") == 0) {
            c->enabled = atoi(v) ? 1 : 0;
        } else if (strcmp(k, "TX_ENABLED") == 0) {
            c->tx_enabled = atoi(v) ? 1 : 0;
        } else if (strcmp(k, "IFACE") == 0 && v[0]) {
            copy_str(c->iface, sizeof(c->iface), v);
        } else if (strcmp(k, "MGMT_IFACE") == 0 && v[0]) {
            copy_str(c->mgmt_iface, sizeof(c->mgmt_iface), v);
        } else if (strcmp(k, "INTERVAL") == 0) {
            int iv = atoi(v);
            if (iv < 5) iv = 5;
            if (iv > 3600) iv = 3600;
            c->interval_s = iv;
        } else if (strcmp(k, "TTL") == 0) {
            int t = atoi(v);
            if (t < 15) t = 15;
            if (t > 65535) t = 65535;
            c->ttl_s = t;
        } else if (strcmp(k, "CHASSIS_MAC") == 0 && v[0]) {
            if (strcmp(v, "auto") == 0) {
                c->chassis_auto = 1;
            } else if (parse_mac(v, c->chassis_mac) == 0) {
                c->chassis_auto = 0;
            }
        } else if (strcmp(k, "SRC_MAC") == 0 && v[0]) {
            if (strcmp(v, "iface") == 0) {
                c->src_mode = 0;
            } else if (strcmp(v, "chassis") == 0) {
                c->src_mode = 1;
            } else if (parse_mac(v, c->src_mac) == 0) {
                c->src_mode = 2;
            }
        } else if (strcmp(k, "PORT_ID") == 0 && v[0]) {
            copy_str(c->port_id, sizeof(c->port_id), v);
        } else if (strcmp(k, "PORT_DESC") == 0 && v[0]) {
            copy_str(c->port_desc, sizeof(c->port_desc), v);
        } else if (strcmp(k, "SYS_NAME") == 0 && v[0] && strcmp(v, "auto") != 0) {
            copy_str(c->sys_name, sizeof(c->sys_name), v);
        } else if (strcmp(k, "SYS_DESC") == 0 && v[0] && strcmp(v, "auto") != 0) {
            copy_str(c->sys_desc, sizeof(c->sys_desc), v);
        }
    }
    fclose(f);
}

static int get_iface_mac(int fd, const char *iface, uint8_t mac[6]) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    copy_str(ifr.ifr_name, IFNAMSIZ, iface);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) return -1;
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

/* Pick primary IPv4 on mgmt_iface, ignoring /32 aliases (e.g., NETGEAR br0:0/br0:1). */
static int get_mgmt_ipv4(const char *iface, uint8_t ip4[4], char ip_str[32]) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) < 0) return -1;
    int found = 0;
    uint8_t fallback[4] = {0};
    int has_fallback = 0;

    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, iface) != 0) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t mask = 0;
        if (ifa->ifa_netmask) {
            mask = ntohl(((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr);
        }
        memcpy(fallback, &sin->sin_addr.s_addr, 4);
        has_fallback = 1;
        if (mask != 0xFFFFFFFFu && mask != 0u) {
            memcpy(ip4, &sin->sin_addr.s_addr, 4);
            found = 1;
            break;
        }
    }
    freeifaddrs(ifas);
    if (!found && has_fallback) {
        memcpy(ip4, fallback, 4);
        found = 1;
    }
    if (found) {
        inet_ntop(AF_INET, ip4, ip_str, 32);
        return 0;
    }
    ip_str[0] = '\0';
    return -1;
}

static size_t append_tlv(uint8_t *buf, size_t max_sz, size_t off, uint8_t type,
                         const void *val, size_t len) {
    if (len > 511 || off + 2 + len > max_sz) return off;
    uint16_t hdr = (uint16_t)(((type & 0x7Fu) << 9) | (len & 0x1FFu));
    buf[off++] = (uint8_t)(hdr >> 8);
    buf[off++] = (uint8_t)(hdr & 0xFF);
    if (len > 0 && val) {
        memcpy(buf + off, val, len);
        off += len;
    }
    return off;
}

static int send_lldpdu(int sock, int ifindex, const struct lldp_cfg *c,
                       const uint8_t tx_src[6], const uint8_t chassis_mac[6],
                       const uint8_t *mgmt_ip4, int has_mgmt_ip, uint16_t ttl_override) {
    uint8_t frame[1500];
    memset(frame, 0, sizeof(frame));
    size_t off = 0;

    /* Ethernet header */
    memcpy(frame + off, LLDP_MCAST, 6); off += 6;
    memcpy(frame + off, tx_src, 6);     off += 6;
    frame[off++] = (uint8_t)(ETH_P_LLDP >> 8);
    frame[off++] = (uint8_t)(ETH_P_LLDP & 0xFF);

    /* 1. Chassis ID TLV (subtype 4 = MAC address) */
    uint8_t ch_val[7];
    ch_val[0] = 4;
    memcpy(ch_val + 1, chassis_mac, 6);
    off = append_tlv(frame, sizeof(frame), off, 1, ch_val, sizeof(ch_val));

    /* 2. Port ID TLV (subtype 5 = Interface Name) */
    uint8_t port_val[70];
    size_t pid_len = strlen(c->port_id);
    if (pid_len > 63) pid_len = 63;
    port_val[0] = 5;
    memcpy(port_val + 1, c->port_id, pid_len);
    off = append_tlv(frame, sizeof(frame), off, 2, port_val, 1 + pid_len);

    /* 3. TTL TLV */
    uint8_t ttl_val[2];
    ttl_val[0] = (uint8_t)(ttl_override >> 8);
    ttl_val[1] = (uint8_t)(ttl_override & 0xFF);
    off = append_tlv(frame, sizeof(frame), off, 3, ttl_val, 2);

    if (ttl_override > 0) {
        /* 4. Port Description TLV */
        if (c->port_desc[0]) {
            off = append_tlv(frame, sizeof(frame), off, 4, c->port_desc, strlen(c->port_desc));
        }
        /* 5. System Name TLV */
        if (c->sys_name[0]) {
            off = append_tlv(frame, sizeof(frame), off, 5, c->sys_name, strlen(c->sys_name));
        }
        /* 6. System Description TLV */
        if (c->sys_desc[0]) {
            off = append_tlv(frame, sizeof(frame), off, 6, c->sys_desc, strlen(c->sys_desc));
        }
        /* 7. System Capabilities TLV: Bridge (0x0004) + WLAN AP (0x0008) = 0x000C */
        uint8_t caps[4] = {0x00, 0x0C, 0x00, 0x0C};
        off = append_tlv(frame, sizeof(frame), off, 7, caps, 4);

        /* 8. Management Address TLV (IPv4) */
        if (has_mgmt_ip && mgmt_ip4) {
            uint8_t mgmt[12];
            mgmt[0] = 5; /* addr len = 1 (subtype) + 4 (ipv4) */
            mgmt[1] = 1; /* IANA AFI IPv4 */
            memcpy(mgmt + 2, mgmt_ip4, 4);
            mgmt[6] = 2; /* Interface numbering subtype = ifIndex */
            uint32_t idx_be = htonl((uint32_t)ifindex);
            memcpy(mgmt + 7, &idx_be, 4);
            mgmt[11] = 0; /* OID length = 0 */
            off = append_tlv(frame, sizeof(frame), off, 8, mgmt, sizeof(mgmt));
        }
    }

    /* 0. End of LLDPDU TLV */
    off = append_tlv(frame, sizeof(frame), off, 0, NULL, 0);

    if (off < 60) off = 60;

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_LLDP);
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, LLDP_MCAST, 6);

    ssize_t sent = sendto(sock, frame, off, 0, (struct sockaddr *)&sll, sizeof(sll));
    return (sent == (ssize_t)off) ? 0 : -1;
}

static int parse_lldpdu(const uint8_t *pkt, size_t pkt_len, struct lldp_neighbor *nb) {
    if (pkt_len < 16) return -1;
    uint16_t ethertype = (uint16_t)((pkt[12] << 8) | pkt[13]);
    size_t off = 14;
    /* Handle optional 802.1Q tag if ever present */
    if (ethertype == 0x8100 && pkt_len >= 20) {
        ethertype = (uint16_t)((pkt[16] << 8) | pkt[17]);
        off = 18;
    }
    if (ethertype != ETH_P_LLDP) return -1;

    struct lldp_neighbor tmp;
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.src_mac, pkt + 6, 6);
    tmp.pvid = -1;

    int seen_chassis = 0, seen_port = 0, seen_ttl = 0;

    while (off + 2 <= pkt_len) {
        uint16_t hdr = (uint16_t)((pkt[off] << 8) | pkt[off + 1]);
        off += 2;
        uint8_t type = (uint8_t)((hdr >> 9) & 0x7Fu);
        size_t len = (size_t)(hdr & 0x1FFu);
        if (off + len > pkt_len) break;
        const uint8_t *val = pkt + off;
        off += len;

        if (type == 0) break; /* End of LLDPDU */
        switch (type) {
            case 1: /* Chassis ID */
                if (len >= 2) {
                    tmp.chassis_subtype = val[0];
                    if (val[0] == 4 && len == 7) {
                        fmt_mac(val + 1, tmp.chassis_id);
                    } else if (val[0] == 5 && len == 6 && val[1] == 1) {
                        inet_ntop(AF_INET, val + 2, tmp.chassis_id, sizeof(tmp.chassis_id));
                    } else {
                        sanitize_str(val + 1, len - 1, tmp.chassis_id, sizeof(tmp.chassis_id));
                    }
                    seen_chassis = 1;
                }
                break;
            case 2: /* Port ID */
                if (len >= 2) {
                    tmp.port_subtype = val[0];
                    if (val[0] == 3 && len == 7) {
                        fmt_mac(val + 1, tmp.port_id);
                    } else {
                        sanitize_str(val + 1, len - 1, tmp.port_id, sizeof(tmp.port_id));
                    }
                    seen_port = 1;
                }
                break;
            case 3: /* TTL */
                if (len == 2) {
                    tmp.ttl = (uint16_t)((val[0] << 8) | val[1]);
                    seen_ttl = 1;
                }
                break;
            case 4: /* Port Description */
                sanitize_str(val, len, tmp.port_desc, sizeof(tmp.port_desc));
                break;
            case 5: /* System Name */
                sanitize_str(val, len, tmp.sys_name, sizeof(tmp.sys_name));
                break;
            case 6: /* System Description */
                sanitize_str(val, len, tmp.sys_desc, sizeof(tmp.sys_desc));
                break;
            case 8: /* Management Address */
                if (len >= 6 && val[0] == 5 && val[1] == 1) {
                    inet_ntop(AF_INET, val + 2, tmp.mgmt_ip, sizeof(tmp.mgmt_ip));
                }
                break;
            case 127: /* Org-specific: IEEE 802.1 PVID (00:80:c2 subtype 1) */
                if (len == 6 && val[0] == 0x00 && val[1] == 0x80 && val[2] == 0xC2 && val[3] == 1) {
                    tmp.pvid = (int)((val[4] << 8) | val[5]);
                }
                break;
            default:
                break;
        }
    }

    if (!seen_chassis || !seen_port || !seen_ttl) return -1;
    tmp.last_seen = time(NULL);
    tmp.valid = (tmp.ttl > 0) ? 1 : 0;
    *nb = tmp;
    return 0;
}

static void ensure_parent_dir(const char *path) {
    char tmp[256];
    copy_str(tmp, sizeof(tmp), path);
    char *slash = strrchr(tmp, '/');
    if (slash && slash != tmp) {
        *slash = '\0';
        mkdir(tmp, 0755);
    }
}

static void write_state_json(const char *out_path, const struct lldp_cfg *c,
                             const uint8_t chassis_mac[6], const uint8_t src_mac[6],
                             const char *mgmt_ip, unsigned long tx_cnt, unsigned long rx_cnt,
                             const struct lldp_neighbor *nb) {
    ensure_parent_dir(out_path);
    char tmp_path[280];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", out_path);
    FILE *f = fopen(tmp_path, "w");
    if (!f) return;

    char ch_s[18], src_s[18];
    fmt_mac(chassis_mac, ch_s);
    fmt_mac(src_mac, src_s);
    time_t now = time(NULL);

    fprintf(f, "{\"ts\":%ld,\"tx\":{\"enabled\":%s,\"iface\":",
            (long)now, c->tx_enabled ? "true" : "false");
    json_write_escaped(f, c->iface);
    fprintf(f, ",\"chassis_mac\":\"%s\",\"src_mac\":\"%s\",\"port_id\":", ch_s, src_s);
    json_write_escaped(f, c->port_id);
    fprintf(f, ",\"sys_name\":");
    json_write_escaped(f, c->sys_name);
    fprintf(f, ",\"mgmt_ip\":");
    json_write_escaped(f, mgmt_ip);
    fprintf(f, ",\"interval_s\":%d,\"ttl_s\":%d,\"tx_packets\":%lu,\"rx_packets\":%lu},\"neighbor\":",
            c->interval_s, c->ttl_s, tx_cnt, rx_cnt);

    if (nb && nb->valid && now <= nb->last_seen + nb->ttl) {
        char nb_src[18];
        fmt_mac(nb->src_mac, nb_src);
        fprintf(f, "{\"src_mac\":\"%s\",\"chassis_id\":", nb_src);
        json_write_escaped(f, nb->chassis_id);
        fprintf(f, ",\"chassis_id_subtype\":%d,\"port_id\":", nb->chassis_subtype);
        json_write_escaped(f, nb->port_id);
        fprintf(f, ",\"port_id_subtype\":%d,\"port_desc\":", nb->port_subtype);
        json_write_escaped(f, nb->port_desc);
        fprintf(f, ",\"sys_name\":");
        json_write_escaped(f, nb->sys_name);
        fprintf(f, ",\"sys_desc\":");
        json_write_escaped(f, nb->sys_desc);
        fprintf(f, ",\"mgmt_ip\":");
        json_write_escaped(f, nb->mgmt_ip);
        if (nb->pvid >= 0) {
            fprintf(f, ",\"pvid\":%d", nb->pvid);
        } else {
            fprintf(f, ",\"pvid\":null");
        }
        fprintf(f, ",\"ttl_s\":%u,\"last_seen\":%ld,\"age_s\":%ld,\"expires_at\":%ld}",
                (unsigned)nb->ttl, (long)nb->last_seen, (long)(now - nb->last_seen),
                (long)(nb->last_seen + nb->ttl));
    } else {
        fprintf(f, "null");
    }
    fprintf(f, "}\n");
    fclose(f);
    rename(tmp_path, out_path);
}

static void usage(const char *prog) {
    printf("norvi-lldpd %s — IEEE 802.1AB LLDP tx/rx daemon for RS700S\n"
           "Usage: %s [-c conf] [-o neighbor.json] [-p pidfile] [-1] [-h] [-V]\n"
           "  -c <path>   Config file (default: %s)\n"
           "  -o <path>   Output JSON (default: %s)\n"
           "  -p <path>   PID file (default: %s)\n"
           "  -1          Send one LLDPDU and exit\n"
           "  -V          Print version\n"
           "  -h          Print help\n",
           NORVI_LLDPD_VERSION, prog, DEFAULT_CONF, DEFAULT_OUT, DEFAULT_PID);
}

int main(int argc, char **argv) {
    const char *conf_path = DEFAULT_CONF;
    const char *out_path = DEFAULT_OUT;
    const char *pid_path = DEFAULT_PID;
    int once = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-V") == 0 || strcmp(argv[i], "--version") == 0) {
            printf("norvi-lldpd %s\n", NORVI_LLDPD_VERSION);
            return 0;
        } else if (strcmp(argv[i], "-1") == 0) {
            once = 1;
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            conf_path = argv[++i];
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            pid_path = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    signal(SIGTERM, on_sigterm);
    signal(SIGINT, on_sigterm);
    signal(SIGHUP, on_sighup);
    signal(SIGPIPE, SIG_IGN);

    struct lldp_cfg cfg;
    load_config(conf_path, &cfg);
    if (!cfg.enabled) {
        return 0;
    }
    if (once && !cfg.tx_enabled) {
        fprintf(stderr, "norvi-lldpd: -1 (one-shot) requires TX_ENABLED=1; nothing to transmit\n");
        return 0;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_LLDP));
    if (sock < 0) {
        perror("socket(AF_PACKET)");
        return 1;
    }

    int ifindex = 0;
    for (int tries = 0; tries < 30 && !g_stop; tries++) {
        ifindex = (int)if_nametoindex(cfg.iface);
        if (ifindex > 0) break;
        sleep(1);
    }
    if (ifindex <= 0) {
        fprintf(stderr, "norvi-lldpd: interface %s not found\n", cfg.iface);
        close(sock);
        return 1;
    }

    uint8_t iface_mac[6] = {0};
    if (get_iface_mac(sock, cfg.iface, iface_mac) < 0) {
        perror("SIOCGIFHWADDR");
        close(sock);
        return 1;
    }

    struct sockaddr_ll bind_sll;
    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family = AF_PACKET;
    bind_sll.sll_protocol = htons(ETH_P_LLDP);
    bind_sll.sll_ifindex = ifindex;
    if (bind(sock, (struct sockaddr *)&bind_sll, sizeof(bind_sll)) < 0) {
        perror("bind(AF_PACKET)");
        close(sock);
        return 1;
    }

    /* Join LLDP nearest-bridge multicast group on iface so NIC filter delivers frames */
    struct packet_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mr_ifindex = ifindex;
    mreq.mr_type = PACKET_MR_MULTICAST;
    mreq.mr_alen = 6;
    memcpy(mreq.mr_address, LLDP_MCAST, 6);
    (void)setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

    /* Write PID file */
    if (!once && pid_path && pid_path[0]) {
        ensure_parent_dir(pid_path);
        FILE *pf = fopen(pid_path, "w");
        if (pf) {
            fprintf(pf, "%d\n", (int)getpid());
            fclose(pf);
        }
    }

    char bound_iface[sizeof(cfg.iface)];
    snprintf(bound_iface, sizeof(bound_iface), "%s", cfg.iface);

    uint8_t chassis_mac[6], tx_src[6];
    uint8_t mgmt_ip4[4] = {0};
    char mgmt_ip_str[32] = {0};
    struct lldp_neighbor nb;
    memset(&nb, 0, sizeof(nb));

    unsigned long tx_cnt = 0, rx_cnt = 0;
    time_t next_tx = 0;
    time_t last_state_write = 0;
    int state_dirty = 0;
    int exit_code = 0;

    while (!g_stop) {
        if (g_reload) {
            g_reload = 0;
            load_config(conf_path, &cfg);
            if (!cfg.enabled) break;
            if (strcmp(cfg.iface, bound_iface) != 0) {
                fprintf(stderr, "norvi-lldpd: IFACE changed (%s -> %s); keeping bound %s until daemon restart\n",
                        bound_iface, cfg.iface, bound_iface);
                snprintf(cfg.iface, sizeof(cfg.iface), "%s", bound_iface);
            }
            next_tx = 0;
        }

        if (cfg.chassis_auto) memcpy(chassis_mac, iface_mac, 6);
        else memcpy(chassis_mac, cfg.chassis_mac, 6);

        if (cfg.src_mode == 0) memcpy(tx_src, iface_mac, 6);
        else if (cfg.src_mode == 1) memcpy(tx_src, chassis_mac, 6);
        else memcpy(tx_src, cfg.src_mac, 6);

        int has_ip = (get_mgmt_ipv4(cfg.mgmt_iface, mgmt_ip4, mgmt_ip_str) == 0);
        time_t now = time(NULL);

        if (cfg.tx_enabled && now >= next_tx) {
            int tx_rc = send_lldpdu(sock, ifindex, &cfg, tx_src, chassis_mac,
                                    mgmt_ip4, has_ip, (uint16_t)cfg.ttl_s);
            if (tx_rc == 0) {
                tx_cnt++;
            } else if (once) {
                exit_code = 1;
            }
            next_tx = now + cfg.interval_s;
            write_state_json(out_path, &cfg, chassis_mac, tx_src, mgmt_ip_str, tx_cnt, rx_cnt, &nb);
            last_state_write = now;
            state_dirty = 0;
            if (once) break;
        } else if (last_state_write == 0 || (state_dirty && now - last_state_write >= 5) || now - last_state_write >= 15) {
            /* Refresh age/expiry and coalesce bursty RX neighbor updates (RX writes spaced >=5s; periodic TX still publishes on TX interval) */
            if (nb.valid && now > nb.last_seen + nb.ttl) {
                nb.valid = 0;
            }
            write_state_json(out_path, &cfg, chassis_mac, tx_src, mgmt_ip_str, tx_cnt, rx_cnt, &nb);
            last_state_write = now;
            state_dirty = 0;
        }

        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 1000);
        if (prc > 0 && (pfd.revents & POLLIN)) {
            uint8_t rxbuf[1600];
            struct sockaddr_ll from;
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(sock, rxbuf, sizeof(rxbuf), 0, (struct sockaddr *)&from, &fromlen);
            if (n >= 16 && from.sll_pkttype != PACKET_OUTGOING) {
                /* Ignore own TX echoes */
                if (memcmp(rxbuf + 6, iface_mac, 6) != 0 && memcmp(rxbuf + 6, tx_src, 6) != 0) {
                    struct lldp_neighbor parsed;
                    if (parse_lldpdu(rxbuf, (size_t)n, &parsed) == 0) {
                        rx_cnt++;
                        nb = parsed;
                        time_t rx_now = time(NULL);
                        if (last_state_write == 0 || rx_now - last_state_write >= 5) {
                            write_state_json(out_path, &cfg, chassis_mac, tx_src, mgmt_ip_str,
                                             tx_cnt, rx_cnt, &nb);
                            last_state_write = rx_now;
                            state_dirty = 0;
                        } else {
                            state_dirty = 1;
                        }
                    }
                }
            }
        }
    }

    /* Send IEEE 802.1AB shutdown LLDPDU (TTL=0) on clean exit unless -1 */
    if (!once && cfg.tx_enabled) {
        if (cfg.chassis_auto) memcpy(chassis_mac, iface_mac, 6);
        else memcpy(chassis_mac, cfg.chassis_mac, 6);
        if (cfg.src_mode == 0) memcpy(tx_src, iface_mac, 6);
        else if (cfg.src_mode == 1) memcpy(tx_src, chassis_mac, 6);
        else memcpy(tx_src, cfg.src_mac, 6);
        (void)send_lldpdu(sock, ifindex, &cfg, tx_src, chassis_mac, NULL, 0, 0);
    }

    close(sock);
    if (!once && pid_path && pid_path[0]) unlink(pid_path);
    return exit_code;
}
