// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/utils.h>

#include <common/connection_info.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/scratch_mem.h>
#include <common/strings.h>

#include <logger/bpf_dbg.h>

enum {
    k_mysql_greeting_hdr_len = 4,
    k_mysql_greeting_protocol_v10 = 0x0a,
    // The version follows the protocol byte, as in 5.5.5-10.6.28-MariaDB-ubu2204.
    k_mysql_greeting_prefix_len = 48,
};

static const char k_mariadb_name[] = "MariaDB";

// Connections whose server introduced itself as MariaDB.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, connection_info_t);
    __type(value, u8);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} mariadb_conns SEC(".maps");

SCRATCH_MEM_SIZED(mysql_greeting, k_mysql_greeting_prefix_len);

// Some clients read the packet header on its own, so the payload can come first.
static __always_inline bool is_mysql_greeting(const unsigned char *prefix) {
    return prefix[k_mysql_greeting_hdr_len] == k_mysql_greeting_protocol_v10 ||
           prefix[0] == k_mysql_greeting_protocol_v10;
}

static __always_inline bool names_mariadb(const unsigned char *prefix) {
    enum { name_len = sizeof(k_mariadb_name) - 1 };

    for (u8 i = 0; i <= k_mysql_greeting_prefix_len - name_len; i++) {
        if (obi_bpf_memcmp((const char *)prefix + i, k_mariadb_name, name_len) == 0) {
            return true;
        }
    }

    return false;
}

// The server speaks first in the MySQL protocol, and in plaintext even when TLS follows.
static __always_inline void
track_mariadb_greeting(const connection_info_t *conn, const void *buf, u32 len) {
    unsigned char *prefix = mysql_greeting_mem();
    if (!prefix) {
        return;
    }

    bpf_clamp_umax(len, k_mysql_greeting_prefix_len);
    __builtin_memset(prefix, 0, k_mysql_greeting_prefix_len);
    if (bpf_probe_read(prefix, len, buf) != 0 || !is_mysql_greeting(prefix)) {
        return;
    }

    if (!names_mariadb(prefix)) {
        bpf_map_delete_elem(&mariadb_conns, conn);
        return;
    }

    const u8 is_mariadb = 1;
    const long err = bpf_map_update_elem(&mariadb_conns, conn, &is_mariadb, BPF_ANY);
    if (err != 0) {
        bpf_dbg_printk("failed to store MariaDB connection, err=%d", err);
    }
}

static __always_inline bool is_mariadb_conn(const connection_info_t *conn) {
    return bpf_map_lookup_elem(&mariadb_conns, conn) != NULL;
}
