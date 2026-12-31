// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <string.h>

#include <generictracer/mariadb.h>

#define GREETING(version) "\x5a\0\0\0\x0a" version "\0\x05\0\0\0"
#define PAYLOAD(version) "\x0a" version "\0\x05\0\0\0"

static bool greets_as_mariadb(const char *bytes, u32 len) {
    unsigned char prefix[k_mysql_greeting_prefix_len] = {};
    memcpy(prefix, bytes, len < sizeof(prefix) ? len : sizeof(prefix));
    return is_mysql_greeting(prefix) && names_mariadb(prefix);
}

#define greets(bytes) greets_as_mariadb(bytes, sizeof(bytes) - 1)

int main(void) {
    assert(greets(GREETING("12.3.4-MariaDB-ubu2404")));
    assert(greets(GREETING("5.5.5-10.6.28-MariaDB-ubu2204")));

    // The header was read on its own.
    assert(greets(PAYLOAD("12.3.4-MariaDB-ubu2404")));

    assert(!greets(GREETING("26.10.0")));
    assert(!greets(GREETING("8.0.36-28 Percona Server")));

    // Not a greeting: a query that mentions MariaDB, and a header on its own.
    assert(!greets("\x10\0\0\0\x03SELECT 'MariaDB'"));
    assert(!greets("\x5a\0\0\0"));

    return 0;
}
