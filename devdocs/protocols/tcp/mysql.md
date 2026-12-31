# OBI MySQL protocol parser

This document describes connection state that the MySQL protocol parser tracks to set `db.namespace` and to tell MariaDB from MySQL. Both come from the [client/server protocol](https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html) traffic OBI observes on a connection, so a connection opened before OBI attached has no namespace until it next changes database, and always reports `mysql`.

## Database namespace

OBI sets `db.namespace` to the connection's current database:

- The client's **HandshakeResponse41** gives the initial database when it sets `CLIENT_CONNECT_WITH_DB`. After an `SSLRequest`, the response sent over TLS is used, including when both are captured in one event.
- A `COM_INIT_DB`, or a `COM_QUERY` holding a single `USE <db>` statement, replaces the database when the server answers with an OK packet. The empty query attributes that MySQL 8.0.23+ clients put in front of the query text are skipped; a `USE` sent with actual query attributes is not recognized.
- The database is cleared instead when OBI cannot tell which database is now selected: after a `COM_CHANGE_USER`, a `COM_QUERY` that starts with `USE` and has anything after a `;` (even inside a comment or quoted name), or a database change whose response was captured without its body (libmysqlclient over TLS reads the packet header separately), where OK and ERR cannot be told apart.

A database change made in other ways, such as a `USE` that is not the first statement of a query or dropping the current database, is not tracked. Statements that name no table use the namespace as their span name target, for example `SELECT db1`.

## MariaDB detection

The server speaks first in this protocol, and in plaintext even when TLS follows. OBI reports `db.system.name` `mariadb` when the version in that greeting names MariaDB, for example `5.5.5-10.6.28-MariaDB-ubu2204`, whatever client is used. The kernel side remembers the connection and marks its later requests.

The client's HandshakeResponse41 is a second signal, for servers with a custom version string. A MariaDB server clears the `CLIENT_MYSQL` capability, and MariaDB Connector/J and libmariadb-based clients answer by also clearing it and sending non-zero extended capabilities in the last 4 of the 23 reserved bytes. Other clients leave those bytes zero.

A proxy that sends its own version is reported as what that version says. Both signals come from the start of a connection, and the caches that hold them are bounded, so a connection opened before OBI attached, or evicted from them, reports `mysql` until it reconnects. An evicted connection also loses its namespace until it next changes database.

Go `database/sql` spans come from Go library instrumentation instead of the TCP parser, so they carry neither attribute.
