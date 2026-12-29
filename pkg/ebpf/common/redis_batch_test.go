// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

const wrongTypeReply = "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"

type redisExchange struct {
	req     []byte
	resp    string
	sentLen int // bytes of the client's write, defaults to len(req)
	newConn bool
}

func newRedisDBTestContext(t *testing.T) (*EBPFParseContext, *[]request.Span) {
	t.Helper()
	ctx := NewEBPFParseContext(nil, nil, nil)
	var err error
	ctx.redisDBCache, err = simplelru.NewLRU[BpfConnectionInfoT, int](10, nil)
	require.NoError(t, err)

	extra := &[]request.Span{}
	ctx.emitSpans = func(spans []request.Span) { *extra = append(*extra, spans...) }
	return ctx, extra
}

func matchRedisExchange(t *testing.T, ctx *EBPFParseContext, x redisExchange) request.Span {
	t.Helper()
	event := makeRedisTCPEvent(directionSend)
	event.FirstLen = uint32(max(x.sentLen, len(x.req)))
	event.NewConn = x.newConn

	span, ignore, matched, err := matchRedis(ctx, event,
		largebuf.NewLargeBufferFrom(x.req), largebuf.NewLargeBufferFrom([]byte(x.resp)))
	require.NoError(t, err)
	require.True(t, matched)
	require.False(t, ignore)
	return span
}

func TestRedisClientBatch(t *testing.T) {
	set1, set2 := respArray("SET", "k1", "v1"), respArray("SET", "k2", "v2")
	get1 := respArray("GET", "k1")
	multi, exec := respArray("MULTI"), respArray("EXEC")
	sets := respPipeline(set1, set2, set1)

	tests := []struct {
		name      string
		exchange  redisExchange
		op        string
		text      string
		sanitized string
		size      int
		errorCode string
	}{
		{
			name:     "single command",
			exchange: redisExchange{req: set1, resp: "+OK\r\n"},
			op:       "SET", text: "SET k1 v1", sanitized: "SET k1 ?",
		},
		{
			name:     "single truncated command",
			exchange: redisExchange{req: set1[:len(set1)-4], sentLen: 2000, resp: "+OK\r\n"},
			op:       "SET", text: "SET k1", sanitized: "SET k1",
		},
		{
			name:     "one command over many keys is no batch",
			exchange: redisExchange{req: respArray("MGET", "a", "b"), resp: "*2\r\n$-1\r\n$-1\r\n"},
			op:       "MGET", text: "MGET a b", sanitized: "MGET a b",
		},
		{
			name:     "same command",
			exchange: redisExchange{req: respPipeline(set1, set2), resp: "+OK\r\n+OK\r\n"},
			op:       "PIPELINE SET", text: "SET k1 v1; SET k2 v2", sanitized: "SET k1 ?; SET k2 ?", size: 2,
		},
		{
			name: "same command in mixed case",
			exchange: redisExchange{
				req:  respPipeline(respArray("get", "a"), respArray("GET", "b")),
				resp: "$-1\r\n$-1\r\n",
			},
			op: "PIPELINE get", text: "get a; GET b", sanitized: "get a; GET b", size: 2,
		},
		{
			name:     "identical texts are reported once",
			exchange: redisExchange{req: respPipeline(get1, get1), resp: "$-1\r\n$-1\r\n"},
			op:       "PIPELINE GET", text: "GET k1", sanitized: "GET k1", size: 2,
		},
		{
			name:     "mixed commands",
			exchange: redisExchange{req: respPipeline(set1, get1), resp: "+OK\r\n$2\r\nv1\r\n"},
			op:       "PIPELINE", text: "SET k1 v1; GET k1", sanitized: "SET k1 ?; GET k1", size: 2,
		},
		{
			name: "first failing command sets the error",
			exchange: redisExchange{
				req:  respPipeline(set1, respArray("LPUSH", "k1", "x"), respArray("NOPE")),
				resp: "+OK\r\n" + wrongTypeReply + "-ERR unknown command\r\n",
			},
			op: "PIPELINE", text: "SET k1 v1; LPUSH k1 x; NOPE", sanitized: "SET k1 ?; LPUSH k1 ?; NOPE",
			size: 3, errorCode: "WRONGTYPE",
		},
		{
			name:     "replies cut before the last command",
			exchange: redisExchange{req: respPipeline(set1, set2), resp: "+OK\r\n"},
			op:       "PIPELINE SET", text: "SET k1 v1; SET k2 v2", sanitized: "SET k1 ?; SET k2 ?", size: 2,
		},
		{
			name:     "cut between commands",
			exchange: redisExchange{req: sets, sentLen: 2 * len(sets), resp: "+OK\r\n"},
			op:       "PIPELINE", text: "SET k1 v1; SET k2 v2; SET k1 v1", sanitized: "SET k1 ?; SET k2 ?; SET k1 ?",
		},
		{
			name:     "cut inside the last value",
			exchange: redisExchange{req: sets[:len(sets)-3], sentLen: 2 * len(sets), resp: "+OK\r\n"},
			op:       "PIPELINE", text: "SET k1 v1; SET k2 v2; SET k1", sanitized: "SET k1 ?; SET k2 ?; SET k1",
		},
		{
			name:     "cut before the name of the second command",
			exchange: redisExchange{req: sets[:len(set1)+3], sentLen: len(sets), resp: "+OK\r\n"},
			op:       "PIPELINE", text: "SET k1 v1", sanitized: "SET k1 ?",
		},
		{
			name:     "cut right after the first command",
			exchange: redisExchange{req: set1, sentLen: len(sets), resp: "+OK\r\n"},
			op:       "PIPELINE", text: "SET k1 v1", sanitized: "SET k1 ?",
		},
		{
			name: "transaction of the same command",
			exchange: redisExchange{
				req:  respPipeline(multi, set1, set2, exec),
				resp: "+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n+OK\r\n+OK\r\n",
			},
			op: "MULTI SET", text: "SET k1 v1; SET k2 v2", sanitized: "SET k1 ?; SET k2 ?", size: 2,
		},
		{
			name: "mixed transaction with an error in the EXEC reply",
			exchange: redisExchange{
				req:  respPipeline(multi, set1, respArray("LPUSH", "k1", "x"), exec),
				resp: "+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n+OK\r\n" + wrongTypeReply,
			},
			op: "MULTI", text: "SET k1 v1; LPUSH k1 x", sanitized: "SET k1 ?; LPUSH k1 ?",
			size: 2, errorCode: "WRONGTYPE",
		},
		{
			name: "transaction of one command",
			exchange: redisExchange{
				req:  respPipeline(multi, set1, exec),
				resp: "+OK\r\n+QUEUED\r\n*1\r\n" + wrongTypeReply,
			},
			op: "SET", text: "SET k1 v1", sanitized: "SET k1 ?", errorCode: "WRONGTYPE",
		},
		{
			name:     "truncated transaction",
			exchange: redisExchange{req: respPipeline(multi, set1, set2), sentLen: 2000, resp: "+OK\r\n"},
			op:       "MULTI", text: "SET k1 v1; SET k2 v2", sanitized: "SET k1 ?; SET k2 ?",
		},
		{
			name:     "empty transaction",
			exchange: redisExchange{req: respPipeline(multi, exec), resp: "+OK\r\n*0\r\n"},
			op:       "MULTI",
		},
		{
			name: "commands after a transaction",
			exchange: redisExchange{
				req:  respPipeline(multi, set1, exec, get1),
				resp: "+OK\r\n+QUEUED\r\n*1\r\n+OK\r\n$2\r\nv1\r\n",
			},
			op: "PIPELINE", text: "MULTI; SET k1 v1; EXEC; GET k1", sanitized: "MULTI; SET k1 ?; EXEC; GET k1", size: 4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, extra := newRedisDBTestContext(t)
			span := matchRedisExchange(t, ctx, tt.exchange)

			assert.Empty(t, *extra, "a client batch is one span")
			assert.Equal(t, request.EventTypeRedisClient, span.Type)
			assert.Equal(t, tt.op, span.Method)
			assert.Equal(t, tt.op, span.TraceName())
			assert.Equal(t, tt.text, span.Path)
			assert.Equal(t, tt.sanitized, span.DBQueryTextSanitized)
			assert.Equal(t, tt.size, span.DBBatchSize)
			assert.Equal(t, tt.errorCode, span.DBError.ErrorCode)
			assert.Equal(t, tt.errorCode != "", span.Status == 1)
		})
	}
}

func TestRedisClientBatchKeepsEventIDs(t *testing.T) {
	ctx, _ := newRedisDBTestContext(t)
	req := respPipeline(respArray("LPOP", "jobs"), respArray("LLEN", "jobs"))
	event := makeRedisTCPEvent(directionSend)
	event.FirstLen = uint32(len(req))
	event.Tp.TraceId = [16]uint8{1}
	event.Tp.SpanId = [8]uint8{2}

	// a job taken by the first command is rooted at the event's span
	span, _, _, err := matchRedis(ctx, event,
		largebuf.NewLargeBufferFrom(req),
		largebuf.NewLargeBufferFrom([]byte("$1\r\n7\r\n:0\r\n")))
	require.NoError(t, err)
	assert.Equal(t, event.Tp.TraceId, [16]uint8(span.TraceID))
	assert.Equal(t, event.Tp.SpanId, [8]uint8(span.SpanID))
}

// Calls that share a connection can all be written before the first reply arrives.
func TestRedisSeparateWritesAreNoBatch(t *testing.T) {
	get1, get2 := respArray("GET", "k1"), respArray("GET", "k2")
	lpush := respArray("LPUSH", "k1", "x")
	multi, exec := respArray("MULTI"), respArray("EXEC")

	type result struct {
		op, text  string
		size      int
		errorCode string
	}
	tests := []struct {
		name   string
		writes [][]byte
		resp   string
		want   []result
	}{
		{
			name:   "one command per write",
			writes: [][]byte{get1, get2, lpush},
			resp:   "$-1\r\n$-1\r\n" + wrongTypeReply,
			want: []result{
				{op: "GET", text: "GET k1"},
				{op: "GET", text: "GET k2"},
				{op: "LPUSH", text: "LPUSH k1 x", errorCode: "WRONGTYPE"},
			},
		},
		{
			name:   "a pipeline, then a command of another caller",
			writes: [][]byte{respPipeline(get1, get2), lpush},
			resp:   "$-1\r\n$-1\r\n" + wrongTypeReply,
			want: []result{
				{op: "PIPELINE GET", text: "GET k1; GET k2", size: 2},
				{op: "LPUSH", text: "LPUSH k1 x", errorCode: "WRONGTYPE"},
			},
		},
		{
			name:   "a transaction, then a command of another caller",
			writes: [][]byte{respPipeline(multi, get1, lpush, exec), get2},
			resp:   "+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n$-1\r\n" + wrongTypeReply + "$-1\r\n",
			want: []result{
				{op: "MULTI", text: "GET k1; LPUSH k1 x", size: 2, errorCode: "WRONGTYPE"},
				{op: "GET", text: "GET k2"},
			},
		},
		{
			name:   "one command over two writes",
			writes: [][]byte{get1[:4], get1[4:], get2},
			resp:   "$-1\r\n$-1\r\n",
			want:   []result{{op: "GET", text: "GET k1"}, {op: "GET", text: "GET k2"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, extra := newRedisDBTestContext(t)
			event := makeRedisTCPEvent(directionSend)
			event.FirstLen = uint32(len(tt.writes[0]))

			span, ignore, matched, err := matchRedis(ctx, event,
				largebuf.NewLargeBufferFrom(respPipeline(tt.writes...)), largebuf.NewLargeBufferFrom([]byte(tt.resp)))
			require.NoError(t, err)
			require.True(t, matched)
			require.False(t, ignore)

			var got []result
			for _, s := range append([]request.Span{span}, *extra...) {
				got = append(got, result{op: s.Method, text: s.Path, size: s.DBBatchSize, errorCode: s.DBError.ErrorCode})
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRedisClientBatchTracksDB(t *testing.T) {
	ctx, _ := newRedisDBTestContext(t)
	get := respArray("GET", "k")
	namespace := func(req []byte) string {
		return matchRedisExchange(t, ctx, redisExchange{req: req, resp: "+OK\r\n"}).DBNamespace
	}

	assert.Empty(t, namespace(respArray("SELECT", "2")))
	assert.Equal(t, "2", namespace(respPipeline(get, respArray("SELECT", "4"))), "the database it started in")
	assert.Equal(t, "4", namespace(get))
}

func TestRedisDefaultDB(t *testing.T) {
	get := redisExchange{req: respArray("GET", "k"), resp: "$-1\r\n"}
	first := func(x redisExchange) redisExchange {
		x.newConn = true
		return x
	}
	command := func(resp string, args ...string) redisExchange {
		return redisExchange{req: respArray(args...), resp: resp}
	}

	tests := []struct {
		name      string
		exchanges []redisExchange
		want      []string
	}{
		{
			name:      "connection seen from its start",
			exchanges: []redisExchange{first(get), get},
			want:      []string{"0", "0"},
		},
		{
			name:      "connection already open at attach",
			exchanges: []redisExchange{get, get},
			want:      []string{"", ""},
		},
		{
			name:      "select on an open connection",
			exchanges: []redisExchange{command("+OK\r\n", "SELECT", "2"), get},
			want:      []string{"", "2"},
		},
		{
			name:      "select on a new connection",
			exchanges: []redisExchange{first(command("+OK\r\n", "SELECT", "2")), get},
			want:      []string{"0", "2"},
		},
		{
			name:      "failed select",
			exchanges: []redisExchange{first(command("-ERR DB index is out of range\r\n", "SELECT", "99")), get},
			want:      []string{"0", "0"},
		},
		{
			name:      "reset goes back to the default",
			exchanges: []redisExchange{command("+OK\r\n", "SELECT", "2"), command("+RESET\r\n", "RESET"), get},
			want:      []string{"", "2", "0"},
		},
		{
			name: "select inside a pipeline",
			exchanges: []redisExchange{first(redisExchange{
				req:  respPipeline(respArray("CLIENT", "SETNAME", "x"), respArray("SELECT", "4")),
				resp: "+OK\r\n+OK\r\n",
			}), get},
			want: []string{"0", "4"},
		},
		{
			name: "first commands truncated, they may hide a select",
			exchanges: []redisExchange{first(redisExchange{
				req: respPipeline(respArray("CLIENT", "SETNAME", "x")), sentLen: 500, resp: "+OK\r\n",
			}), get},
			want: []string{"", ""},
		},
		{
			name:      "a new connection reuses the address of an old one",
			exchanges: []redisExchange{command("+OK\r\n", "SELECT", "2"), first(get)},
			want:      []string{"", "0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, _ := newRedisDBTestContext(t)
			var got []string
			for _, x := range tt.exchanges {
				got = append(got, matchRedisExchange(t, ctx, x).DBNamespace)
			}
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("second write truncated, it may hide a select", func(t *testing.T) {
		ctx, _ := newRedisDBTestContext(t)
		event := makeRedisTCPEvent(directionSend)
		event.NewConn = true
		event.FirstLen = uint32(len(get.req))
		event.ReqLen = event.FirstLen + 500

		_, _, _, err := matchRedis(ctx, event,
			largebuf.NewLargeBufferFrom(get.req), largebuf.NewLargeBufferFrom([]byte(get.resp)))
		require.NoError(t, err)
		assert.Empty(t, matchRedisExchange(t, ctx, get).DBNamespace)
	})

	t.Run("tracking disabled", func(t *testing.T) {
		ctx := NewEBPFParseContext(nil, nil, nil)
		assert.Empty(t, matchRedisExchange(t, ctx, first(get)).DBNamespace)
	})
}

func goRedisRecord(t *testing.T, buf []byte, cmdCount uint16, newConn bool) *ringbuf.Record {
	t.Helper()
	event := GoRedisClientInfo{Type: EventTypeGoRedis, CmdCount: cmdCount}
	if newConn {
		event.NewConn = 1
	}
	event.Conn.S_port, event.Conn.D_port = 51234, 6379
	// the probe copies the whole write buffer, whatever its content
	copy(event.Buf[:], buf)
	event.BufLen = uint16(len(event.Buf))

	var raw bytes.Buffer
	require.NoError(t, binary.Write(&raw, binary.LittleEndian, &event))
	return &ringbuf.Record{RawSample: raw.Bytes()}
}

func TestGoRedisBatch(t *testing.T) {
	set1, set2 := respArray("set", "k1", "v1"), respArray("set", "k2", "v2")

	tests := []struct {
		name     string
		buf      []byte
		cmdCount uint16
		op       string
		text     string
		size     int
		status   int
	}{
		{name: "single command", buf: set1, cmdCount: 1, op: "set", text: "set k1 v1"},
		{
			name: "single command over the bytes of an earlier pipeline",
			buf:  respPipeline(set1, set2), cmdCount: 1, op: "set", text: "set k1 v1",
		},
		{
			name: "pipeline over the bytes of a longer one",
			buf:  respPipeline(set1, set2, respArray("get", "k1")), cmdCount: 2,
			op: "PIPELINE set", text: "set k1 v1; set k2 v2", size: 2,
		},
		{
			name: "transaction",
			buf:  respPipeline(respArray("multi"), set1, set2, respArray("exec")), cmdCount: 4,
			op: "MULTI set", text: "set k1 v1; set k2 v2", size: 2,
		},
		{
			name: "truncated pipeline keeps its size",
			buf:  bytes.Repeat(set1, 20), cmdCount: 20, op: "PIPELINE",
			text: strings.Repeat("set k1 v1; ", 8) + "set k1", size: 20,
		},
		{
			name: "pipeline whose start left the write buffer",
			buf:  []byte("rest of a value\r\n"), cmdCount: 3, op: "PIPELINE", size: 3,
		},
		{name: "unreadable single command", buf: []byte("rest of a value\r\n"), cmdCount: 1, status: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, extra := newRedisDBTestContext(t)
			span, ignore, err := ReadGoRedisRequestIntoSpan(ctx, goRedisRecord(t, tt.buf, tt.cmdCount, true))
			require.NoError(t, err)
			assert.False(t, ignore)
			assert.Empty(t, *extra)
			assert.Equal(t, tt.op, span.Method)
			assert.Equal(t, tt.size, span.DBBatchSize)
			assert.Equal(t, tt.status, span.Status)
			assert.Equal(t, tt.text, span.Path)
		})
	}
}

func TestGoRedisDefaultDB(t *testing.T) {
	ctx, _ := newRedisDBTestContext(t)
	namespace := func(newConn bool, args ...string) string {
		span, _, err := ReadGoRedisRequestIntoSpan(ctx, goRedisRecord(t, respArray(args...), 1, newConn))
		require.NoError(t, err)
		return span.DBNamespace
	}

	assert.Empty(t, namespace(false, "get", "k"), "already open at attach")
	assert.Equal(t, "0", namespace(true, "get", "k"))
	assert.Equal(t, "0", namespace(false, "select", "3"))
	assert.Equal(t, "3", namespace(false, "get", "k"))
}

func TestGoRedisUnknownConnectionHasNoDB(t *testing.T) {
	ctx, _ := newRedisDBTestContext(t)
	record := goRedisRecord(t, respArray("get", "k"), 1, true)
	event, err := ReinterpretCast[GoRedisClientInfo](record.RawSample)
	require.NoError(t, err)
	event.Conn = BpfConnectionInfoT{}

	span, _, err := ReadGoRedisRequestIntoSpan(ctx, record)
	require.NoError(t, err)
	assert.Empty(t, span.DBNamespace)
	assert.Zero(t, ctx.redisDBCache.Len())
}
