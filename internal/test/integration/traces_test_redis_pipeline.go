// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

// A redis pipeline puts several commands in one socket write. They reach Jaeger as
// one span, a child of the request that issued the pipeline.
func testTracesRedisPipeline(t *testing.T) {
	waitForTestComponentsSub(t, "http://localhost:8381", "/redis-pipeline")

	for range 3 {
		ti.DoHTTPGet(t, "http://localhost:8381/redis-pipeline", 200)
	}

	trace := redisRequestTrace(t, "/redis-pipeline", 1)
	assertRedisSpan(t, trace, "PIPELINE",
		jaeger.Tag{Key: "db.operation.batch.size", Type: "int64", Value: float64(4)},
		jaeger.Tag{
			Key: "db.query.text", Type: "string",
			Value: "SET obi-pipeline-1 rocks; SET obi-pipeline-2 rocks; GET obi-pipeline-1; GET obi-pipeline-2",
		},
	)

	for _, command := range []string{"SET", "GET"} {
		assert.Empty(t, trace.FindByOperationName(command, "client"), "pipelined commands have no span of their own")
	}
}

func testTracesRedisBatches(t *testing.T) {
	ti.DoHTTPGet(t, "http://localhost:8381/redis-batches", 200)

	const batches = 4
	trace := redisRequestTrace(t, "/redis-batches", batches)

	defaultDB := jaeger.Tag{Key: "db.namespace", Type: "string", Value: "0"}
	size := func(n int) jaeger.Tag {
		return jaeger.Tag{Key: "db.operation.batch.size", Type: "int64", Value: float64(n)}
	}

	assertRedisSpan(t, trace, "PIPELINE SET", size(3), defaultDB)
	assertRedisSpan(t, trace, "MULTI INCRBY", size(2), defaultDB)
	assertRedisSpan(t, trace, "PIPELINE", size(2), defaultDB,
		jaeger.Tag{Key: "error.type", Type: "string", Value: "WRONGTYPE"},
		jaeger.Tag{Key: "db.response.status_code", Type: "string", Value: "WRONGTYPE"},
	)
	assertRedisSpan(t, trace, "PIPELINE STRLEN", size(2),
		jaeger.Tag{Key: "db.namespace", Type: "string", Value: "3"},
	)
}

// Calls that share a connection aren't a pipeline, even when all are sent before the first reply.
func testTracesRedisSharedConnection(t *testing.T) {
	ti.DoHTTPGet(t, "http://localhost:8381/redis-shared-connection", 200)

	const calls = 3
	trace := redisRequestTrace(t, "/redis-shared-connection", calls)
	assert.Len(t, trace.FindByOperationName("TTL", "client"), calls)
	assert.Empty(t, trace.FindByOperationName("PIPELINE TTL", "client"))
}

// OBI can't tell the database of a connection it didn't see from its start.
func testTracesRedisEarlyConnection(t *testing.T) {
	ti.DoHTTPGet(t, "http://localhost:8381/redis-early-connection", 200)

	trace := redisRequestTrace(t, "/redis-early-connection", 1)
	spans := trace.FindByOperationName("GETRANGE", "client")
	require.Len(t, spans, 1)

	_, found := jaeger.FindIn(spans[0].Tags, "db.namespace")
	assert.False(t, found, "the database of an already open connection is unknown")
}

// The background loop pipelines its commands with no request behind them, so the
// pipeline's span is the root of a trace of its own.
func testTracesRedisPipelineNoParent(t *testing.T) {
	const wantTraces = 4

	var traces []jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		tags := url.QueryEscape(`{"db.query.text":"SADD obi-bg-set a; SADD obi-bg-set b; SMEMBERS obi-bg-set; SMEMBERS obi-bg-set"}`)
		traces = queryRedisTraces(ct, "PIPELINE&tags="+tags)
		require.GreaterOrEqual(ct, len(traces), wantTraces)
	}, testTimeout, 100*time.Millisecond)

	for _, trace := range traces {
		require.Len(t, trace.Spans, 1, "a parentless pipeline is the only span of its trace")

		_, hasParent := trace.ParentOf(&trace.Spans[0])
		assert.False(t, hasParent)
		_, found := jaeger.FindIn(trace.Spans[0].Tags, "db.operation.batch.size")
		assert.True(t, found)
	}
}

func queryRedisTraces(ct *assert.CollectT, operation string) []jaeger.Trace {
	resp, err := getJaeger(jaegerQueryURL + "?service=main&operation=" + operation)
	require.NoError(ct, err)
	require.NotNil(ct, resp)
	require.Equal(ct, http.StatusOK, resp.StatusCode)

	var tq jaeger.TracesQuery
	require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
	return tq.Data
}

// redisRequestTrace returns a trace of the endpoint with at least minSpans redis spans.
func redisRequestTrace(t *testing.T, path string, minSpans int) jaeger.Trace {
	t.Helper()

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		traces := queryRedisTraces(ct, url.QueryEscape("GET "+path))
		require.NotEmpty(ct, traces)

		trace = traces[0]
		require.GreaterOrEqual(ct, countRedisSpans(trace), minSpans)
	}, testTimeout, 100*time.Millisecond)
	return trace
}

// countRedisSpans ignores what the driver sends when it connects.
func countRedisSpans(trace jaeger.Trace) int {
	count := 0
	for _, span := range trace.Spans {
		system, ok := jaeger.FindIn(span.Tags, "db.system.name")
		if !ok || system.Value != "redis" || span.OperationName == "SELECT" || strings.HasSuffix(span.OperationName, "CLIENT") {
			continue
		}
		count++
	}
	return count
}

func assertRedisSpan(t *testing.T, trace jaeger.Trace, operation string, tags ...jaeger.Tag) {
	t.Helper()

	spans := trace.FindByOperationName(operation, "client")
	require.Len(t, spans, 1, operation)

	tags = append(tags, jaeger.Tag{Key: "db.operation.name", Type: "string", Value: operation})
	diff := spans[0].Diff(tags...)
	assert.Empty(t, diff, diff.String())

	_, ok := trace.ParentOf(&spans[0])
	assert.True(t, ok, "%s belongs to the request that issued it", operation)
}
