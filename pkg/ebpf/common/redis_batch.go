// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"strings"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const (
	redisPipeline          = "PIPELINE"
	redisMulti             = "MULTI"
	redisExec              = "EXEC"
	redisBatchTextSplitter = "; "
)

// redisCommandStream is the commands a client sent together, as far as they were captured.
type redisCommandStream struct {
	cmds []redisCommand
	// total is the number of commands sent, 0 when the capture doesn't tell
	total int
	// more is set when the client sent commands that are not in cmds
	more bool
}

// complete reports whether every command sent is in cmds
func (s *redisCommandStream) complete() bool {
	return !s.more && s.total == len(s.cmds)
}

func (s *redisCommandStream) isBatch() bool {
	return len(s.cmds) > 1 || s.total > 1 || (len(s.cmds) == 1 && s.more)
}

type redisOperation struct {
	redisCommand
	// batchSize is 0 for a single command and for a batch of unknown size
	batchSize int
	status    int
	dbError   request.DBError
}

// redisBatchOperation describes a pipeline or a transaction as one operation, following
// https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/db/redis.md
func redisBatchOperation(s redisCommandStream, replies []redisReply) redisOperation {
	name := redisPipeline
	cmds := s.cmds
	total := s.total

	if isRedisTransaction(s) {
		name = redisMulti
		cmds = cmds[1:]
		total = 0 // whether an incomplete one ends with EXEC is unknown
		if s.complete() {
			cmds = cmds[:len(cmds)-1]
			total = len(cmds)
			replies = withExecReplies(replies, len(s.cmds), total)
		}
	}

	op := redisOperation{batchSize: total}
	op.status, op.dbError = firstRedisError(replies)

	if total == 1 && len(cmds) == 1 {
		op.redisCommand = cmds[0]
		op.batchSize = 0
		return op
	}

	op.op = name
	if s.complete() && sameRedisOp(cmds) {
		op.op += " " + cmds[0].op
	}
	op.text = joinRedisTexts(cmds, func(c *redisCommand) string { return c.text })
	op.sanitizedText = joinRedisTexts(cmds, func(c *redisCommand) string { return c.sanitizedText })

	return op
}

func isRedisTransaction(s redisCommandStream) bool {
	if len(s.cmds) == 0 || !strings.EqualFold(s.cmds[0].op, redisMulti) {
		return false
	}

	for i := range s.cmds {
		if strings.EqualFold(s.cmds[i].op, redisExec) {
			return i == len(s.cmds)-1 && s.complete()
		}
	}

	return !s.complete()
}

// withExecReplies adds the results EXEC returns in its own reply, where the errors
// of the queued commands are.
func withExecReplies(replies []redisReply, execAt, queued int) []redisReply {
	if len(replies) != execAt {
		return replies
	}

	results := parseRedisReplies(replies[execAt-1].elements, queued)
	return append(replies, results...)
}

func firstRedisError(replies []redisReply) (int, request.DBError) {
	for i := range replies {
		if replies[i].status != 0 {
			return replies[i].status, replies[i].dbError
		}
	}
	return 0, request.DBError{}
}

func sameRedisOp(cmds []redisCommand) bool {
	for i := range cmds {
		if !strings.EqualFold(cmds[i].op, cmds[0].op) {
			return false
		}
	}
	return len(cmds) > 0
}

func joinRedisTexts(cmds []redisCommand, text func(*redisCommand) string) string {
	same := true
	texts := make([]string, len(cmds))
	for i := range cmds {
		texts[i] = text(&cmds[i])
		same = same && texts[i] == texts[0]
	}

	if same && len(texts) > 0 {
		return texts[0]
	}
	return strings.Join(texts, redisBatchTextSplitter)
}
