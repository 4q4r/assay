package rotate

import "time"

// replayBuffer retains a request body while it is forwarded (§9.2). Once the
// body exceeds max_replay_body the request is marked not_replayable and the
// retained bytes are dropped; the stream itself is untouched.
type replayBuffer struct {
	limit    int
	body     []byte
	overflow bool
}

func newReplayBuffer(limit int) *replayBuffer {
	if limit < 0 {
		limit = 0
	}
	return &replayBuffer{limit: limit}
}

// Write captures as much of the body as the cap allows. It never fails and
// never short-writes: the caller is forwarding the same bytes either way.
func (b *replayBuffer) Write(p []byte) (int, error) {
	if b.overflow {
		return len(p), nil
	}
	if remaining := b.limit - len(b.body); remaining >= len(p) {
		b.body = append(b.body, p...)
		return len(p), nil
	}
	b.overflow = true
	b.body = nil
	return len(p), nil
}

// Body returns the retained bytes. The slice is owned by the buffer and must
// not be mutated by the caller.
func (b *replayBuffer) Body() []byte { return b.body }

// Overflowed reports that the body crossed max_replay_body.
func (b *replayBuffer) Overflowed() bool { return b.overflow }

// replayDecision is the §9.3 replay predicate. BytesWritten counts only final
// response bytes: interim 1xx answers are not a commit point.
type replayDecision struct {
	SilentSwap   bool
	BodyBuffered bool
	BytesWritten int
	Retries      int
	MaxRetries   int
	Now          time.Time
	Deadline     time.Time
}

// canReplay implements exactly the four conditions of §9.3.
func canReplay(decision replayDecision) bool {
	return decision.SilentSwap &&
		decision.BodyBuffered &&
		decision.BytesWritten == 0 &&
		decision.Retries < decision.MaxRetries &&
		decision.Now.Before(decision.Deadline)
}
