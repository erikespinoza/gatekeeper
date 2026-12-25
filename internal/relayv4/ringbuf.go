package relayv4

import "sync"

// DefaultReconnectBufferBytes caps retained outbound bytes per session for
// /v4/reconnect replay (1 MiB).
const DefaultReconnectBufferBytes = 1 << 20

// replayBuffer retains up to cap recent bytes of server->client DATA along with
// cumulative byte offsets so /v4/reconnect can replay missed bytes safely.
type replayBuffer struct {
	mu   sync.Mutex
	cap  int
	buf  []byte
	base uint64
	end  uint64
}

func newReplayBuffer(capacity int) *replayBuffer {
	if capacity <= 0 {
		capacity = DefaultReconnectBufferBytes
	}
	return &replayBuffer{cap: capacity}
}

func (r *replayBuffer) Append(p []byte) {
	if len(p) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.end += uint64(len(p))
	if len(p) >= r.cap {
		// Keep only the tail that fits in cap.
		tail := p[len(p)-r.cap:]
		r.buf = append(r.buf[:0], tail...)
		r.base = r.end - uint64(len(r.buf))
		return
	}
	r.buf = append(r.buf, p...)
	if len(r.buf) > r.cap {
		drop := len(r.buf) - r.cap
		r.buf = append([]byte(nil), r.buf[drop:]...)
		r.base += uint64(drop)
	}
}

// SliceFrom returns a copy of bytes [ack, end] when ack lies inside the
// retained window [base, end].
func (r *replayBuffer) SliceFrom(ack uint64) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ack < r.base || ack > r.end {
		return nil, false
	}
	start := int(ack - r.base)
	out := make([]byte, len(r.buf)-start)
	copy(out, r.buf[start:])
	return out, true
}
