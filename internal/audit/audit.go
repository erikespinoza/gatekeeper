// Package audit writes structured JSON audit events using log/slog.
package audit

import (
	"io"
	"log/slog"
	"os"
	"time"
)

// Event represents a single auditable authentication, authorization, or relay event.
type Event struct {
	Timestamp  string `json:"timestamp"`
	Identity   string `json:"identity"`
	AuthMethod string `json:"auth_method"`
	SourceIP   string `json:"source_ip"`
	Target     string `json:"target"`
	Outcome    string `json:"outcome"`
	Detail     string `json:"detail,omitempty"`
}

// Logger writes structured JSON audit records.
type Logger struct {
	log *slog.Logger
}

// New creates a Logger writing JSON lines to w (defaults to os.Stderr).
func New(w io.Writer) *Logger {
	if w == nil {
		w = os.Stderr
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})
	return &Logger{log: slog.New(h)}
}

// Log emits ev as a structured JSON log line, filling Timestamp in UTC
// RFC3339Nano format when empty.
func (l *Logger) Log(ev Event) {
	if l == nil || l.log == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	attrs := []slog.Attr{
		slog.String("timestamp", ev.Timestamp),
		slog.String("identity", ev.Identity),
		slog.String("auth_method", ev.AuthMethod),
		slog.String("source_ip", ev.SourceIP),
		slog.String("target", ev.Target),
		slog.String("outcome", ev.Outcome),
	}
	if ev.Detail != "" {
		attrs = append(attrs, slog.String("detail", ev.Detail))
	}
	l.log.LogAttrs(nil, slog.LevelInfo, "audit", attrs...)
}
