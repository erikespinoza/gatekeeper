// Package audit writes structured JSON audit events using log/slog.
package audit

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
)

var logNewlineReplacer = strings.NewReplacer("\r", "", "\n", "")

func sanitizeLogField(s string) string {
	return logNewlineReplacer.Replace(s)
}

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
		slog.String("timestamp", sanitizeLogField(ev.Timestamp)),
		slog.String("identity", sanitizeLogField(ev.Identity)),
		slog.String("auth_method", sanitizeLogField(ev.AuthMethod)),
		slog.String("source_ip", sanitizeLogField(ev.SourceIP)),
		slog.String("target", sanitizeLogField(ev.Target)),
		slog.String("outcome", sanitizeLogField(ev.Outcome)),
	}
	if ev.Detail != "" {
		attrs = append(attrs, slog.String("detail", sanitizeLogField(ev.Detail)))
	}
	l.log.LogAttrs(nil, slog.LevelInfo, "audit", attrs...)
}
