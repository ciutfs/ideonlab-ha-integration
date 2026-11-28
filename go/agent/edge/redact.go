package edge

import (
	"regexp"
	"sync"
)

var secretRE = regexp.MustCompile(`idl_(?:enroll|agent)_[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|(?i)(token|code|password|secret|credential)=[^&\s]+`)

func redact(s string) string {
	return secretRE.ReplaceAllString(s, "[redacted]")
}

type ring struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func newRing(max int) *ring {
	if max < 1 {
		max = 200
	}
	return &ring{max: max}
}

func (r *ring) add(line string) {
	line = redact(line)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
	if len(r.lines) > r.max {
		r.lines = append([]string(nil), r.lines[len(r.lines)-r.max:]...)
	}
}

func (r *ring) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

type redactWriter struct{ ring *ring }

func (w redactWriter) Write(p []byte) (int, error) {
	w.ring.add(string(p))
	return len(p), nil
}
