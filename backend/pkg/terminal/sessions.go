// Package terminal provides persistent interactive sessions on top of the
// one-shot sandbox exec path, using tmux inside the sandbox container.
//
// One-shot exec cannot drive REPLs (msfconsole, sqlmap prompts, python,
// netcat listeners): output after detach is lost and input cannot be sent.
// A named tmux session keeps state across tool calls; the agent reads only
// the delta since its last read, so session output does not re-flood the
// context on every poll.
package terminal

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	ErrNoTmux         = errors.New("terminal: tmux is not available in the sandbox container")
	ErrSessionExists  = errors.New("terminal: session already exists")
	ErrNoSession      = errors.New("terminal: no such session")
	ErrTooManySession = errors.New("terminal: too many sessions")
	ErrInvalidName    = errors.New("terminal: invalid session name")
)

// Runner executes one shell command in the sandbox and returns its output.
// In production this is the existing Docker terminal exec path.
type Runner func(ctx context.Context, command string) (string, error)

// Session is one persistent tmux session.
type Session struct {
	Name      string
	CreatedAt time.Time
	LastUsed  time.Time
	// Offset is the byte offset into the captured pane already delivered
	// to the agent; reads return only what came after it.
	Offset int
	// LastHash detects a pane that stopped changing (stale prompt).
	LastHash string
	Stale    int
}

// Manager owns sessions for one flow. Safe for concurrent use.
type Manager struct {
	mu          sync.Mutex
	runner      Runner
	sessions    map[string]*Session
	maxSessions int
	ttl         time.Duration
	tmuxChecked bool
	tmuxPresent bool
}

// NewManager builds a manager. Defaults: 8 sessions, 2h idle TTL.
func NewManager(runner Runner, maxSessions int, ttl time.Duration) *Manager {
	if maxSessions <= 0 {
		maxSessions = 8
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	return &Manager{runner: runner, sessions: make(map[string]*Session), maxSessions: maxSessions, ttl: ttl}
}

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,40}$`)

func (m *Manager) ensureTmux(ctx context.Context) error {
	if m.tmuxChecked {
		if !m.tmuxPresent {
			return ErrNoTmux
		}
		return nil
	}
	out, err := m.runner(ctx, "command -v tmux || echo MISSING")
	m.tmuxChecked = true
	m.tmuxPresent = err == nil && !strings.Contains(out, "MISSING") && strings.Contains(out, "tmux")
	if !m.tmuxPresent {
		return ErrNoTmux
	}
	return nil
}

// Create starts a named session, optionally running an initial command.
func (m *Manager) Create(ctx context.Context, name, initialCommand string, now time.Time) error {
	if !namePattern.MatchString(name) {
		return ErrInvalidName
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[name]; ok {
		return ErrSessionExists
	}
	if len(m.sessions) >= m.maxSessions {
		return ErrTooManySession
	}
	if err := m.ensureTmux(ctx); err != nil {
		return err
	}
	if _, err := m.runner(ctx, fmt.Sprintf("tmux new-session -d -s %s", shellQuote(name))); err != nil {
		return fmt.Errorf("terminal: create session: %w", err)
	}
	m.sessions[name] = &Session{Name: name, CreatedAt: now, LastUsed: now}
	if strings.TrimSpace(initialCommand) != "" {
		return m.sendLocked(ctx, name, initialCommand, now)
	}
	return nil
}

// Send types input into the session and presses Enter.
func (m *Manager) Send(ctx context.Context, name, input string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sendLocked(ctx, name, input, now)
}

func (m *Manager) sendLocked(ctx context.Context, name, input string, now time.Time) error {
	session, ok := m.sessions[name]
	if !ok {
		return ErrNoSession
	}
	// -l sends the input literally; Enter is a separate key so embedded
	// newlines in the input cannot smuggle extra commands past review.
	cmd := fmt.Sprintf("tmux send-keys -t %s -l %s && tmux send-keys -t %s Enter",
		shellQuote(name), shellQuote(input), shellQuote(name))
	if _, err := m.runner(ctx, cmd); err != nil {
		return fmt.Errorf("terminal: send input: %w", err)
	}
	session.LastUsed = now
	return nil
}

// Interrupt sends Ctrl-C to the session.
func (m *Manager) Interrupt(ctx context.Context, name string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[name]
	if !ok {
		return ErrNoSession
	}
	if _, err := m.runner(ctx, fmt.Sprintf("tmux send-keys -t %s C-c", shellQuote(name))); err != nil {
		return fmt.Errorf("terminal: interrupt: %w", err)
	}
	session.LastUsed = now
	return nil
}

// Read returns only the output delta since the previous read, plus whether
// the pane looks stale (unchanged across consecutive reads).
func (m *Manager) Read(ctx context.Context, name string, now time.Time) (delta string, stale bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[name]
	if !ok {
		return "", false, ErrNoSession
	}
	out, err := m.runner(ctx, fmt.Sprintf("tmux capture-pane -t %s -p -S -2000", shellQuote(name)))
	if err != nil {
		return "", false, fmt.Errorf("terminal: capture pane: %w", err)
	}
	session.LastUsed = now

	hash := fmt.Sprintf("%d:%x", len(out), fnv(out))
	if hash == session.LastHash {
		session.Stale++
	} else {
		session.Stale = 0
		session.LastHash = hash
	}
	stale = session.Stale >= 2

	if session.Offset > len(out) {
		// Pane was cleared or scrolled; resync from the start.
		session.Offset = 0
	}
	delta = out[session.Offset:]
	session.Offset = len(out)
	return delta, stale, nil
}

// Kill ends a session and forgets it.
func (m *Manager) Kill(ctx context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[name]; !ok {
		return ErrNoSession
	}
	_, err := m.runner(ctx, fmt.Sprintf("tmux kill-session -t %s", shellQuote(name)))
	delete(m.sessions, name)
	if err != nil {
		return fmt.Errorf("terminal: kill session: %w", err)
	}
	return nil
}

// List returns live session names, expiring idle ones first.
func (m *Manager) List(now time.Time) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	names := make([]string, 0, len(m.sessions))
	for name := range m.sessions {
		names = append(names, name)
	}
	return names
}

// CleanupExpired kills sessions idle past the TTL so no orphan tmux
// sessions survive a finished or abandoned flow. Returns names removed.
func (m *Manager) CleanupExpired(ctx context.Context, now time.Time) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var removed []string
	for name, session := range m.sessions {
		if now.Sub(session.LastUsed) >= m.ttl {
			_, _ = m.runner(ctx, fmt.Sprintf("tmux kill-session -t %s", shellQuote(name)))
			delete(m.sessions, name)
			removed = append(removed, name)
		}
	}
	return removed
}

func (m *Manager) cleanupLocked(now time.Time) {
	for name, session := range m.sessions {
		if now.Sub(session.LastUsed) >= m.ttl {
			delete(m.sessions, name)
		}
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func fnv(s string) uint64 {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}
