package terminal

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeRunner simulates tmux: panes accumulate sent input as echoed output.
type fakeRunner struct {
	panes   map[string]*strings.Builder
	noTmux  bool
	killed  []string
	created []string
}

func newFake() *fakeRunner { return &fakeRunner{panes: make(map[string]*strings.Builder)} }

func (f *fakeRunner) run(_ context.Context, command string) (string, error) {
	switch {
	case strings.Contains(command, "command -v tmux"):
		if f.noTmux {
			return "MISSING", nil
		}
		return "/usr/bin/tmux", nil
	case strings.Contains(command, "new-session"):
		name := extractQuoted(command)
		f.panes[name] = &strings.Builder{}
		f.created = append(f.created, name)
		return "", nil
	case strings.Contains(command, "send-keys") && strings.Contains(command, " -l "):
		parts := strings.Split(command, "'")
		// tmux send-keys -t 'name' -l 'input' && ...
		name, input := parts[1], parts[3]
		if pane, ok := f.panes[name]; ok {
			pane.WriteString("$ " + input + "\noutput-of-" + input + "\n")
		}
		return "", nil
	case strings.Contains(command, "capture-pane"):
		name := extractQuoted(command)
		if pane, ok := f.panes[name]; ok {
			return pane.String(), nil
		}
		return "", errors.New("no pane")
	case strings.Contains(command, "kill-session"):
		name := extractQuoted(command)
		delete(f.panes, name)
		f.killed = append(f.killed, name)
		return "", nil
	case strings.Contains(command, "C-c"):
		return "", nil
	}
	return "", nil
}

func extractQuoted(command string) string {
	parts := strings.Split(command, "'")
	if len(parts) > 1 {
		return parts[1]
	}
	return ""
}

func TestSessions_StateDeltaAndStale(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	fake := newFake()
	m := NewManager(fake.run, 2, time.Hour)
	ctx := context.Background()

	if err := m.Create(ctx, "msf", "msfconsole -q", now); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := m.Create(ctx, "msf", "", now); !errors.Is(err, ErrSessionExists) {
		t.Fatalf("duplicate create = %v", err)
	}
	delta, stale, err := m.Read(ctx, "msf", now)
	if err != nil || stale || !strings.Contains(delta, "output-of-msfconsole") {
		t.Fatalf("first read = %q stale=%v err=%v", delta, stale, err)
	}
	// No new output: delta empty, stale after repeated unchanged reads.
	delta, _, _ = m.Read(ctx, "msf", now)
	if delta != "" {
		t.Fatalf("second read delta = %q, want empty", delta)
	}
	_, stale, _ = m.Read(ctx, "msf", now)
	if !stale {
		t.Fatal("unchanged pane should report stale")
	}
	// State preserved across sends.
	if err := m.Send(ctx, "msf", "use exploit/x", now); err != nil {
		t.Fatalf("send: %v", err)
	}
	delta, stale, _ = m.Read(ctx, "msf", now)
	if stale || !strings.Contains(delta, "output-of-use exploit/x") || strings.Contains(delta, "msfconsole") {
		t.Fatalf("delta after send = %q stale=%v", delta, stale)
	}
	if err := m.Interrupt(ctx, "msf", now); err != nil {
		t.Fatalf("interrupt: %v", err)
	}
	if err := m.Kill(ctx, "msf"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if _, _, err := m.Read(ctx, "msf", now); !errors.Is(err, ErrNoSession) {
		t.Fatalf("read after kill = %v", err)
	}
}

func TestSessions_NoTmuxAndLimits(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	fake := newFake()
	fake.noTmux = true
	m := NewManager(fake.run, 1, time.Hour)
	if err := m.Create(context.Background(), "a", "", now); !errors.Is(err, ErrNoTmux) {
		t.Fatalf("no tmux = %v, want ErrNoTmux", err)
	}
	if err := m.Create(context.Background(), "bad name!", "", now); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("bad name = %v", err)
	}

	fake2 := newFake()
	m2 := NewManager(fake2.run, 1, time.Hour)
	_ = m2.Create(context.Background(), "one", "", now)
	if err := m2.Create(context.Background(), "two", "", now); !errors.Is(err, ErrTooManySession) {
		t.Fatalf("over limit = %v", err)
	}
}

func TestSessions_OrphanCleanup(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	fake := newFake()
	m := NewManager(fake.run, 8, time.Hour)
	ctx := context.Background()
	_ = m.Create(ctx, "old", "", now)
	_ = m.Create(ctx, "fresh", "", now.Add(90*time.Minute))
	removed := m.CleanupExpired(ctx, now.Add(2*time.Hour))
	if len(removed) != 1 || removed[0] != "old" {
		t.Fatalf("removed = %v, want [old]", removed)
	}
	if len(fake.killed) != 1 {
		t.Fatalf("tmux kill not issued for orphan: %v", fake.killed)
	}
	if names := m.List(now.Add(2 * time.Hour)); len(names) != 1 || names[0] != "fresh" {
		t.Fatalf("list = %v", names)
	}
}
