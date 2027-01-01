package services

import (
	"testing"
	"time"
)

func TestParseRoERequest_WindowHoursDefault(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	roe, err := parseRoERequest([]byte(`{"allow_hosts":["app.example.com"],"allow_ports":[443]}`), now)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !roe.StartsAt.Equal(now) || !roe.EndsAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("window = %s..%s, want 24h from now", roe.StartsAt, roe.EndsAt)
	}
}

func TestParseRoERequest_ExplicitWindowAndDeny(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"allow_cidrs":["203.0.113.0/24"],"deny_hosts":["admin.example.com"],
		"starts_at":"2027-01-02T00:00:00Z","ends_at":"2027-01-09T00:00:00Z","allow_private":false}`)
	roe, err := parseRoERequest(body, now)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(roe.DenyHosts) != 1 || roe.AllowPrivate {
		t.Fatalf("unexpected roe: %+v", roe)
	}
}

func TestParseRoERequest_InvalidRefused(t *testing.T) {
	now := time.Now()
	for name, body := range map[string]string{
		"no allow rules": `{"deny_hosts":["x.example.com"]}`,
		"bad cidr":       `{"allow_cidrs":["nope"]}`,
		"bad port":       `{"allow_hosts":["a.example.com"],"allow_ports":[70000]}`,
		"not json":       `{`,
	} {
		if _, err := parseRoERequest([]byte(body), now); err == nil {
			t.Fatalf("%s: invalid RoE accepted", name)
		}
	}
}
