package scope

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Provisioning is the interim operator provisioning for an RoE, supplied
// via environment/config until RoE storage and UI land. Lists are
// comma-separated. The window is either explicit RFC3339 start/end or a
// duration in hours starting at build time.
type Provisioning struct {
	AllowHosts         string
	DenyHosts          string
	AllowCIDRs         string
	DenyCIDRs          string
	AllowPorts         string
	WindowHours        int
	WindowStart        string
	WindowEnd          string
	AllowPrivate       bool
	Mode               string
	FullPowerAck       bool
	SafeWriteAllowlist string
}

// BuildRoE parses provisioning into a validated RoE. Any parse problem is
// an error, never a silently widened scope.
func (p Provisioning) BuildRoE(now time.Time) (*RoE, error) {
	ports, err := parsePorts(p.AllowPorts)
	if err != nil {
		return nil, err
	}

	roe := &RoE{
		Version:            1,
		AllowHosts:         splitList(p.AllowHosts),
		DenyHosts:          splitList(p.DenyHosts),
		AllowCIDRs:         splitList(p.AllowCIDRs),
		DenyCIDRs:          splitList(p.DenyCIDRs),
		AllowPorts:         ports,
		AllowPrivate:       p.AllowPrivate,
		FullPowerAck:       p.FullPowerAck,
		SafeWriteAllowlist: splitList(p.SafeWriteAllowlist),
	}
	mode, err := NormalizeMode(p.Mode)
	if err != nil {
		return nil, err
	}
	roe.Mode = mode

	switch {
	case p.WindowStart != "" || p.WindowEnd != "":
		if p.WindowStart != "" {
			start, err := time.Parse(time.RFC3339, strings.TrimSpace(p.WindowStart))
			if err != nil {
				return nil, fmt.Errorf("%w: invalid window start %q", ErrNotConfigured, p.WindowStart)
			}
			roe.StartsAt = start
		}
		if p.WindowEnd != "" {
			end, err := time.Parse(time.RFC3339, strings.TrimSpace(p.WindowEnd))
			if err != nil {
				return nil, fmt.Errorf("%w: invalid window end %q", ErrNotConfigured, p.WindowEnd)
			}
			roe.EndsAt = end
		}
	case p.WindowHours > 0:
		roe.StartsAt = now
		roe.EndsAt = now.Add(time.Duration(p.WindowHours) * time.Hour)
	}

	if err := roe.Validate(); err != nil {
		return nil, err
	}
	return roe, nil
}

func splitList(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parsePorts(value string) ([]int, error) {
	var ports []int
	for _, part := range splitList(value) {
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrNotConfigured, part)
		}
		ports = append(ports, port)
	}
	return ports, nil
}
