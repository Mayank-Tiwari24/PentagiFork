package pconfig

import (
	"fmt"
	"strings"
)

// Tier is a model capability/cost band. Roles map to tiers so a preset can
// re-price a whole flow by changing three model names instead of thirteen
// agent configs.
type Tier string

const (
	TierHigh Tier = "high" // orchestrator, pentester, chain reasoning
	TierMid  Tier = "mid"  // coder, generator/refiner, adviser
	TierLow  Tier = "low"  // searcher, enricher, reflector, summarizer-class work
)

// RoleTier maps each agent role to its default tier.
func RoleTier(role ProviderOptionsType) Tier {
	switch role {
	case OptionsTypePrimaryAgent, OptionsTypePentester, OptionsTypeAssistant:
		return TierHigh
	case OptionsTypeCoder, OptionsTypeGenerator, OptionsTypeRefiner, OptionsTypeAdviser, OptionsTypeInstaller:
		return TierMid
	default:
		return TierLow
	}
}

// Preset names a tiering strategy.
type Preset string

const (
	// PresetEco: HIGH roles keep the strong model, everything else drops
	// a band. Default direction for cost-sensitive scans.
	PresetEco Preset = "eco"
	// PresetMax: every role at HIGH. Temporary escalation for one hard
	// objective, never the standing default.
	PresetMax Preset = "max"
	// PresetTest: every role at LOW for smoke tests and pipeline checks.
	PresetTest Preset = "test"
	// PresetDefault leaves the provider config untouched.
	PresetDefault Preset = ""
)

// ParsePreset validates a preset name from config/env.
func ParsePreset(raw string) (Preset, error) {
	switch Preset(strings.ToLower(strings.TrimSpace(raw))) {
	case PresetEco:
		return PresetEco, nil
	case PresetMax:
		return PresetMax, nil
	case PresetTest:
		return PresetTest, nil
	case PresetDefault, "default":
		return PresetDefault, nil
	default:
		return PresetDefault, fmt.Errorf("pconfig: unknown model tier preset %q (want eco, max, test)", raw)
	}
}

// tierFor resolves a role's effective tier under a preset.
func tierFor(preset Preset, role ProviderOptionsType) Tier {
	switch preset {
	case PresetMax:
		return TierHigh
	case PresetTest:
		return TierLow
	case PresetEco:
		if RoleTier(role) == TierHigh {
			return TierHigh
		}
		return TierLow
	default:
		return RoleTier(role)
	}
}

// ApplyPreset returns a copy of pc with each role's model set from the
// tier model map under the preset. Fallback: a missing tier model falls
// back to the next available band (high->mid->low, then upward), and a
// role keeps its configured model when no tier model is available at all.
// The input config is never mutated; PresetDefault returns it unchanged.
func ApplyPreset(pc *ProviderConfig, preset Preset, tierModels map[Tier]string) *ProviderConfig {
	if pc == nil || preset == PresetDefault {
		return pc
	}
	out := *pc
	apply := func(role ProviderOptionsType, current *AgentConfig) *AgentConfig {
		model := resolveTierModel(tierFor(preset, role), tierModels)
		if model == "" {
			return current
		}
		next := AgentConfig{}
		if current != nil {
			next = *current
		}
		next.Model = model
		return &next
	}
	out.Simple = apply(OptionsTypeSimple, pc.Simple)
	out.SimpleJSON = apply(OptionsTypeSimpleJSON, pc.SimpleJSON)
	out.PrimaryAgent = apply(OptionsTypePrimaryAgent, pc.PrimaryAgent)
	out.Assistant = apply(OptionsTypeAssistant, pc.Assistant)
	out.Generator = apply(OptionsTypeGenerator, pc.Generator)
	out.Refiner = apply(OptionsTypeRefiner, pc.Refiner)
	out.Adviser = apply(OptionsTypeAdviser, pc.Adviser)
	out.Reflector = apply(OptionsTypeReflector, pc.Reflector)
	out.Searcher = apply(OptionsTypeSearcher, pc.Searcher)
	out.Enricher = apply(OptionsTypeEnricher, pc.Enricher)
	out.Coder = apply(OptionsTypeCoder, pc.Coder)
	out.Installer = apply(OptionsTypeInstaller, pc.Installer)
	out.Pentester = apply(OptionsTypePentester, pc.Pentester)
	return &out
}

func resolveTierModel(tier Tier, tierModels map[Tier]string) string {
	order := map[Tier][]Tier{
		TierHigh: {TierHigh, TierMid, TierLow},
		TierMid:  {TierMid, TierLow, TierHigh},
		TierLow:  {TierLow, TierMid, TierHigh},
	}
	for _, candidate := range order[tier] {
		if model := strings.TrimSpace(tierModels[candidate]); model != "" {
			return model
		}
	}
	return ""
}

// FallbackModel returns the model to retry with when the current model
// fails with outage/rate-limit/context-overflow: one band down, never up
// (escalation is an operator decision, not a retry side effect).
func FallbackModel(role ProviderOptionsType, tierModels map[Tier]string) string {
	switch RoleTier(role) {
	case TierHigh:
		return resolveTierModel(TierMid, tierModels)
	case TierMid:
		return resolveTierModel(TierLow, tierModels)
	default:
		return ""
	}
}
