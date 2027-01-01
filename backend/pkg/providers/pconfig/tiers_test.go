package pconfig

import "testing"

func tierModels() map[Tier]string {
	return map[Tier]string{TierHigh: "pro", TierMid: "mid", TierLow: "flash"}
}

func baseConfig() *ProviderConfig {
	return &ProviderConfig{
		PrimaryAgent: &AgentConfig{Model: "orig"},
		Pentester:    &AgentConfig{Model: "orig"},
		Coder:        &AgentConfig{Model: "orig"},
		Searcher:     &AgentConfig{Model: "orig"},
	}
}

func TestTiers_Presets(t *testing.T) {
	eco := ApplyPreset(baseConfig(), PresetEco, tierModels())
	if eco.PrimaryAgent.Model != "pro" || eco.Pentester.Model != "pro" {
		t.Fatalf("eco high roles = %s/%s", eco.PrimaryAgent.Model, eco.Pentester.Model)
	}
	if eco.Coder.Model != "flash" || eco.Searcher.Model != "flash" {
		t.Fatalf("eco should drop mid/low to flash: %s/%s", eco.Coder.Model, eco.Searcher.Model)
	}

	max := ApplyPreset(baseConfig(), PresetMax, tierModels())
	if max.Searcher.Model != "pro" || max.Coder.Model != "pro" {
		t.Fatalf("max preset = %s/%s", max.Searcher.Model, max.Coder.Model)
	}

	test := ApplyPreset(baseConfig(), PresetTest, tierModels())
	if test.PrimaryAgent.Model != "flash" {
		t.Fatalf("test preset = %s", test.PrimaryAgent.Model)
	}

	original := baseConfig()
	if ApplyPreset(original, PresetDefault, tierModels()) != original {
		t.Fatal("default preset must return config unchanged")
	}
	if eco == nil || baseConfig().PrimaryAgent.Model != "orig" {
		t.Fatal("input config must not be mutated")
	}
}

func TestTiers_Fallback(t *testing.T) {
	// Missing high falls back to mid, then low.
	eco := ApplyPreset(baseConfig(), PresetEco, map[Tier]string{TierLow: "flash"})
	if eco.PrimaryAgent.Model != "flash" {
		t.Fatalf("fallback high->low = %s", eco.PrimaryAgent.Model)
	}
	// No tier models: configured model survives.
	none := ApplyPreset(baseConfig(), PresetMax, nil)
	if none.PrimaryAgent.Model != "orig" {
		t.Fatalf("no tier models = %s, want orig", none.PrimaryAgent.Model)
	}
	if got := FallbackModel(OptionsTypePentester, tierModels()); got != "mid" {
		t.Fatalf("pentester fallback = %s", got)
	}
	if got := FallbackModel(OptionsTypeSearcher, tierModels()); got != "" {
		t.Fatalf("low role fallback = %q, want empty", got)
	}
}

func TestTiers_ParsePreset(t *testing.T) {
	for raw, want := range map[string]Preset{"eco": PresetEco, "MAX": PresetMax, " test ": PresetTest, "": PresetDefault} {
		got, err := ParsePreset(raw)
		if err != nil || got != want {
			t.Fatalf("ParsePreset(%q) = %v, %v", raw, got, err)
		}
	}
	if _, err := ParsePreset("turbo"); err == nil {
		t.Fatal("unknown preset should error")
	}
}
