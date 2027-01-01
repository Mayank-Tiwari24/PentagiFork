package playbooks

import (
	"strings"
	"testing"

	"pentagi/pkg/recon"
)

func TestPlaybooks_CatalogComplete(t *testing.T) {
	all := All()
	if len(all) != 12 {
		t.Fatalf("catalog size = %d, want 12", len(all))
	}
	for _, pb := range all {
		if pb.Summary == "" || len(pb.Steps) == 0 || len(pb.RequiredEvidence) == 0 || len(pb.NegativeControls) == 0 {
			t.Fatalf("playbook %s incomplete: %+v", pb.ID, pb)
		}
		if !strings.Contains(pb.Provenance, "authorized") {
			t.Fatalf("playbook %s missing provenance", pb.ID)
		}
	}
}

func TestPlaybooks_RetrievalPrecision(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://app.example.com/api/users/123", "idor"},
		{"https://app.example.com/fetch?url=https://x.test", "ssrf"},
		{"https://app.example.com/search?q=hi", "xss"},
		{"https://app.example.com/oauth/authorize?client_id=1", "oauth"},
		{"https://app.example.com/graphql", "graphql"},
		{"https://app.example.com/avatar/upload", "file-upload"},
		{"https://app.example.com/checkout/coupon/redeem", "race-condition"},
	}
	hits := 0
	for _, tc := range cases {
		manifest := recon.Classify("app.example.com", []string{tc.url}, nil)
		if len(manifest.Surfaces) == 0 {
			t.Errorf("%s: no surface classified", tc.url)
			continue
		}
		summaries := ForSurface(manifest.Surfaces[0])
		found := false
		for _, s := range summaries {
			if s.ID == tc.want {
				found = true
			}
		}
		if found {
			hits++
		} else {
			t.Errorf("%s: want %s in %v", tc.url, tc.want, summaries)
		}
		if len(summaries) > 2 {
			t.Errorf("%s: progressive disclosure returned %d summaries, want <=2", tc.url, len(summaries))
		}
	}
	if precision := float64(hits) / float64(len(cases)); precision < 0.8 {
		t.Fatalf("retrieval precision = %.2f, want >= 0.80", precision)
	}
}

func TestPlaybooks_GetAndRender(t *testing.T) {
	pb, ok := Get("SSRF")
	if !ok {
		t.Fatal("Get(SSRF) not found")
	}
	rendered := RenderDetail(pb)
	for _, want := range []string{"Negative controls", "Required evidence", "Chain next"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered playbook missing %q", want)
		}
	}
	if _, ok := Get("nope"); ok {
		t.Fatal("unknown playbook should not resolve")
	}
}
