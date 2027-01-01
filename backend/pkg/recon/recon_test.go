package recon

import "testing"

func hasPlaybook(s Surface, want Playbook) bool {
	for _, p := range s.Playbooks {
		if p == want {
			return true
		}
	}
	return false
}

func TestClassify(t *testing.T) {
	manifest := Classify("app.example.com", []string{
		"https://app.example.com/users/123/profile",
		"https://app.example.com/fetch?url=https://internal.example/",
		"https://app.example.com/search?q=test",
		"https://app.example.com/item?id=42&sort=price",
		"https://app.example.com/oauth/authorize?client_id=x&redirect_uri=https://app.example.com/cb",
		"https://app.example.com/graphql",
		"https://app.example.com/avatar/upload",
		"https://app.example.com/checkout?coupon=SAVE10&amount=100",
		"https://app.example.com/about",
		"https://app.example.com/about", // duplicate dropped
		"not a url",
		"",
	}, []string{"jwt"})

	if len(manifest.Surfaces) != 9 {
		t.Fatalf("surfaces = %d, want 9: %+v", len(manifest.Surfaces), manifest.Surfaces)
	}
	byPath := make(map[string]Surface)
	for _, s := range manifest.Surfaces {
		byPath[s.Path] = s
	}
	checks := []struct {
		path string
		want Playbook
	}{
		{"/users/123/profile", PlaybookIDOR},
		{"/fetch", PlaybookSSRF},
		{"/search", PlaybookXSS},
		{"/item", PlaybookSQLi},
		{"/item", PlaybookIDOR},
		{"/oauth/authorize", PlaybookOAuth},
		{"/graphql", PlaybookGraphQL},
		{"/avatar/upload", PlaybookFileUpload},
		{"/checkout", PlaybookRace},
		{"/checkout", PlaybookBusinessLogic},
	}
	for _, check := range checks {
		if !hasPlaybook(byPath[check.path], check.want) {
			t.Errorf("%s missing playbook %s (has %v)", check.path, check.want, byPath[check.path].Playbooks)
		}
	}
	if len(byPath["/about"].Playbooks) != 0 {
		t.Errorf("/about should have no playbooks, has %v", byPath["/about"].Playbooks)
	}
	// Ranked: highest score first, plain page last.
	if manifest.Surfaces[len(manifest.Surfaces)-1].Path != "/about" {
		t.Errorf("last surface = %s, want /about", manifest.Surfaces[len(manifest.Surfaces)-1].Path)
	}
	if manifest.Counts[PlaybookIDOR] < 2 {
		t.Errorf("idor count = %d, want >= 2", manifest.Counts[PlaybookIDOR])
	}
}

func TestClassify_JWTNeedsAuthSurface(t *testing.T) {
	manifest := Classify("app.example.com", []string{
		"https://app.example.com/login",
		"https://app.example.com/public",
	}, []string{"jwt"})
	byPath := make(map[string]Surface)
	for _, s := range manifest.Surfaces {
		byPath[s.Path] = s
	}
	if !hasPlaybook(byPath["/login"], PlaybookJWT) {
		t.Errorf("/login should suggest jwt, has %v", byPath["/login"].Playbooks)
	}
	if hasPlaybook(byPath["/public"], PlaybookJWT) {
		t.Errorf("/public should not suggest jwt")
	}
}
