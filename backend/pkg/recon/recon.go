// Package recon is the deterministic surface classification layer.
//
// Raw enumeration output should never go straight to an LLM: this package
// classifies URLs/endpoints into attack surfaces and suggested playbooks
// from path, query, parameter and technology signals, ranks them, and
// emits a structured manifest the agent plans from. No LLM, no network,
// fully deterministic and table-testable.
package recon

import (
	"net/url"
	"sort"
	"strings"
)

// Playbook identifies a curated hunt playbook.
type Playbook string

const (
	PlaybookIDOR          Playbook = "idor"
	PlaybookSSRF          Playbook = "ssrf"
	PlaybookXSS           Playbook = "xss"
	PlaybookSQLi          Playbook = "sqli"
	PlaybookOAuth         Playbook = "oauth"
	PlaybookJWT           Playbook = "jwt"
	PlaybookGraphQL       Playbook = "graphql"
	PlaybookFileUpload    Playbook = "file-upload"
	PlaybookBusinessLogic Playbook = "business-logic"
	PlaybookRace          Playbook = "race-condition"
	PlaybookCloudMetadata Playbook = "cloud-metadata"
)

// Surface is one classified endpoint.
type Surface struct {
	URL       string     `json:"url"`
	Host      string     `json:"host"`
	Path      string     `json:"path"`
	Params    []string   `json:"params,omitempty"`
	Playbooks []Playbook `json:"playbooks,omitempty"`
	Signals   []string   `json:"signals,omitempty"`
	Score     int        `json:"score"`
	AuthHint  bool       `json:"auth_hint,omitempty"`
}

// Manifest is the ranked recon output handed to the agent.
type Manifest struct {
	Target   string           `json:"target"`
	Tech     []string         `json:"tech,omitempty"`
	Surfaces []Surface        `json:"surfaces"`
	Counts   map[Playbook]int `json:"counts,omitempty"`
}

var (
	idorParams    = set("id", "user_id", "userid", "account_id", "order_id", "invoice_id", "doc_id", "file_id", "profile_id", "customer_id", "uid", "pid")
	ssrfParams    = set("url", "uri", "redirect", "redirect_uri", "next", "return", "returnurl", "callback", "webhook", "fetch", "proxy", "image_url", "avatar_url", "feed", "host", "target", "dest", "destination", "link", "src")
	xssParams     = set("q", "query", "search", "keyword", "name", "comment", "message", "title", "input", "text", "ref", "term")
	sqliParams    = set("id", "cat", "category", "sort", "order", "filter", "where", "column", "table", "page", "limit", "offset")
	uploadHints   = []string{"upload", "avatar", "attachment", "import", "media", "file"}
	oauthHints    = []string{"oauth", "authorize", "openid", "oidc", "sso", "saml", "callback", "token"}
	graphqlHints  = []string{"graphql", "graphiql", "playground"}
	raceHints     = []string{"coupon", "redeem", "checkout", "payment", "transfer", "withdraw", "claim", "vote", "like", "apply"}
	businessHints = []string{"price", "discount", "quantity", "amount", "balance", "credit", "refund", "cart", "order"}
	authHints     = []string{"login", "signin", "auth", "account", "admin", "dashboard", "settings", "profile", "password", "reset"}
)

func set(values ...string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, v := range values {
		out[v] = true
	}
	return out
}

// Classify turns raw URLs (and optional technology fingerprints) into a
// ranked manifest. Invalid or duplicate URLs are dropped.
func Classify(target string, rawURLs []string, tech []string) Manifest {
	seen := make(map[string]bool)
	manifest := Manifest{Target: target, Tech: tech, Counts: make(map[Playbook]int)}

	for _, raw := range rawURLs {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true

		surface, ok := classifyOne(raw, tech)
		if !ok {
			continue
		}
		for _, playbook := range surface.Playbooks {
			manifest.Counts[playbook]++
		}
		manifest.Surfaces = append(manifest.Surfaces, surface)
	}

	sort.Slice(manifest.Surfaces, func(i, j int) bool {
		if manifest.Surfaces[i].Score != manifest.Surfaces[j].Score {
			return manifest.Surfaces[i].Score > manifest.Surfaces[j].Score
		}
		return manifest.Surfaces[i].URL < manifest.Surfaces[j].URL
	})
	return manifest
}

func classifyOne(raw string, tech []string) (Surface, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return Surface{}, false
	}

	surface := Surface{URL: raw, Host: parsed.Host, Path: parsed.Path}
	pathLower := strings.ToLower(parsed.Path)
	playbooks := make(map[Playbook]bool)
	add := func(playbook Playbook, signal string, score int) {
		if !playbooks[playbook] {
			playbooks[playbook] = true
			surface.Playbooks = append(surface.Playbooks, playbook)
		}
		surface.Signals = append(surface.Signals, signal)
		surface.Score += score
	}

	for param := range parsed.Query() {
		surface.Params = append(surface.Params, param)
	}
	sort.Strings(surface.Params)

	for _, param := range surface.Params {
		lower := strings.ToLower(param)
		if idorParams[lower] {
			add(PlaybookIDOR, "id-like parameter "+param, 30)
		}
		if ssrfParams[lower] {
			add(PlaybookSSRF, "url-like parameter "+param, 35)
		}
		if xssParams[lower] {
			add(PlaybookXSS, "reflective parameter "+param, 20)
		}
		if sqliParams[lower] {
			add(PlaybookSQLi, "query-shaping parameter "+param, 25)
		}
		if businessHintsContain(lower) {
			add(PlaybookBusinessLogic, "value parameter "+param, 20)
		}
	}

	// Numeric or UUID path segments are object references: IDOR surface.
	for _, segment := range strings.Split(parsed.Path, "/") {
		if isNumeric(segment) || isUUID(segment) {
			add(PlaybookIDOR, "object reference in path", 30)
			break
		}
	}

	for _, hint := range uploadHints {
		if strings.Contains(pathLower, hint) {
			add(PlaybookFileUpload, "upload path hint "+hint, 30)
			break
		}
	}
	for _, hint := range oauthHints {
		if strings.Contains(pathLower, hint) {
			add(PlaybookOAuth, "auth-flow path hint "+hint, 30)
			break
		}
	}
	for _, hint := range graphqlHints {
		if strings.Contains(pathLower, hint) {
			add(PlaybookGraphQL, "graphql endpoint", 35)
			break
		}
	}
	for _, hint := range raceHints {
		if strings.Contains(pathLower, hint) {
			add(PlaybookRace, "state-changing path hint "+hint, 25)
			break
		}
	}
	for _, hint := range authHints {
		if strings.Contains(pathLower, hint) {
			surface.AuthHint = true
			surface.Score += 10
			break
		}
	}
	if strings.Contains(strings.ToLower(raw), "169.254.169.254") ||
		strings.Contains(strings.ToLower(raw), "metadata.google") {
		add(PlaybookCloudMetadata, "cloud metadata reference", 40)
	}

	// Technology fingerprints sharpen suggestions without inventing them.
	for _, t := range tech {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "jwt", "jsonwebtoken":
			if surface.AuthHint {
				add(PlaybookJWT, "jwt technology on auth surface", 25)
			}
		case "graphql", "apollo", "hasura":
			add(PlaybookGraphQL, "graphql technology fingerprint", 15)
		case "wordpress", "wpscan":
			if strings.Contains(pathLower, "wp-") {
				surface.Signals = append(surface.Signals, "wordpress path")
				surface.Score += 10
			}
		}
	}

	sort.Slice(surface.Playbooks, func(i, j int) bool { return surface.Playbooks[i] < surface.Playbooks[j] })
	return surface, true
}

func businessHintsContain(param string) bool {
	for _, hint := range businessHints {
		if param == hint {
			return true
		}
	}
	return false
}

func isNumeric(segment string) bool {
	if segment == "" {
		return false
	}
	for _, c := range segment {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isUUID(segment string) bool {
	if len(segment) != 36 {
		return false
	}
	for i, c := range segment {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return false
			}
		}
	}
	return true
}
