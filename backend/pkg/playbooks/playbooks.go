// Package playbooks holds the curated top-12 hunt playbooks.
//
// Knowledge is disclosed progressively: agents first see a one-line summary
// per playbook matched to a classified surface, and fetch the full detail
// only when a signal confirms the surface is worth hunting. That keeps
// prompt tokens focused instead of dumping every methodology into every
// chain. Content is original to this project, written for authorized
// testing only.
package playbooks

import (
	"fmt"
	"sort"
	"strings"

	"pentagi/pkg/recon"
)

// Playbook is one curated hunt methodology.
type Playbook struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Summary          string   `json:"summary"`
	Triggers         []string `json:"triggers"`
	Prerequisites    []string `json:"prerequisites"`
	Steps            []string `json:"steps"`
	RequiredEvidence []string `json:"required_evidence"`
	NegativeControls []string `json:"negative_controls"`
	ChainNext        []string `json:"chain_next"`
	Provenance       string   `json:"provenance"`
}

const provenance = "Original PentagiFork playbook; authorized testing only, stay inside RoE scope."

var catalog = map[string]Playbook{
	"idor": {
		ID: "idor", Title: "Insecure Direct Object Reference",
		Summary:          "Swap object identifiers across accounts and roles to prove broken object-level authorization.",
		Triggers:         []string{"numeric or UUID object ids in path/query", "user/account/order/document endpoints"},
		Prerequisites:    []string{"two test accounts at same role", "one higher/lower role if available"},
		Steps:            []string{"capture own object request", "replay with other account's object id", "try unauthenticated replay", "try id enumeration boundaries (0, -1, neighbours)", "check write verbs (PUT/PATCH/DELETE) not only GET"},
		RequiredEvidence: []string{"request/response pair showing other account's data", "own-account baseline response"},
		NegativeControls: []string{"random nonexistent id returns 403/404", "own id with other session is denied where expected"},
		ChainNext:        []string{"business-logic", "oauth"},
	},
	"ssrf": {
		ID: "ssrf", Title: "Server-Side Request Forgery",
		Summary:          "Prove the server fetches attacker-chosen URLs and can reach non-public destinations.",
		Triggers:         []string{"url/uri/callback/webhook/fetch parameters", "image/avatar import from URL", "PDF/screenshot generators"},
		Prerequisites:    []string{"operator-controlled callback listener inside RoE", "allowlisted external canary URL"},
		Steps:            []string{"confirm server-side fetch with canary", "test redirect from canary to internal address", "test alternate IP encodings only against RoE-approved internal test host", "check cloud metadata reachability only if RoE explicitly allows", "measure timing/error differences for blind cases"},
		RequiredEvidence: []string{"callback log with server source", "response or timing proof of internal reach"},
		NegativeControls: []string{"non-routable canary produces no callback", "allowlisted public URL behaves normally"},
		ChainNext:        []string{"cloud-metadata", "file-upload"},
	},
	"xss": {
		ID: "xss", Title: "Cross-Site Scripting",
		Summary:          "Prove attacker input executes in a victim browser context, stored over reflected.",
		Triggers:         []string{"search/comment/profile fields", "rich text, markdown, file names rendered in UI"},
		Prerequisites:    []string{"test account that can view stored content", "browser confirmation, not just reflection"},
		Steps:            []string{"map reflection context (HTML, attribute, JS, URL)", "test context-appropriate breakouts", "store payload and view as second account", "check CSP and sanitizer behaviour", "prove execution with harmless marker"},
		RequiredEvidence: []string{"screenshot or DOM proof of execution", "stored payload location and viewer role"},
		NegativeControls: []string{"encoded payload renders inert", "same field in plain-text context does not execute"},
		ChainNext:        []string{"oauth", "business-logic"},
	},
	"sqli": {
		ID: "sqli", Title: "SQL Injection",
		Summary:          "Prove user input changes SQL query structure with boolean/time/error differentials.",
		Triggers:         []string{"id/category/sort/filter parameters", "search and reporting endpoints"},
		Prerequisites:    []string{"baseline response timing profile", "permission for time-delay probes in RoE"},
		Steps:            []string{"single-quote and comment probes", "boolean true/false pair", "time-delay pair with repeated trials", "union column count only after injection confirmed", "identify DB type from errors, avoid bulk extraction"},
		RequiredEvidence: []string{"true/false response differential", "payload lines preserved from tool output"},
		NegativeControls: []string{"escaped input returns baseline", "false condition matches baseline timing"},
		ChainNext:        []string{"file-upload", "business-logic"},
	},
	"oauth": {
		ID: "oauth", Title: "OAuth / OIDC Flow Abuse",
		Summary:          "Test redirect URI validation, state/nonce, code replay and account linking.",
		Triggers:         []string{"authorize/callback/token endpoints", "social login, SSO, SAML"},
		Prerequisites:    []string{"two test accounts", "RoE explicitly covers the identity provider flow"},
		Steps:            []string{"tamper redirect_uri host/path/subdomain", "remove or replay state", "replay authorization code", "link attacker IdP account to victim local account", "check token audience/issuer validation"},
		RequiredEvidence: []string{"full redirect chain capture", "session established as wrong account"},
		NegativeControls: []string{"unregistered redirect_uri rejected", "replayed code rejected"},
		ChainNext:        []string{"jwt", "idor"},
	},
	"jwt": {
		ID: "jwt", Title: "JWT Validation Flaws",
		Summary:          "Test algorithm confusion, weak secrets, missing expiry/audience and claim tampering.",
		Triggers:         []string{"Bearer JWT in API traffic", "auth cookies containing JWT"},
		Prerequisites:    []string{"own valid token", "offline cracking only with RoE permission and wordlist limits"},
		Steps:            []string{"decode header/claims, note alg/kid/exp/aud", "alg=none and RS256->HS256 confusion", "kid path traversal / SQLi probes", "tamper role/sub claims with invalid signature", "expired token replay"},
		RequiredEvidence: []string{"tampered token accepted response", "original token baseline"},
		NegativeControls: []string{"random signature rejected", "expired token rejected in control"},
		ChainNext:        []string{"idor", "oauth"},
	},
	"graphql": {
		ID: "graphql", Title: "GraphQL Authorization and Introspection",
		Summary:          "Use schema discovery and field-level authorization tests on GraphQL APIs.",
		Triggers:         []string{"/graphql endpoint", "GraphiQL/playground exposed"},
		Prerequisites:    []string{"test accounts per role", "introspection permission noted in RoE"},
		Steps:            []string{"introspection query for schema", "list mutations and sensitive fields", "field-level authz with low-privilege token", "batching/alias abuse for rate limits", "nested query depth cost check"},
		RequiredEvidence: []string{"schema excerpt", "unauthorized field data response"},
		NegativeControls: []string{"same field denied via REST or higher role required", "introspection disabled response"},
		ChainNext:        []string{"idor", "business-logic"},
	},
	"file-upload": {
		ID: "file-upload", Title: "File Upload Bypass",
		Summary:          "Prove uploaded files can be stored, reached and executed or rendered dangerously.",
		Triggers:         []string{"avatar/attachment/import/media upload", "document conversion features"},
		Prerequisites:    []string{"harmless marker file", "RoE permission for executable-extension probes"},
		Steps:            []string{"baseline allowed types and storage URL", "double extension and case variations", "content-type vs magic-byte mismatch", "SVG/HTML stored rendering", "path traversal in filename", "check execution of uploaded marker"},
		RequiredEvidence: []string{"uploaded file URL and fetched content", "execution or rendering proof"},
		NegativeControls: []string{"executable extension rejected in control", "uploaded file served as attachment with safe type"},
		ChainNext:        []string{"xss", "ssrf"},
	},
	"business-logic": {
		ID: "business-logic", Title: "Business Logic Abuse",
		Summary:          "Break workflow assumptions: price, quantity, state order, coupon and refund rules.",
		Triggers:         []string{"cart/checkout/coupon/refund/transfer flows", "multi-step wizards"},
		Prerequisites:    []string{"test account with test balance/items", "cleanup plan for created orders"},
		Steps:            []string{"negative/zero/huge quantity and price", "skip or reorder workflow steps", "reuse coupon/refund tokens", "currency and rounding mismatches", "state transitions after cancellation"},
		RequiredEvidence: []string{"before/after balance or order state", "server accepted invalid state"},
		NegativeControls: []string{"normal flow charges correct amount", "invalid value rejected in control field"},
		ChainNext:        []string{"race-condition", "idor"},
	},
	"race-condition": {
		ID: "race-condition", Title: "Race Conditions",
		Summary:          "Fire parallel requests at single-use actions to prove missing atomicity.",
		Triggers:         []string{"coupon redeem, claim, vote, withdraw, transfer", "one-time tokens"},
		Prerequisites:    []string{"repeatable test resource", "request count limits agreed in RoE"},
		Steps:            []string{"single request baseline", "parallel burst with synchronized start", "count successes vs allowed", "repeat to confirm not a fluke", "check balance/state consistency after"},
		RequiredEvidence: []string{"burst log with multiple successes", "final state showing double-spend"},
		NegativeControls: []string{"sequential repeats are rejected", "burst on idempotent endpoint stays single"},
		ChainNext:        []string{"business-logic"},
	},
	"cloud-metadata": {
		ID: "cloud-metadata", Title: "Cloud Metadata Exposure",
		Summary:          "Check whether SSRF or misconfiguration reaches instance metadata; credentials are never exfiltrated.",
		Triggers:         []string{"SSRF confirmed", "cloud-hosted target in RoE", "metadata URL hints in errors"},
		Prerequisites:    []string{"explicit RoE permission for metadata endpoint checks", "stop at reachability proof, do not dump credentials"},
		Steps:            []string{"confirm SSRF primitive first", "request metadata root path only", "note IMDSv1 vs token-required behaviour", "stop before credential paths unless RoE says otherwise", "report reachability with redacted evidence"},
		RequiredEvidence: []string{"metadata root response status/headers, redacted", "SSRF primitive proof"},
		NegativeControls: []string{"external canary fetch works but metadata blocked", "token-required response (401) documented"},
		ChainNext:        []string{"ssrf"},
	},
	"exploit-research": {
		ID: "exploit-research", Title: "Known-Vulnerability Exploit Research",
		Summary:          "Match fingerprinted versions to known CVEs and prove applicability before any PoC runs.",
		Triggers:         []string{"version banners, package fingerprints", "CVE hints from scanners"},
		Prerequisites:    []string{"exact version evidence", "PoC source review and hash recorded", "operator approval for high-impact classes"},
		Steps:            []string{"fingerprint product and version precisely", "check vendor advisory and backport status", "read PoC source, record hash, remove destructive parts", "declare success marker before running", "run in sandbox against in-scope target only", "negative control with patched/irrelevant input"},
		RequiredEvidence: []string{"version proof", "PoC hash and diff", "success marker output"},
		NegativeControls: []string{"non-vulnerable version/input does not trigger", "marker absent without payload"},
		ChainNext:        []string{"file-upload", "ssrf"},
	},
}

// All returns every playbook sorted by ID.
func All() []Playbook {
	out := make([]Playbook, 0, len(catalog))
	for _, pb := range catalog {
		pb.Provenance = provenance
		out = append(out, pb)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns the full playbook detail for progressive disclosure.
func Get(id string) (Playbook, bool) {
	pb, ok := catalog[strings.ToLower(strings.TrimSpace(id))]
	if ok {
		pb.Provenance = provenance
	}
	return pb, ok
}

// Summary is the lean first-disclosure form.
type Summary struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

// ForSurface returns 1-2 playbook summaries matched to a classified
// surface, in the surface's ranked playbook order.
func ForSurface(surface recon.Surface) []Summary {
	out := make([]Summary, 0, 2)
	for _, id := range surface.Playbooks {
		if pb, ok := Get(string(id)); ok {
			out = append(out, Summary{ID: pb.ID, Title: pb.Title, Summary: pb.Summary})
		}
		if len(out) == 2 {
			break
		}
	}
	return out
}

// ForManifest maps each manifest surface URL to its playbook summaries.
func ForManifest(manifest recon.Manifest) map[string][]Summary {
	out := make(map[string][]Summary)
	for _, surface := range manifest.Surfaces {
		if summaries := ForSurface(surface); len(summaries) > 0 {
			out[surface.URL] = summaries
		}
	}
	return out
}

// RenderDetail formats one playbook for the agent.
func RenderDetail(pb Playbook) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Playbook: %s (%s)\n%s\n", pb.Title, pb.ID, pb.Summary)
	section := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&sb, "\n## %s\n", title)
		for _, item := range items {
			fmt.Fprintf(&sb, "- %s\n", item)
		}
	}
	section("Triggers", pb.Triggers)
	section("Prerequisites", pb.Prerequisites)
	section("Steps", pb.Steps)
	section("Required evidence", pb.RequiredEvidence)
	section("Negative controls", pb.NegativeControls)
	section("Chain next", pb.ChainNext)
	fmt.Fprintf(&sb, "\nProvenance: %s\n", pb.Provenance)
	return sb.String()
}
