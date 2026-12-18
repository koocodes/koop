package policy

import (
	"strings"
	"testing"

	"github.com/koocodes/koop/internal/config"
)

func TestEvaluateMatchesStripeAndHubspotRules(t *testing.T) {
	raw := `{
	  "services": [
	    {
	      "name": "stripe",
	      "upstream": "https://api.stripe.com",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "prefix": "Bearer ",
	        "secret_env": "REAL_STRIPE_KEY"
	      },
	      "rules": [
	        { "method": "GET", "path": "/v1/*", "action": "allow" },
	        { "method": "POST", "path": "/v1/refunds", "action": "approve" },
	        { "method": "DELETE", "path": "/*", "action": "deny" }
	      ]
	    },
	    {
	      "name": "hubspot",
	      "upstream": "https://api.hubapi.com",
	      "auth": {
	        "type": "oauth2_refresh",
	        "token_url": "https://api.hubapi.com/oauth/v1/token",
	        "client_id_env": "HUBSPOT_CLIENT_ID",
	        "client_secret_env": "HUBSPOT_CLIENT_SECRET",
	        "refresh_token_env": "HUBSPOT_REFRESH_TOKEN"
	      },
	      "rules": [
	        { "method": "GET", "path": "/crm/v3/*", "action": "allow" },
	        { "method": "PATCH", "path": "/crm/v3/objects/deals/*", "action": "approve" }
	      ]
	    }
	  ]
	}`

	cfg, err := config.ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}

	stripeRules := cfg.Services[0].Rules
	if got := Evaluate(stripeRules, "GET", "/v1/charges"); got != config.ActionAllow {
		t.Fatalf("expected allow, got %s", got)
	}
	if got := Evaluate(stripeRules, "GET", "/v1/charges?limit=10"); got != config.ActionAllow {
		t.Fatalf("expected allow, got %s", got)
	}
	if got := Evaluate(stripeRules, "POST", "/v1/refunds"); got != config.ActionApprove {
		t.Fatalf("expected approve, got %s", got)
	}
	if got := Evaluate(stripeRules, "POST", "/v1/refunds?charge=ch_1"); got != config.ActionApprove {
		t.Fatalf("expected approve, got %s", got)
	}
	if got := Evaluate(stripeRules, "DELETE", "/v1/customers/cus_1"); got != config.ActionDeny {
		t.Fatalf("expected deny, got %s", got)
	}
	if got := Evaluate(stripeRules, "POST", "/v1/charges"); got != config.ActionDeny {
		t.Fatalf("expected fail-closed deny, got %s", got)
	}
	if got := Evaluate(stripeRules, "GET", "/v2/charges"); got != config.ActionDeny {
		t.Fatalf("expected fail-closed deny, got %s", got)
	}

	hubspotRules := cfg.Services[1].Rules
	if got := Evaluate(hubspotRules, "GET", "/crm/v3/objects/contacts"); got != config.ActionAllow {
		t.Fatalf("expected allow, got %s", got)
	}
	if got := Evaluate(hubspotRules, "PATCH", "/crm/v3/objects/deals/123"); got != config.ActionApprove {
		t.Fatalf("expected approve, got %s", got)
	}
	if got := Evaluate(hubspotRules, "POST", "/crm/v3/objects/deals/123"); got != config.ActionDeny {
		t.Fatalf("expected fail-closed deny, got %s", got)
	}
}

func TestEvaluateDetailedPrecedence(t *testing.T) {
	rules := []config.Rule{
		{Method: config.MethodMatcher{Exact: "POST"}, Path: "/v1/refunds", Action: config.ActionApprove},
		{Method: config.MethodMatcher{Any: true}, Path: "/v1/*", Action: config.ActionAllow},
	}

	res1 := EvaluateDetailed(rules, "POST", "/v1/refunds")
	if !res1.Matched || res1.Action() != config.ActionApprove || res1.Rule.Path != "/v1/refunds" {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	res2 := EvaluateDetailed(rules, "PUT", "/v1/customers")
	if !res2.Matched || res2.Action() != config.ActionAllow || !res2.Rule.Method.Any {
		t.Fatalf("unexpected res2: %+v", res2)
	}

	res3 := EvaluateDetailed(rules, "GET", "/other")
	if res3.Matched || res3.Action() != config.ActionDeny {
		t.Fatalf("unexpected res3: %+v", res3)
	}
}

func TestMatchPathWildcardsAndExact(t *testing.T) {
	if !MatchPath("/v1/*/refunds", "/v1/ch_123/refunds") {
		t.Fatal("expected middle wildcard match")
	}
	if MatchPath("/v1/*/refunds", "/v1/ch_123/capture") {
		t.Fatal("expected mismatch")
	}
	if !MatchPath("/v1/refunds", "/v1/refunds") {
		t.Fatal("expected exact match")
	}
	if MatchPath("/v1/refunds", "/v1/refunds/extra") {
		t.Fatal("expected suffix mismatch")
	}
	if !MatchPath("/*", "/") {
		t.Fatal("expected /* to match /")
	}
}

func FuzzMatchPath(f *testing.F) {
	f.Add("/v1/*/refunds", "/v1/ch_123/refunds")
	f.Add("*", "/anything")
	f.Add("/*", "/")

	f.Fuzz(func(t *testing.T, pat, path string) {
		_ = MatchPath(pat, path)
		if !MatchPath("*", path) {
			t.Fatalf("pattern * failed to match %q", path)
		}
		if !strings.ContainsRune(path, '*') && !MatchPath(path, path) {
			t.Fatalf("exact path %q failed to match itself", path)
		}
	})
}
