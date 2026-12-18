package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestApprovalStoreConcurrentApproveAndDeny(t *testing.T) {
	store := NewStore()

	runCase := func(action Action, wantDecision Decision) {
		var wg sync.WaitGroup
		var res1, res2 ResolveResult

		decision, err := store.WaitForApproval(context.Background(), 5*time.Second, func(id string) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res1 = store.Resolve(id, action)
				res2 = store.Resolve(id, action)
			}()
		})
		wg.Wait()

		if err != nil {
			t.Fatalf("WaitForApproval failed: %v", err)
		}
		if decision != wantDecision {
			t.Fatalf("expected decision %v, got %v", wantDecision, decision)
		}
		if res1 != ResolveResolved || res2 != ResolveNotFound {
			t.Fatalf("unexpected resolve results: res1=%v res2=%v", res1, res2)
		}
		if store.PendingCount() != 0 {
			t.Fatalf("expected 0 pending, got %d", store.PendingCount())
		}
	}

	runCase(ActionApprove, DecisionApproved)
	runCase(ActionDeny, DecisionDenied)
}

func TestApprovalStoreImmediateResolveAndTimeout(t *testing.T) {
	store := NewStore()

	decision, err := store.WaitForApproval(context.Background(), 5*time.Second, func(id string) {
		store.Resolve(id, ActionApprove)
	})
	if err != nil || decision != DecisionApproved {
		t.Fatalf("expected immediate approved, got %v, err=%v", decision, err)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("expected 0 pending, got %d", store.PendingCount())
	}

	var seenID string
	decision, err = store.WaitForApproval(context.Background(), 25*time.Millisecond, func(id string) {
		seenID = id
	})
	if err != nil || decision != DecisionTimedOut {
		t.Fatalf("expected timed_out, got %v, err=%v", decision, err)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("expected 0 pending after timeout, got %d", store.PendingCount())
	}
	if res := store.Resolve(seenID, ActionApprove); res != ResolveNotFound {
		t.Fatalf("expected ResolveNotFound after timeout, got %v", res)
	}
}

func TestCallbackAuthBearerAndSlackSignatureVector(t *testing.T) {
	env := map[string]string{
		"KOOP_ADMIN_TOKEN":          "secret_admin_tok",
		"KOOP_SLACK_SIGNING_SECRET": "8f742231b10e8888abcd99yyyzzz85a5",
	}
	auth := ResolveCallbackAuth(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}, DefaultAdminTokenEnv, DefaultSlackSigningSecretEnv)
	defer auth.Close()

	if !auth.VerifyAdminBearer("Bearer secret_admin_tok") {
		t.Fatal("expected valid Bearer token")
	}
	if !auth.VerifyAdminBearer("bearer secret_admin_tok") {
		t.Fatal("expected case-insensitive bearer token")
	}
	if auth.VerifyAdminBearer("Bearer wrong_tok") || auth.VerifyAdminBearer("Basic secret_admin_tok") || auth.VerifyAdminBearer("") {
		t.Fatal("expected invalid bearer tokens to fail")
	}

	emptyAuth := &CallbackAuth{}
	if emptyAuth.VerifyAdminBearer("Bearer secret_admin_tok") || emptyAuth.VerifyAdminBearer("Bearer ") {
		t.Fatal("empty auth should never verify bearer")
	}

	// Official Slack Request Signing test vector
	const slackTS = "1531420618"
	slackBody := []byte("token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c")
	const slackSig = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"

	if !auth.VerifySlackSignature(slackTS, slackSig, slackBody, 1531420618) {
		t.Fatal("expected official Slack vector to verify")
	}
	if !auth.VerifySlackSignature(slackTS, slackSig, slackBody, 1531420618+299) {
		t.Fatal("expected skew within 300s to verify")
	}
	if auth.VerifySlackSignature(slackTS, slackSig, slackBody, 1531420618+301) {
		t.Fatal("expected +301s skew to fail")
	}
	if auth.VerifySlackSignature(slackTS, slackSig, slackBody, 1531420618-301) {
		t.Fatal("expected -301s skew to fail")
	}
	if auth.VerifySlackSignature(slackTS, slackSig, []byte("tampered"), 1531420618) {
		t.Fatal("expected tampered body to fail")
	}
	if auth.VerifySlackSignature(slackTS, "v1=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503", slackBody, 1531420618) {
		t.Fatal("expected v1 prefix to fail")
	}
	if auth.VerifySlackSignature(slackTS, "v0=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", slackBody, 1531420618) {
		t.Fatal("expected invalid hex to fail")
	}
	if emptyAuth.VerifySlackSignature(slackTS, slackSig, slackBody, 1531420618) {
		t.Fatal("expected empty auth to fail Slack signature")
	}
}

func TestFormatPromptBuildPayloadAndSendSlackWebhook(t *testing.T) {
	reqInfo := RequestInfo{
		Method:       "POST",
		ServiceName:  "stripe",
		UpstreamPath: "/v1/refunds",
		Query:        "?expand=charge",
		BodyPreview:  `{"amount":50000,"note":"quoted \"text\""}`,
	}
	const id = "0123456789abcdef0123456789abcdef"

	var promptBuf bytes.Buffer
	if err := FormatLocalPrompt(&promptBuf, "http://127.0.0.1:8080/", id, reqInfo); err != nil {
		t.Fatalf("FormatLocalPrompt failed: %v", err)
	}
	prompt := promptBuf.String()
	if !strings.HasPrefix(prompt, `[APPROVAL REQUIRED] POST stripe /v1/refunds?expand=charge body={"amount":50000`) {
		t.Fatalf("unexpected prompt prefix: %q", prompt)
	}
	if !strings.Contains(prompt, "http://127.0.0.1:8080/_koop/approvals/0123456789abcdef0123456789abcdef/approve") {
		t.Fatalf("missing approve URL in prompt: %q", prompt)
	}

	payload, err := BuildSlackPayload(id, reqInfo)
	if err != nil {
		t.Fatalf("BuildSlackPayload failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(payload, &parsed); err != nil {
		t.Fatalf("json.Unmarshal payload failed: %v", err)
	}
	blocks := parsed["blocks"].([]any)
	if len(blocks) != 3 {
		t.Fatalf("expected 3 blocks, got %d", len(blocks))
	}
	elements := blocks[2].(map[string]any)["elements"].([]any)
	if len(elements) != 2 {
		t.Fatalf("expected 2 elements, got %d", len(elements))
	}
	btn0 := elements[0].(map[string]any)
	btn1 := elements[1].(map[string]any)
	if _, hasURL := btn0["url"]; hasURL {
		t.Fatal("approve button must not have url")
	}
	if _, hasURL := btn1["url"]; hasURL {
		t.Fatal("deny button must not have url")
	}
	if btn0["action_id"] != "koop_approve" || btn0["value"] != id {
		t.Fatalf("unexpected btn0: %+v", btn0)
	}
	if btn1["action_id"] != "koop_deny" || btn1["value"] != id {
		t.Fatalf("unexpected btn1: %+v", btn1)
	}

	var gotMethod, gotCT string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	if err := SendSlackWebhook(context.Background(), &http.Client{}, srv.URL+"/services/T00/B00/XXX", id, reqInfo); err != nil {
		t.Fatalf("SendSlackWebhook failed: %v", err)
	}
	if gotMethod != http.MethodPost || gotCT != "application/json" || !bytes.Equal(gotBody, payload) {
		t.Fatalf("unexpected webhook call: method=%s ct=%s body=%s", gotMethod, gotCT, gotBody)
	}
}

func TestParseSlackInteractionPayload(t *testing.T) {
	approveForm := []byte("foo=bar&payload=%7B%22type%22%3A%22block_actions%22%2C%22user%22%3A%7B%22id%22%3A%22U1%22%7D%2C%22actions%22%3A%5B%7B%22action_id%22%3A%22koop_approve%22%2C%22value%22%3A%220123abcd%22%2C%22text%22%3A%7B%22text%22%3A%22Approve+Now%22%7D%7D%5D%7D")
	approved, err := ParseSlackInteractionPayload(approveForm)
	if err != nil || approved.Action != ActionApprove || approved.ID != "0123abcd" {
		t.Fatalf("unexpected approve parse: %+v, err=%v", approved, err)
	}

	denyForm := []byte("payload=%7B%22actions%22%3A%5B%7B%22action_id%22%3A%22koop_deny%22%2C%22value%22%3A%22deadbeef%22%7D%5D%7D")
	denied, err := ParseSlackInteractionPayload(denyForm)
	if err != nil || denied.Action != ActionDeny || denied.ID != "deadbeef" {
		t.Fatalf("unexpected deny parse: %+v, err=%v", denied, err)
	}

	cases := []struct {
		body []byte
		want error
	}{
		{[]byte("other=1"), ErrMissingPayloadField},
		{[]byte("payload=%7"), ErrInvalidPercentEncoding},
		{[]byte("payload=%ZZ"), ErrInvalidPercentEncoding},
		{[]byte("payload=%7B%22actions%22%3A%5B%5D%7D"), ErrMissingSlackAction},
		{[]byte("payload=%7B%22actions%22%3A%5B%7B%22action_id%22%3A%22other%22%2C%22value%22%3A%22abc%22%7D%5D%7D"), ErrUnknownSlackAction},
	}
	for _, tc := range cases {
		if _, err := ParseSlackInteractionPayload(tc.body); !errors.Is(err, tc.want) {
			t.Fatalf("body %q: expected %v, got %v", tc.body, tc.want, err)
		}
	}
}

func TestApprovalStoreCancelAllWakesWaiters(t *testing.T) {
	store := NewStore()
	decision, err := store.WaitForApproval(context.Background(), 60*time.Second, func(_ string) {
		go store.CancelAll()
	})
	if err != nil || decision != DecisionTimedOut {
		t.Fatalf("expected DecisionTimedOut on CancelAll, got %v, err=%v", decision, err)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("expected 0 pending, got %d", store.PendingCount())
	}
}
