// Package approval manages blocking HITL approvals, callback auth, and Slack payloads.
package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxBodyPreviewBytes          = 512
	MaxSlackTimestampSkewSec     = 300
	DefaultAdminTokenEnv         = "KOOP_ADMIN_TOKEN"
	DefaultSlackSigningSecretEnv = "KOOP_SLACK_SIGNING_SECRET"
)

// Decision is the outcome of a blocking approval wait.
type Decision int

const (
	DecisionPending Decision = iota
	DecisionApproved
	DecisionDenied
	DecisionTimedOut
)

// Action represents an approver's decision.
type Action int

const (
	ActionApprove Action = iota
	ActionDeny
)

// ResolveResult reports whether a pending approval ID existed.
type ResolveResult int

const (
	ResolveResolved ResolveResult = iota
	ResolveNotFound
)

// RequestInfo summarizes the request awaiting human approval.
type RequestInfo struct {
	Method       string
	ServiceName  string
	UpstreamPath string
	Query        string
	BodyPreview  string
}

var (
	ErrMissingPayloadField    = errors.New("missing payload field")
	ErrInvalidPercentEncoding = errors.New("invalid percent encoding")
	ErrInvalidSlackJSON       = errors.New("invalid slack json")
	ErrMissingSlackAction     = errors.New("missing slack action")
	ErrUnknownSlackAction     = errors.New("unknown slack action")
	ErrInvalidApprovalID      = errors.New("invalid approval id")
	ErrWebhookNonSuccess      = errors.New("slack webhook returned non-success status")
)

// MakeBodyPreview returns at most MaxBodyPreviewBytes of body as a string.
func MakeBodyPreview(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if len(body) > MaxBodyPreviewBytes {
		return string(body[:MaxBodyPreviewBytes])
	}
	return string(body)
}

// Store is a thread-safe registry of in-flight HITL approval waiters.
type Store struct {
	mu      sync.Mutex
	pending map[string]chan Decision
}

// NewStore creates an empty ApprovalStore.
func NewStore() *Store {
	return &Store{
		pending: make(map[string]chan Decision, 64),
	}
}

// GenerateID returns a 32-character lowercase hex random approval ID.
func GenerateID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// PendingCount returns the number of currently parked approval requests.
func (s *Store) PendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

// WaitForApproval registers a pending waiter, invokes notifyFn outside the lock,
// and blocks until resolved, timed out, or ctx is canceled.
func (s *Store) WaitForApproval(ctx context.Context, timeout time.Duration, notifyFn func(id string)) (Decision, error) {
	id, err := GenerateID()
	if err != nil {
		return DecisionTimedOut, err
	}

	ch := make(chan Decision, 1)
	s.mu.Lock()
	s.pending[id] = ch
	s.mu.Unlock()

	if notifyFn != nil {
		notifyFn(id)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case d := <-ch:
		return d, nil
	case <-timer.C:
	case <-ctx.Done():
	}

	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()

	select {
	case d := <-ch:
		return d, nil
	default:
		return DecisionTimedOut, nil
	}
}

// Resolve applies action to the pending approval matching id and wakes its waiter.
func (s *Store) Resolve(id string, action Action) ResolveResult {
	s.mu.Lock()
	ch, ok := s.pending[id]
	if !ok {
		s.mu.Unlock()
		return ResolveNotFound
	}
	delete(s.pending, id)
	d := DecisionDenied
	if action == ActionApprove {
		d = DecisionApproved
	}
	ch <- d
	s.mu.Unlock()
	return ResolveResolved
}

// CancelAll wakes all parked approval waiters with DecisionTimedOut.
func (s *Store) CancelAll() {
	s.mu.Lock()
	for id, ch := range s.pending {
		ch <- DecisionTimedOut
		delete(s.pending, id)
	}
	s.mu.Unlock()
}

// CallbackAuth verifies admin bearer tokens and Slack request signatures.
type CallbackAuth struct {
	adminToken         []byte
	slackSigningSecret []byte
}

// ResolveCallbackAuth reads admin and Slack callback credentials from envLookup.
func ResolveCallbackAuth(
	envLookup func(string) (string, bool),
	adminTokenEnv string,
	slackSigningSecretEnv string,
) *CallbackAuth {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	out := &CallbackAuth{}
	if adminTokenEnv != "" {
		if val, ok := envLookup(adminTokenEnv); ok && val != "" {
			out.adminToken = []byte(val)
		}
	}
	if slackSigningSecretEnv != "" {
		if val, ok := envLookup(slackSigningSecretEnv); ok && val != "" {
			out.slackSigningSecret = []byte(val)
		}
	}
	return out
}

// HasSlackSigningSecret reports whether a Slack signing secret is configured.
func (c *CallbackAuth) HasSlackSigningSecret() bool {
	return c != nil && len(c.slackSigningSecret) > 0
}

// Close clears sensitive credentials held by CallbackAuth.
func (c *CallbackAuth) Close() {
	if c == nil {
		return
	}
	clear(c.adminToken)
	c.adminToken = nil
	clear(c.slackSigningSecret)
	c.slackSigningSecret = nil
}

// VerifyAdminBearer validates a Bearer token in constant time.
func (c *CallbackAuth) VerifyAdminBearer(authHeader string) bool {
	if c == nil || len(c.adminToken) == 0 {
		return false
	}
	const prefix = "bearer "
	if len(authHeader) <= len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return false
	}
	provided := strings.Trim(authHeader[len(prefix):], " \t")
	return subtle.ConstantTimeCompare(c.adminToken, []byte(provided)) == 1
}

// VerifySlackSignature validates Slack's v0 HMAC-SHA256 request signature and replay window.
func (c *CallbackAuth) VerifySlackSignature(timestampStr, signatureHeader string, rawBody []byte, nowSec int64) bool {
	if c == nil || len(c.slackSigningSecret) == 0 {
		return false
	}
	if timestampStr == "" || signatureHeader == "" {
		return false
	}

	ts, err := strconv.ParseInt(timestampStr, 10, 64)
	if err != nil {
		return false
	}
	diff := nowSec - ts
	if diff > MaxSlackTimestampSkewSec || diff < -MaxSlackTimestampSkewSec {
		return false
	}

	const prefix = "v0="
	if !strings.HasPrefix(signatureHeader, prefix) || len(signatureHeader) != len(prefix)+sha256.Size*2 {
		return false
	}
	providedMAC, err := hex.DecodeString(signatureHeader[len(prefix):])
	if err != nil || len(providedMAC) != sha256.Size {
		return false
	}

	mac := hmac.New(sha256.New, c.slackSigningSecret)
	_, _ = mac.Write([]byte("v0:"))
	_, _ = mac.Write([]byte(timestampStr))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write(rawBody)
	expectedMAC := mac.Sum(nil)
	defer clear(expectedMAC)

	return subtle.ConstantTimeCompare(expectedMAC, providedMAC) == 1
}

// FormatLocalPrompt formats the local CLI approve/deny prompt.
func FormatLocalPrompt(w io.Writer, callbackBaseURL, id string, req RequestInfo) error {
	base := strings.TrimRight(callbackBaseURL, "/")
	if _, err := fmt.Fprintf(w, "[APPROVAL REQUIRED] %s %s %s%s", req.Method, req.ServiceName, req.UpstreamPath, req.Query); err != nil {
		return err
	}
	if req.BodyPreview != "" {
		if _, err := fmt.Fprintf(w, " body=%s", req.BodyPreview); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w,
		"\n  Approve: curl -X POST -H \"Authorization: Bearer $KOOP_ADMIN_TOKEN\" %s/_koop/approvals/%s/approve\n"+
			"  Deny:    curl -X POST -H \"Authorization: Bearer $KOOP_ADMIN_TOKEN\" %s/_koop/approvals/%s/deny\n",
		base, id, base, id,
	)
	return err
}

// PrintLocalPrompt writes the local CLI approval prompt to stderr.
func PrintLocalPrompt(callbackBaseURL, id string, req RequestInfo) {
	_ = FormatLocalPrompt(os.Stderr, callbackBaseURL, id, req)
}

// BuildSlackPayload builds the Slack Block Kit approval card JSON payload.
func BuildSlackPayload(id string, req RequestInfo) ([]byte, error) {
	text := fmt.Sprintf("Approval required: %s %s %s%s", req.Method, req.ServiceName, req.UpstreamPath, req.Query)

	var sectionText string
	if req.BodyPreview != "" {
		sectionText = fmt.Sprintf(
			"*Method:* `%s`  *Service:* `%s`\n*Path:* `%s%s`\n*ID:* `%s`\n*Body Preview:*\n```%s```",
			req.Method, req.ServiceName, req.UpstreamPath, req.Query, id, req.BodyPreview,
		)
	} else {
		sectionText = fmt.Sprintf(
			"*Method:* `%s`  *Service:* `%s`\n*Path:* `%s%s`\n*ID:* `%s`",
			req.Method, req.ServiceName, req.UpstreamPath, req.Query, id,
		)
	}

	type textObj struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type buttonElem struct {
		Type     string  `json:"type"`
		Text     textObj `json:"text"`
		Style    string  `json:"style"`
		ActionID string  `json:"action_id"`
		Value    string  `json:"value"`
	}
	type block struct {
		Type     string       `json:"type"`
		Text     *textObj     `json:"text,omitempty"`
		Elements []buttonElem `json:"elements,omitempty"`
	}
	payload := struct {
		Text   string  `json:"text"`
		Blocks []block `json:"blocks"`
	}{
		Text: text,
		Blocks: []block{
			{
				Type: "header",
				Text: &textObj{Type: "plain_text", Text: "Koop Approval Required"},
			},
			{
				Type: "section",
				Text: &textObj{Type: "mrkdwn", Text: sectionText},
			},
			{
				Type: "actions",
				Elements: []buttonElem{
					{
						Type:     "button",
						Text:     textObj{Type: "plain_text", Text: "Approve"},
						Style:    "primary",
						ActionID: "koop_approve",
						Value:    id,
					},
					{
						Type:     "button",
						Text:     textObj{Type: "plain_text", Text: "Deny"},
						Style:    "danger",
						ActionID: "koop_deny",
						Value:    id,
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SlackInteraction represents a parsed Slack Block Kit button click.
type SlackInteraction struct {
	ID     string
	Action Action
}

// ParseSlackInteractionPayload decodes a Slack Interactivity form body (`payload=...`).
func ParseSlackInteractionPayload(rawBody []byte) (SlackInteraction, error) {
	var encoded []byte
	found := false
	for _, pair := range bytes.Split(rawBody, []byte("&")) {
		if bytes.HasPrefix(pair, []byte("payload=")) {
			encoded = pair[len("payload="):]
			found = true
			break
		}
	}
	if !found {
		return SlackInteraction{}, ErrMissingPayloadField
	}

	decoded := make([]byte, 0, len(encoded))
	for i := 0; i < len(encoded); {
		ch := encoded[i]
		switch ch {
		case '+':
			decoded = append(decoded, ' ')
			i++
		case '%':
			if i+2 >= len(encoded) {
				return SlackInteraction{}, ErrInvalidPercentEncoding
			}
			hi, ok1 := hexDigit(encoded[i+1])
			lo, ok2 := hexDigit(encoded[i+2])
			if !ok1 || !ok2 {
				return SlackInteraction{}, ErrInvalidPercentEncoding
			}
			decoded = append(decoded, (hi<<4)|lo)
			i += 3
		default:
			decoded = append(decoded, ch)
			i++
		}
	}

	var slackPayload struct {
		Actions []struct {
			ActionID string `json:"action_id"`
			Value    string `json:"value"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(decoded, &slackPayload); err != nil {
		return SlackInteraction{}, ErrInvalidSlackJSON
	}
	if len(slackPayload.Actions) == 0 {
		return SlackInteraction{}, ErrMissingSlackAction
	}

	first := slackPayload.Actions[0]
	var action Action
	switch first.ActionID {
	case "koop_approve":
		action = ActionApprove
	case "koop_deny":
		action = ActionDeny
	default:
		return SlackInteraction{}, ErrUnknownSlackAction
	}

	if len(first.Value) == 0 || len(first.Value) > 64 {
		return SlackInteraction{}, ErrInvalidApprovalID
	}

	return SlackInteraction{
		ID:     first.Value,
		Action: action,
	}, nil
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// SendSlackWebhook posts an interactive approval card to webhookURL.
func SendSlackWebhook(ctx context.Context, httpClient *http.Client, webhookURL, id string, reqInfo RequestInfo) error {
	payload, err := BuildSlackPayload(id, reqInfo)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header["Authorization"] = nil
	req.Header["Accept-Encoding"] = nil

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: %d", ErrWebhookNonSuccess, resp.StatusCode)
	}
	return nil
}
