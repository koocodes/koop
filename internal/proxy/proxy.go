// Package proxy implements koop's HTTP egress reverse proxy, policy enforcement,
// circuit breaking, HITL approval workflows, and redacted JSONL auditing.
package proxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/koocodes/koop/internal/approval"
	"github.com/koocodes/koop/internal/audit"
	"github.com/koocodes/koop/internal/auth"
	"github.com/koocodes/koop/internal/breaker"
	"github.com/koocodes/koop/internal/config"
	"github.com/koocodes/koop/internal/policy"
	"github.com/koocodes/koop/internal/upstream"
)

const maxCallbackBodyBytes = 64 * 1024

var ErrInvalidSlackWebhookURI = errors.New("invalid slack webhook uri")

// InitOptions configures optional behavior when initializing a Proxy.
type InitOptions struct {
	AuditMode audit.InitMode
	EnvLookup config.EnvLookup
}

// RouteKind classifies an incoming HTTP request target.
type RouteKind int

const (
	RouteHealthz RouteKind = iota
	RouteApprovalCallback
	RouteSlackInteract
	RouteService
	RouteBadRequest
	RouteNotFound
)

// ApprovalCallback holds the approval ID and action parsed from /_koop/approvals/{id}/{action}.
type ApprovalCallback struct {
	ID     string
	Action approval.Action
}

// Route represents a resolved incoming request route.
type Route struct {
	Kind             RouteKind
	ApprovalCallback ApprovalCallback
	Service          upstream.RouteTarget
}

// Proxy is the core HTTP handler enforcing koop's security boundary.
type Proxy struct {
	cfg                config.Config
	services           []*auth.ResolvedService
	serviceByName      map[string]*auth.ResolvedService
	httpClient         *http.Client
	ApprovalStore      *approval.Store
	approvalAuth       *approval.CallbackAuth
	AuditLogger        *audit.Logger
	slackWebhookURL    []byte
	callbackBaseURL    string
	ApprovalTimeout    time.Duration
	ApprovalEmitStderr bool
	OnApprovalCreated  func(id string)
}

// NewFromSource loads Config from source, resolves secrets, and initializes a Proxy.
func NewFromSource(source config.ConfigSource) (*Proxy, error) {
	return NewFromSourceWithOptions(source, InitOptions{AuditMode: audit.ModeConfigured})
}

// NewFromSourceWithOptions loads Config from source with InitOptions.
func NewFromSourceWithOptions(source config.ConfigSource, opts InitOptions) (*Proxy, error) {
	envLookup := opts.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	cfg, err := config.LoadSource(envLookup, source)
	if err != nil {
		return nil, err
	}
	return NewWithOptions(cfg, opts)
}

// New initializes a Proxy from a parsed Config using default options.
func New(cfg config.Config) (*Proxy, error) {
	return NewWithOptions(cfg, InitOptions{AuditMode: audit.ModeConfigured})
}

// NewWithOptions resolves secrets, audit logging, and approval auth for cfg.
func NewWithOptions(cfg config.Config, opts InitOptions) (*Proxy, error) {
	envLookup := opts.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}

	services, err := auth.ResolveServices(envLookup, cfg.Services, cfg.Breaker)
	if err != nil {
		return nil, err
	}

	cleanupServices := func() {
		auth.CloseServices(services)
	}

	adminEnv := approval.DefaultAdminTokenEnv
	if cfg.AdminTokenEnv != nil {
		adminEnv = *cfg.AdminTokenEnv
	}
	slackSigEnv := approval.DefaultSlackSigningSecretEnv
	if cfg.SlackSigningSecretEnv != nil {
		slackSigEnv = *cfg.SlackSigningSecretEnv
	}
	approvalAuth := approval.ResolveCallbackAuth(envLookup, adminEnv, slackSigEnv)

	auditLogger, err := audit.NewFromConfig(envLookup, cfg.AuditLog, opts.AuditMode)
	if err != nil {
		approvalAuth.Close()
		cleanupServices()
		return nil, err
	}

	var slackWebhookURL []byte
	if acfg, ok := cfg.ApprovalConfig(); ok {
		if val, exists := envLookup(acfg.SlackWebhookEnv); exists && val != "" {
			if !config.ValidateHTTPURI(val) {
				auditLogger.Close()
				approvalAuth.Close()
				cleanupServices()
				return nil, ErrInvalidSlackWebhookURI
			}
			slackWebhookURL = []byte(val)
		}
	}

	var callbackBaseURL string
	if cfg.CallbackBaseURL != nil {
		callbackBaseURL = strings.TrimRight(*cfg.CallbackBaseURL, "/")
	} else {
		callbackBaseURL = fmt.Sprintf("http://%s", net.JoinHostPort(cfg.ListenHost, strconv.Itoa(int(cfg.ListenPort))))
	}

	svcMap := make(map[string]*auth.ResolvedService, len(services))
	for _, svc := range services {
		svcMap[svc.Service.Name] = svc
	}

	return &Proxy{
		cfg:                cfg,
		services:           services,
		serviceByName:      svcMap,
		httpClient:         upstream.NewHTTPClient(),
		ApprovalStore:      approval.NewStore(),
		approvalAuth:       approvalAuth,
		AuditLogger:        auditLogger,
		slackWebhookURL:    slackWebhookURL,
		callbackBaseURL:    callbackBaseURL,
		ApprovalTimeout:    time.Duration(cfg.ApprovalTimeoutSec) * time.Second,
		ApprovalEmitStderr: true,
	}, nil
}

// OverrideListenAddress updates callbackBaseURL if no explicit callback_base_url was configured.
func (p *Proxy) OverrideListenAddress(host string, port uint16) {
	if p.cfg.CallbackBaseURL != nil {
		return
	}
	p.callbackBaseURL = fmt.Sprintf("http://%s", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// Close releases audit logs, clears secrets, and closes idle HTTP client connections.
func (p *Proxy) Close() {
	if p == nil {
		return
	}
	if p.AuditLogger != nil {
		p.AuditLogger.Close()
	}
	if p.approvalAuth != nil {
		p.approvalAuth.Close()
	}
	clear(p.slackWebhookURL)
	p.slackWebhookURL = nil
	if p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
	auth.CloseServices(p.services)
}

// Config returns the Proxy's parsed Config.
func (p *Proxy) Config() config.Config {
	return p.cfg
}

// FindService returns the ResolvedService matching name, or nil.
func (p *Proxy) FindService(name string) *auth.ResolvedService {
	return p.serviceByName[name]
}

// ResolveRoute parses a raw request target into a typed Route without normalizing "..".
func (p *Proxy) ResolveRoute(target string) Route {
	noFrag := target
	if idx := strings.IndexByte(noFrag, '#'); idx >= 0 {
		noFrag = noFrag[:idx]
	}

	pathOnly := noFrag
	query := ""
	if idx := strings.IndexByte(noFrag, '?'); idx >= 0 {
		pathOnly = noFrag[:idx]
		query = noFrag[idx:]
	}

	if HasPathTraversal(pathOnly) {
		return Route{Kind: RouteBadRequest}
	}
	if pathOnly == "/healthz" {
		return Route{Kind: RouteHealthz}
	}
	if pathOnly == "/_koop" || strings.HasPrefix(pathOnly, "/_koop/") {
		if pathOnly == "/_koop/slack/interact" {
			return Route{Kind: RouteSlackInteract}
		}
		if cb, ok := parseApprovalCallback(pathOnly); ok {
			return Route{Kind: RouteApprovalCallback, ApprovalCallback: cb}
		}
		return Route{Kind: RouteNotFound}
	}
	if !strings.HasPrefix(pathOnly, "/") {
		return Route{Kind: RouteNotFound}
	}

	rest := pathOnly[1:]
	if rest == "" {
		return Route{Kind: RouteNotFound}
	}

	serviceName := rest
	upstreamPath := "/"
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		serviceName = rest[:idx]
		upstreamPath = rest[idx:]
	}
	if serviceName == "" {
		return Route{Kind: RouteNotFound}
	}

	entry := p.FindService(serviceName)
	if entry == nil {
		return Route{Kind: RouteNotFound}
	}

	return Route{
		Kind: RouteService,
		Service: upstream.RouteTarget{
			Service:      entry,
			UpstreamPath: upstreamPath,
			Query:        query,
		},
	}
}

// ServeHTTP handles incoming proxy, healthz, and approval callback requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	startTS := time.Now()
	method := r.Method
	declaredBytes := declaredBodyBytes(r)

	rawTarget := r.RequestURI
	if rawTarget == "" {
		rawTarget = r.URL.RequestURI()
	}

	route := p.ResolveRoute(rawTarget)
	switch route.Kind {
	case RouteHealthz:
		if method != http.MethodGet && method != http.MethodHead {
			upstream.RespondJSONRejection(w, r, http.StatusMethodNotAllowed, "{\"error\":\"method_not_allowed\"}\n")
			p.emitAudit(startTS, "_koop", method, "/healthz", audit.OutcomeMethodNotAllowed, http.StatusMethodNotAllowed, declaredBytes)
			return
		}
		upstream.RespondJSON(w, http.StatusOK, "{\"status\":\"ok\"}\n")
		p.emitAudit(startTS, "_koop", method, "/healthz", audit.OutcomeAllow, http.StatusOK, 0)

	case RouteApprovalCallback:
		p.handleApprovalCallback(startTS, w, r, route.ApprovalCallback)

	case RouteSlackInteract:
		p.handleSlackInteract(startTS, w, r)

	case RouteBadRequest:
		auditPath := truncateAuditPath(stripQueryAndFragment(rawTarget))
		upstream.RespondJSONRejection(w, r, http.StatusBadRequest, "{\"error\":\"bad_request\"}\n")
		p.emitAudit(startTS, "_koop", method, auditPath, audit.OutcomeBadRequest, http.StatusBadRequest, declaredBytes)

	case RouteNotFound:
		auditPath := truncateAuditPath(stripQueryAndFragment(rawTarget))
		upstream.RespondJSONRejection(w, r, http.StatusNotFound, "{\"error\":\"unknown_service\"}\n")
		p.emitAudit(startTS, "_koop", method, auditPath, audit.OutcomeNotFound, http.StatusNotFound, declaredBytes)

	case RouteService:
		target := route.Service
		svcName := target.Service.Service.Name
		auditPath := truncateAuditPath(target.UpstreamPath)

		policyAction := policy.Evaluate(target.Service.Service.Rules, method, target.UpstreamPath)
		if policyAction == config.ActionDeny {
			upstream.RespondJSONRejection(w, r, http.StatusForbidden, "{\"error\":\"blocked_by_koop_policy\"}\n")
			p.emitAudit(startTS, svcName, method, auditPath, audit.OutcomeDeny, http.StatusForbidden, declaredBytes)
			return
		}

		needsPrebuf := (policyAction == config.ActionApprove) ||
			(target.Service.Breaker != nil && target.Service.Breaker.NeedsBody(method))

		var prebuf *upstream.PrebufferedRequest
		if needsPrebuf {
			captured, rejected, err := upstream.CaptureRequest(w, r, target)
			if rejected {
				p.emitAudit(startTS, svcName, method, auditPath, audit.OutcomePayloadTooLarge, http.StatusRequestEntityTooLarge, declaredBytes)
				return
			}
			if err != nil {
				w.Header().Set("Connection", "close")
				upstream.RespondJSON(w, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n")
				p.emitAudit(startTS, svcName, method, auditPath, audit.OutcomeUpstreamError, http.StatusBadGateway, declaredBytes)
				return
			}
			defer captured.Close()
			prebuf = captured
		}

		bodyBytes := declaredBytes
		if prebuf != nil {
			bodyBytes = uint64(len(prebuf.Body))
		}

		if target.Service.Breaker != nil {
			reqPath := target.UpstreamPath
			reqQuery := target.Query
			var reqBody []byte
			if prebuf != nil {
				reqPath = prebuf.UpstreamPath
				reqQuery = prebuf.Query
				reqBody = prebuf.Body
			}

			dec := target.Service.Breaker.CheckAndRecord(time.Now().Unix(), method, reqPath, reqQuery, reqBody)
			if !dec.Allowed {
				extra := http.Header{"Retry-After": []string{strconv.FormatUint(uint64(dec.RetryAfterSec), 10)}}
				tripBody := "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"rate_limit_exceeded\"}\n"
				if dec.Reason == breaker.TripDuplicateMutatingRequest {
					tripBody = "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"duplicate_mutating_request\"}\n"
				}
				if prebuf != nil {
					upstream.RespondJSONWithHeaders(w, http.StatusTooManyRequests, tripBody, extra)
				} else {
					upstream.RespondJSONRejectionWithHeaders(w, r, http.StatusTooManyRequests, tripBody, extra)
				}
				p.emitAudit(startTS, svcName, method, auditPath, audit.OutcomeBreakerTripped, http.StatusTooManyRequests, bodyBytes)
				return
			}
		}

		if policyAction == config.ActionApprove {
			p.handleApprovedRequest(startTS, w, r, target, svcName, auditPath, prebuf)
			return
		}

		res := upstream.Forward(p.httpClient, w, r, target, prebuf)
		outcome := audit.OutcomeAllow
		if res.UpstreamError {
			outcome = audit.OutcomeUpstreamError
		}
		p.emitAudit(startTS, svcName, method, auditPath, outcome, uint16(res.Status), res.BodyBytes)
	}
}

func (p *Proxy) handleApprovalCallback(
	startTS time.Time,
	w http.ResponseWriter,
	r *http.Request,
	cb ApprovalCallback,
) {
	method := r.Method
	declaredBytes := declaredBodyBytes(r)
	const redactedPath = "/_koop/approvals/[redacted]"

	if method != http.MethodPost {
		upstream.RespondJSONRejection(w, r, http.StatusMethodNotAllowed, "{\"error\":\"method_not_allowed\"}\n")
		p.emitAudit(startTS, "_koop", method, redactedPath, audit.OutcomeMethodNotAllowed, http.StatusMethodNotAllowed, declaredBytes)
		return
	}

	if len(cb.ID) > 64 {
		upstream.RespondJSONRejection(w, r, http.StatusUnauthorized, "{\"error\":\"unauthorized\"}\n")
		p.emitAudit(startTS, "_koop", method, redactedPath, audit.OutcomeApprovalCallback, http.StatusUnauthorized, declaredBytes)
		return
	}

	authorized := p.approvalAuth.VerifyAdminBearer(r.Header.Get("Authorization"))
	slackTS := r.Header.Get("X-Slack-Request-Timestamp")
	slackSig := r.Header.Get("X-Slack-Signature")
	bodyDrained := false
	loggedBytes := declaredBytes

	if !authorized && slackTS != "" && slackSig != "" && p.approvalAuth.HasSlackSigningSecret() {
		rawBody, drained, rejected, err := readBoundedCallbackBody(w, r)
		if rejected {
			p.emitAudit(startTS, "_koop", method, redactedPath, audit.OutcomePayloadTooLarge, http.StatusRequestEntityTooLarge, declaredBytes)
			return
		}
		if err != nil {
			w.Header().Set("Connection", "close")
			upstream.RespondJSON(w, http.StatusBadRequest, "{\"error\":\"bad_request\"}\n")
			p.emitAudit(startTS, "_koop", method, redactedPath, audit.OutcomeBadRequest, http.StatusBadRequest, declaredBytes)
			return
		}
		defer clear(rawBody)
		bodyDrained = drained
		if drained {
			loggedBytes = uint64(len(rawBody))
		}
		authorized = p.approvalAuth.VerifySlackSignature(slackTS, slackSig, rawBody, time.Now().Unix())
	}

	if !authorized {
		if bodyDrained {
			upstream.RespondJSON(w, http.StatusUnauthorized, "{\"error\":\"unauthorized\"}\n")
		} else {
			upstream.RespondJSONRejection(w, r, http.StatusUnauthorized, "{\"error\":\"unauthorized\"}\n")
		}
		p.emitAudit(startTS, "_koop", method, redactedPath, audit.OutcomeApprovalCallback, http.StatusUnauthorized, loggedBytes)
		return
	}

	status := http.StatusNotFound
	jsonBody := "{\"error\":\"approval_not_found\"}\n"
	if p.ApprovalStore.Resolve(cb.ID, cb.Action) == approval.ResolveResolved {
		status = http.StatusOK
		if cb.Action == approval.ActionApprove {
			jsonBody = "{\"status\":\"approved\"}\n"
		} else {
			jsonBody = "{\"status\":\"denied\"}\n"
		}
	}

	if bodyDrained {
		upstream.RespondJSON(w, status, jsonBody)
	} else {
		upstream.RespondJSONRejection(w, r, status, jsonBody)
	}
	p.emitAudit(startTS, "_koop", method, redactedPath, audit.OutcomeApprovalCallback, uint16(status), loggedBytes)
}

func (p *Proxy) handleSlackInteract(startTS time.Time, w http.ResponseWriter, r *http.Request) {
	method := r.Method
	declaredBytes := declaredBodyBytes(r)
	const interactPath = "/_koop/slack/interact"

	if method != http.MethodPost {
		upstream.RespondJSONRejection(w, r, http.StatusMethodNotAllowed, "{\"error\":\"method_not_allowed\"}\n")
		p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomeMethodNotAllowed, http.StatusMethodNotAllowed, declaredBytes)
		return
	}

	slackTS := r.Header.Get("X-Slack-Request-Timestamp")
	slackSig := r.Header.Get("X-Slack-Signature")
	if slackTS == "" || slackSig == "" || !p.approvalAuth.HasSlackSigningSecret() {
		upstream.RespondJSONRejection(w, r, http.StatusUnauthorized, "{\"error\":\"unauthorized\"}\n")
		p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomeApprovalCallback, http.StatusUnauthorized, declaredBytes)
		return
	}

	rawBody, bodyDrained, rejected, err := readBoundedCallbackBody(w, r)
	if rejected {
		p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomePayloadTooLarge, http.StatusRequestEntityTooLarge, declaredBytes)
		return
	}
	if err != nil {
		w.Header().Set("Connection", "close")
		upstream.RespondJSON(w, http.StatusBadRequest, "{\"error\":\"bad_request\"}\n")
		p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomeBadRequest, http.StatusBadRequest, declaredBytes)
		return
	}
	defer clear(rawBody)

	loggedBytes := declaredBytes
	if bodyDrained {
		loggedBytes = uint64(len(rawBody))
	}

	if !p.approvalAuth.VerifySlackSignature(slackTS, slackSig, rawBody, time.Now().Unix()) {
		if bodyDrained {
			upstream.RespondJSON(w, http.StatusUnauthorized, "{\"error\":\"unauthorized\"}\n")
		} else {
			upstream.RespondJSONRejection(w, r, http.StatusUnauthorized, "{\"error\":\"unauthorized\"}\n")
		}
		p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomeApprovalCallback, http.StatusUnauthorized, loggedBytes)
		return
	}

	interaction, err := approval.ParseSlackInteractionPayload(rawBody)
	if err != nil {
		upstream.RespondJSON(w, http.StatusBadRequest, "{\"error\":\"invalid_slack_payload\"}\n")
		p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomeBadRequest, http.StatusBadRequest, loggedBytes)
		return
	}

	status := http.StatusNotFound
	jsonBody := "{\"error\":\"approval_not_found\"}\n"
	if p.ApprovalStore.Resolve(interaction.ID, interaction.Action) == approval.ResolveResolved {
		status = http.StatusOK
		if interaction.Action == approval.ActionApprove {
			jsonBody = "{\"status\":\"approved\",\"text\":\"Approved via koop\"}\n"
		} else {
			jsonBody = "{\"status\":\"denied\",\"text\":\"Denied via koop\"}\n"
		}
	}

	upstream.RespondJSON(w, status, jsonBody)
	p.emitAudit(startTS, "_koop", method, interactPath, audit.OutcomeApprovalCallback, uint16(status), loggedBytes)
}

func (p *Proxy) handleApprovedRequest(
	startTS time.Time,
	w http.ResponseWriter,
	r *http.Request,
	target upstream.RouteTarget,
	svcName string,
	auditPath string,
	prebuf *upstream.PrebufferedRequest,
) {
	bodyBytes := uint64(len(prebuf.Body))
	reqInfo := approval.RequestInfo{
		Method:       prebuf.Method,
		ServiceName:  svcName,
		UpstreamPath: prebuf.UpstreamPath,
		Query:        prebuf.Query,
		BodyPreview:  approval.MakeBodyPreview(prebuf.Body),
	}

	decision, err := p.ApprovalStore.WaitForApproval(r.Context(), p.ApprovalTimeout, func(id string) {
		if p.ApprovalEmitStderr {
			approval.PrintLocalPrompt(p.callbackBaseURL, id, reqInfo)
		}
		if len(p.slackWebhookURL) > 0 {
			if hookErr := approval.SendSlackWebhook(r.Context(), p.httpClient, string(p.slackWebhookURL), id, reqInfo); hookErr != nil && p.ApprovalEmitStderr {
				fmt.Fprintf(os.Stderr, "[APPROVAL WEBHOOK WARN] %v\n", hookErr)
			}
		}
		if p.OnApprovalCreated != nil {
			p.OnApprovalCreated(id)
		}
	})
	if err != nil {
		upstream.RespondJSON(w, http.StatusGatewayTimeout, "{\"error\":\"approval_timed_out\"}\n")
		p.emitAudit(startTS, svcName, prebuf.Method, auditPath, audit.OutcomeApproveTimeout, http.StatusGatewayTimeout, bodyBytes)
		return
	}

	switch decision {
	case approval.DecisionApproved:
		res := upstream.Forward(p.httpClient, w, r, target, prebuf)
		outcome := audit.OutcomeApproveOK
		if res.UpstreamError {
			outcome = audit.OutcomeUpstreamError
		}
		p.emitAudit(startTS, svcName, prebuf.Method, auditPath, outcome, uint16(res.Status), res.BodyBytes)

	case approval.DecisionDenied:
		upstream.RespondJSON(w, http.StatusForbidden, "{\"error\":\"denied_by_approver\"}\n")
		p.emitAudit(startTS, svcName, prebuf.Method, auditPath, audit.OutcomeApproveDeny, http.StatusForbidden, bodyBytes)

	default:
		upstream.RespondJSON(w, http.StatusGatewayTimeout, "{\"error\":\"approval_timed_out\"}\n")
		p.emitAudit(startTS, svcName, prebuf.Method, auditPath, audit.OutcomeApproveTimeout, http.StatusGatewayTimeout, bodyBytes)
	}
}

func (p *Proxy) emitAudit(
	startTS time.Time,
	service string,
	method string,
	path string,
	outcome audit.Outcome,
	status uint16,
	bodyBytes uint64,
) {
	if p.AuditLogger == nil {
		return
	}
	latencyMs := time.Since(startTS).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}
	p.AuditLogger.Log(audit.Record{
		TSMs:      time.Now().UnixMilli(),
		Service:   service,
		Method:    method,
		Path:      path,
		Outcome:   string(outcome),
		Status:    status,
		LatencyMs: latencyMs,
		BodyBytes: bodyBytes,
	})
}

func readBoundedCallbackBody(w http.ResponseWriter, r *http.Request) (body []byte, drained bool, rejected bool, err error) {
	if !upstream.HasRequestBody(r) || r.Body == nil {
		return nil, false, false, nil
	}
	if r.ContentLength > maxCallbackBodyBytes {
		upstream.RespondJSONRejection(w, r, http.StatusRequestEntityTooLarge, "{\"error\":\"payload_too_large\"}\n")
		return nil, false, true, nil
	}
	raw, readErr := io.ReadAll(io.LimitReader(r.Body, maxCallbackBodyBytes+1))
	if readErr != nil {
		clear(raw)
		return nil, false, false, readErr
	}
	if len(raw) > maxCallbackBodyBytes {
		clear(raw)
		w.Header().Set("Connection", "close")
		upstream.RespondJSON(w, http.StatusRequestEntityTooLarge, "{\"error\":\"payload_too_large\"}\n")
		return nil, true, true, nil
	}
	return raw, true, false, nil
}

func declaredBodyBytes(r *http.Request) uint64 {
	if r.ContentLength > 0 {
		return uint64(r.ContentLength)
	}
	return 0
}

func truncateAuditPath(path string) string {
	if len(path) > 512 {
		return path[:512]
	}
	return path
}

func stripQueryAndFragment(target string) string {
	if idx := strings.IndexAny(target, "?#"); idx >= 0 {
		return target[:idx]
	}
	return target
}

func parseApprovalCallback(pathOnly string) (ApprovalCallback, bool) {
	const prefix = "/_koop/approvals/"
	if !strings.HasPrefix(pathOnly, prefix) {
		return ApprovalCallback{}, false
	}
	tail := pathOnly[len(prefix):]
	id, actionStr, ok := strings.Cut(tail, "/")
	if !ok || id == "" || len(id) > 64 {
		return ApprovalCallback{}, false
	}
	switch actionStr {
	case "approve":
		return ApprovalCallback{ID: id, Action: approval.ActionApprove}, true
	case "deny":
		return ApprovalCallback{ID: id, Action: approval.ActionDeny}, true
	default:
		return ApprovalCallback{}, false
	}
}

// HasPathTraversal rejects backslashes, NUL bytes, percent-encoded slashes/backslashes/NUL
// (%2f, %5c, %00), and dot-dot path segments (.., %2e%2e, .%2e, %2e.).
func HasPathTraversal(path string) bool {
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c == '\\' || c == 0 {
			return true
		}
		if c == '%' && i+2 < len(path) {
			h1 := path[i+1]
			h2 := path[i+2]
			if (h1 == '2' && (h2 == 'f' || h2 == 'F')) ||
				(h1 == '5' && (h2 == 'c' || h2 == 'C')) ||
				(h1 == '0' && h2 == '0') {
				return true
			}
		}
	}

	for _, seg := range strings.Split(path, "/") {
		if isDotDotSegment(seg) {
			return true
		}
	}
	return false
}

func parseDot(s string) int {
	if len(s) >= 1 && s[0] == '.' {
		return 1
	}
	if len(s) >= 3 && s[0] == '%' && s[1] == '2' && (s[2] == 'e' || s[2] == 'E') {
		return 3
	}
	return 0
}

func isDotDotSegment(seg string) bool {
	first := parseDot(seg)
	if first == 0 {
		return false
	}
	second := parseDot(seg[first:])
	if second == 0 {
		return false
	}
	return first+second == len(seg)
}
