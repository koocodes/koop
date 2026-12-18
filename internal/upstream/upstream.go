// Package upstream forwards HTTP requests to upstream services with credential injection.
package upstream

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/koocodes/koop/internal/auth"
	"github.com/koocodes/koop/internal/sigv4"
)

// MaxBufferedBodyBytes bounds prebuffered request bodies (10 MiB).
const MaxBufferedBodyBytes = 10 * 1024 * 1024

// RouteTarget identifies a matched service and rewritten upstream path/query.
type RouteTarget struct {
	Service      *auth.ResolvedService
	UpstreamPath string
	Query        string
}

// ForwardResult summarizes the result of forwarding an HTTP request upstream.
type ForwardResult struct {
	Status        int
	BodyBytes     uint64
	UpstreamError bool
}

// PrebufferedRequest holds a captured request head and bounded body.
type PrebufferedRequest struct {
	Method       string
	UpstreamPath string
	Query        string
	Headers      http.Header
	Body         []byte
	HasBody      bool
}

// Close clears buffered body bytes.
func (p *PrebufferedRequest) Close() {
	if p == nil {
		return
	}
	clear(p.Body)
	p.Body = nil
}

// NewHTTPClient builds an http.Client configured for reverse-proxy forwarding:
// raw compression passthrough, no redirect following, and no inherited proxy env loops.
func NewHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// HasRequestBody reports whether r carries or expects a request body on the wire.
func HasRequestBody(r *http.Request) bool {
	if r == nil {
		return false
	}
	return r.ContentLength > 0 || r.ContentLength == -1 || len(r.TransferEncoding) > 0
}

// RespondJSONWithHeaders writes a JSON response with extra headers and Server: koop.
func RespondJSONWithHeaders(w http.ResponseWriter, status int, body string, extra http.Header) {
	hdr := w.Header()
	for k, vals := range extra {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Server", "koop")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// RespondJSON writes a JSON response with Server: koop.
func RespondJSON(w http.ResponseWriter, status int, body string) {
	RespondJSONWithHeaders(w, status, body, nil)
}

// RespondJSONRejectionWithHeaders sends a JSON error before reading r.Body,
// suppressing 100-continue and setting Connection: close if a body was declared.
func RespondJSONRejectionWithHeaders(w http.ResponseWriter, r *http.Request, status int, body string, extra http.Header) {
	if HasRequestBody(r) {
		w.Header().Set("Connection", "close")
	}
	RespondJSONWithHeaders(w, status, body, extra)
}

// RespondJSONRejection sends a JSON rejection before reading r.Body.
func RespondJSONRejection(w http.ResponseWriter, r *http.Request, status int, body string) {
	RespondJSONRejectionWithHeaders(w, r, status, body, nil)
}

// CaptureRequest snapshots headers and bounded request body into memory.
// Returns (nil, true, nil) if it already wrote a 413 payload_too_large rejection.
func CaptureRequest(w http.ResponseWriter, r *http.Request, route RouteTarget) (*PrebufferedRequest, bool, error) {
	if r.ContentLength > MaxBufferedBodyBytes {
		RespondJSONRejection(w, r, http.StatusRequestEntityTooLarge, "{\"error\":\"payload_too_large\"}\n")
		return nil, true, nil
	}

	headers := cloneFilteredHeaders(r.Header)
	out := &PrebufferedRequest{
		Method:       r.Method,
		UpstreamPath: route.UpstreamPath,
		Query:        route.Query,
		Headers:      headers,
	}

	if HasRequestBody(r) && r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxBufferedBodyBytes+1))
		if err != nil {
			clear(body)
			return nil, false, err
		}
		if len(body) > MaxBufferedBodyBytes {
			clear(body)
			w.Header().Set("Connection", "close")
			RespondJSON(w, http.StatusRequestEntityTooLarge, "{\"error\":\"payload_too_large\"}\n")
			return nil, true, nil
		}
		out.Body = body
		out.HasBody = true
	}

	return out, false, nil
}

// Forward injects credentials and forwards the request to route.Service.UpstreamBase.
func Forward(
	httpClient *http.Client,
	w http.ResponseWriter,
	r *http.Request,
	route RouteTarget,
	prebuffered *PrebufferedRequest,
) ForwardResult {
	var prebufBytes uint64
	if prebuffered != nil {
		prebufBytes = uint64(len(prebuffered.Body))
	}

	action, err := route.Service.Auth.ResolveAction(r.Context(), httpClient)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"upstream_auth_refresh_failed\"}\n", prebuffered != nil)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     prebufBytes,
			UpstreamError: true,
		}
	}

	if action.IsAwsSigV4 {
		return forwardAwsSigV4(httpClient, w, r, route, action.AwsSigV4, prebuffered)
	}

	method := r.Method
	upstreamPath := route.UpstreamPath
	query := route.Query
	srcHeaders := r.Header
	if prebuffered != nil {
		method = prebuffered.Method
		upstreamPath = prebuffered.UpstreamPath
		query = prebuffered.Query
		srcHeaders = prebuffered.Headers
	}

	upURL, err := BuildUpstreamURI(route.Service.UpstreamBase, upstreamPath, query)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", prebuffered != nil)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     prebufBytes,
			UpstreamError: true,
		}
	}

	var bodyReader io.Reader
	var contentLength int64
	var counter *countingReader

	if prebuffered != nil {
		if len(prebuffered.Body) > 0 {
			bodyReader = bytes.NewReader(prebuffered.Body)
			contentLength = int64(len(prebuffered.Body))
		} else if prebuffered.HasBody {
			bodyReader = http.NoBody
			contentLength = 0
		}
	} else if HasRequestBody(r) && r.Body != nil {
		counter = &countingReader{r: r.Body}
		bodyReader = counter
		contentLength = r.ContentLength
	}

	upReq, err := http.NewRequestWithContext(r.Context(), method, upURL.String(), bodyReader)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", prebuffered != nil)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     prebufBytes,
			UpstreamError: true,
		}
	}
	if bodyReader != nil {
		upReq.ContentLength = contentLength
	}

	copyHeadersStripping(upReq.Header, srcHeaders, action.Inject.HeaderName())
	if !hasHeaderKey(srcHeaders, "User-Agent") {
		upReq.Header["User-Agent"] = nil
	}
	if action.Inject.IsAuthorization {
		upReq.Header.Set("Authorization", action.Inject.Value)
	} else {
		upReq.Header.Set(action.Inject.Name, action.Inject.Value)
	}

	resp, err := httpClient.Do(upReq)
	sentBytes := prebufBytes
	if counter != nil {
		sentBytes = counter.n
	}
	if err != nil {
		bodyDrained := prebuffered != nil || !HasRequestBody(r) || (counter != nil && counter.n > 0)
		if !bodyDrained {
			RespondJSONRejection(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n")
		} else {
			if prebuffered == nil && HasRequestBody(r) {
				w.Header().Set("Connection", "close")
			}
			RespondJSON(w, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n")
		}
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     sentBytes,
			UpstreamError: true,
		}
	}
	defer resp.Body.Close()

	streamResponseToClient(w, method, resp)
	return ForwardResult{
		Status:        resp.StatusCode,
		BodyBytes:     sentBytes,
		UpstreamError: false,
	}
}

func forwardAwsSigV4(
	httpClient *http.Client,
	w http.ResponseWriter,
	r *http.Request,
	route RouteTarget,
	aws auth.AwsSigV4Creds,
	prebuffered *PrebufferedRequest,
) ForwardResult {
	pb := prebuffered
	if pb == nil {
		captured, rejected, err := CaptureRequest(w, r, route)
		if rejected {
			return ForwardResult{
				Status:        http.StatusRequestEntityTooLarge,
				BodyBytes:     0,
				UpstreamError: true,
			}
		}
		if err != nil {
			w.Header().Set("Connection", "close")
			RespondJSON(w, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n")
			return ForwardResult{
				Status:        http.StatusBadGateway,
				BodyBytes:     0,
				UpstreamError: true,
			}
		}
		defer captured.Close()
		pb = captured
	}

	upURL, err := BuildUpstreamURI(route.Service.UpstreamBase, pb.UpstreamPath, pb.Query)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", true)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     uint64(len(pb.Body)),
			UpstreamError: true,
		}
	}

	hostStr, err := FormatUpstreamHost(upURL)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", true)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     uint64(len(pb.Body)),
			UpstreamError: true,
		}
	}

	rawQuery := strings.TrimPrefix(pb.Query, "?")
	connExtra := connectionHeaderTokens(pb.Headers)

	outHeaders := make(http.Header)
	var signHeaders []sigv4.Header
	for name, vals := range pb.Headers {
		if isHopByHopHeader(name, connExtra) || isStrippedSigV4Header(name) {
			continue
		}
		for _, v := range vals {
			outHeaders.Add(name, v)
			if shouldSignHeader(name) {
				signHeaders = append(signHeaders, sigv4.Header{Name: name, Value: v})
			}
		}
	}

	sentBytes := uint64(len(pb.Body))
	payloadHash := sigv4.EmptyPayloadHash
	if len(pb.Body) > 0 {
		payloadHash = sigv4.HashPayloadHex(pb.Body)
	}

	signed, err := sigv4.Sign(sigv4.SignInput{
		Method:       pb.Method,
		Path:         pb.UpstreamPath,
		RawQuery:     rawQuery,
		Host:         hostStr,
		ExtraHeaders: signHeaders,
		PayloadHash:  payloadHash,
		EpochSecs:    time.Now().Unix(),
		Creds: sigv4.Credentials{
			AccessKey: aws.AccessKey,
			SecretKey: aws.SecretKey,
			Region:    aws.Region,
			Service:   aws.Service,
		},
	})
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", true)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     sentBytes,
			UpstreamError: true,
		}
	}

	var bodyReader io.Reader
	if len(pb.Body) > 0 {
		bodyReader = bytes.NewReader(pb.Body)
	} else if pb.HasBody {
		bodyReader = http.NoBody
	}

	upReq, err := http.NewRequestWithContext(r.Context(), pb.Method, upURL.String(), bodyReader)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", true)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     sentBytes,
			UpstreamError: true,
		}
	}
	if bodyReader != nil {
		upReq.ContentLength = int64(len(pb.Body))
	}

	upReq.Host = hostStr
	upReq.Header = outHeaders
	if !hasHeaderKey(pb.Headers, "User-Agent") {
		upReq.Header["User-Agent"] = nil
	}
	upReq.Header.Set("Authorization", signed.Authorization)
	upReq.Header.Set("X-Amz-Date", signed.AmzDate)
	upReq.Header.Set("X-Amz-Content-Sha256", payloadHash)

	resp, err := httpClient.Do(upReq)
	if err != nil {
		respondForwardFailure(w, r, http.StatusBadGateway, "{\"error\":\"bad_gateway\"}\n", true)
		return ForwardResult{
			Status:        http.StatusBadGateway,
			BodyBytes:     sentBytes,
			UpstreamError: true,
		}
	}
	defer resp.Body.Close()

	streamResponseToClient(w, pb.Method, resp)
	return ForwardResult{
		Status:        resp.StatusCode,
		BodyBytes:     sentBytes,
		UpstreamError: false,
	}
}

func respondForwardFailure(w http.ResponseWriter, r *http.Request, status int, body string, bodyDrained bool) {
	if bodyDrained {
		RespondJSON(w, status, body)
		return
	}
	RespondJSONRejection(w, r, status, body)
}

func streamResponseToClient(w http.ResponseWriter, method string, resp *http.Response) {
	dst := w.Header()
	connExtra := connectionHeaderTokens(resp.Header)
	for name, vals := range resp.Header {
		if isHopByHopHeader(name, connExtra) {
			continue
		}
		for _, v := range vals {
			dst.Add(name, v)
		}
	}

	w.WriteHeader(resp.StatusCode)
	if responseHasBody(method, resp.StatusCode) {
		_, _ = io.Copy(w, resp.Body)
	}
}

func responseHasBody(method string, status int) bool {
	if method == http.MethodHead {
		return false
	}
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status < 200) {
		return false
	}
	return true
}

// BuildUpstreamURI joins upstreamBase, upstreamPath, and query into a parsed *url.URL.
func BuildUpstreamURI(upstreamBase, upstreamPath, query string) (*url.URL, error) {
	trimmedBase := strings.TrimRight(upstreamBase, "/")
	raw := trimmedBase + upstreamPath + query
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Host == "" {
		return nil, errors.New("upstream URI missing host")
	}
	return u, nil
}

// FormatUpstreamHost formats the Host header value, omitting default ports 80/443.
func FormatUpstreamHost(u *url.URL) (string, error) {
	if u == nil || u.Host == "" {
		return "", errors.New("URI missing host")
	}
	port := u.Port()
	if port == "" {
		return u.Host, nil
	}
	if (strings.EqualFold(u.Scheme, "https") && port == "443") ||
		(strings.EqualFold(u.Scheme, "http") && port == "80") {
		host := u.Hostname()
		if strings.Contains(host, ":") {
			return fmt.Sprintf("[%s]", host), nil
		}
		return host, nil
	}
	return u.Host, nil
}

type countingReader struct {
	r io.Reader
	n uint64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

func cloneFilteredHeaders(src http.Header) http.Header {
	connExtra := connectionHeaderTokens(src)
	dst := make(http.Header, len(src))
	for name, vals := range src {
		if isHopByHopHeader(name, connExtra) {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[name] = cp
	}
	return dst
}

func copyHeadersStripping(dst, src http.Header, stripCredHeader string) {
	connExtra := connectionHeaderTokens(src)
	for name, vals := range src {
		if isHopByHopHeader(name, connExtra) ||
			strings.EqualFold(name, "host") ||
			strings.EqualFold(name, "content-length") ||
			(stripCredHeader != "" && strings.EqualFold(name, stripCredHeader)) {
			continue
		}
		for _, v := range vals {
			dst.Add(name, v)
		}
	}
}

func hasHeaderKey(h http.Header, key string) bool {
	for name := range h {
		if strings.EqualFold(name, key) {
			return true
		}
	}
	return false
}

func connectionHeaderTokens(h http.Header) map[string]struct{} {
	var tokens map[string]struct{}
	for name, vals := range h {
		if !strings.EqualFold(name, "connection") {
			continue
		}
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				tok := strings.TrimSpace(part)
				if tok == "" {
					continue
				}
				if tokens == nil {
					tokens = make(map[string]struct{})
				}
				tokens[strings.ToLower(tok)] = struct{}{}
			}
		}
	}
	return tokens
}

func isHopByHopHeader(name string, connExtra map[string]struct{}) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "connection",
		"keep-alive",
		"proxy-authenticate",
		"proxy-authorization",
		"proxy-connection",
		"te",
		"trailer",
		"transfer-encoding",
		"upgrade":
		return true
	}
	if connExtra != nil {
		_, ok := connExtra[lower]
		return ok
	}
	return false
}

func isStrippedSigV4Header(name string) bool {
	switch strings.ToLower(name) {
	case "host",
		"content-length",
		"authorization",
		"x-amz-date",
		"x-amz-content-sha256",
		"x-amz-security-token":
		return true
	default:
		return false
	}
}

func shouldSignHeader(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "x-amz-") ||
		lower == "content-type" ||
		lower == "range"
}
