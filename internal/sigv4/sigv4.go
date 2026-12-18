// Package sigv4 implements AWS Signature Version 4 canonical request signing.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EmptyPayloadHash is the lowercase hex SHA-256 of an empty body.
const EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Credentials holds AWS IAM signing credentials and scope.
type Credentials struct {
	AccessKey string
	SecretKey string
	Region    string
	Service   string
}

// Header represents a single HTTP header name/value pair to sign.
type Header struct {
	Name  string
	Value string
}

// SignInput describes the canonical request inputs to Sign.
type SignInput struct {
	Method       string
	Path         string
	RawQuery     string
	Host         string
	ExtraHeaders []Header
	PayloadHash  string
	EpochSecs    int64
	Creds        Credentials
}

// SignedHeaders holds the computed X-Amz-Date and Authorization values.
type SignedHeaders struct {
	AmzDate       string
	Authorization string
}

// HashPayloadHex returns the lowercase hex SHA-256 digest of body.
func HashPayloadHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// Sign computes AWS Signature Version 4 headers for input.
func Sign(input SignInput) (SignedHeaders, error) {
	payloadHash := input.PayloadHash
	if payloadHash == "" {
		payloadHash = EmptyPayloadHash
	}
	amzDate := time.Unix(input.EpochSecs, 0).UTC().Format("20060102T150405Z")
	dateStamp := amzDate[:8]

	canonicalQuery := buildCanonicalQuery(input.RawQuery)
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(
		input.Host,
		amzDate,
		payloadHash,
		input.ExtraHeaders,
	)

	path := input.Path
	if path == "" {
		path = "/"
	}

	// Step 1: Canonical Request -> SHA-256 hex
	crHash := sha256.New()
	_, _ = crHash.Write([]byte(input.Method))
	_, _ = crHash.Write([]byte("\n"))
	_, _ = crHash.Write([]byte(path))
	_, _ = crHash.Write([]byte("\n"))
	_, _ = crHash.Write([]byte(canonicalQuery))
	_, _ = crHash.Write([]byte("\n"))
	_, _ = crHash.Write([]byte(canonicalHeaders))
	_, _ = crHash.Write([]byte("\n"))
	_, _ = crHash.Write([]byte(signedHeaders))
	_, _ = crHash.Write([]byte("\n"))
	_, _ = crHash.Write([]byte(payloadHash))
	crHex := hex.EncodeToString(crHash.Sum(nil))

	// Step 2: String to Sign
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, input.Creds.Region, input.Creds.Service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, crHex)

	// Step 3: 4-stage HMAC signing key derivation
	kSecret := make([]byte, 4+len(input.Creds.SecretKey))
	copy(kSecret, "AWS4")
	copy(kSecret[4:], input.Creds.SecretKey)
	defer clear(kSecret)

	kDate := hmacSHA256(kSecret, []byte(dateStamp))
	defer clear(kDate)
	kRegion := hmacSHA256(kDate, []byte(input.Creds.Region))
	defer clear(kRegion)
	kService := hmacSHA256(kRegion, []byte(input.Creds.Service))
	defer clear(kService)
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	defer clear(kSigning)

	// Step 4: Final signature + Authorization header
	sig := hmacSHA256(kSigning, []byte(stringToSign))
	defer clear(sig)
	sigHex := hex.EncodeToString(sig)

	auth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		input.Creds.AccessKey,
		scope,
		signedHeaders,
		sigHex,
	)

	return SignedHeaders{
		AmzDate:       amzDate,
		Authorization: auth,
	}, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

type headerPair struct {
	name  string
	value string
}

func buildCanonicalHeaders(host, amzDate, payloadHash string, extra []Header) (string, string) {
	pairs := make([]headerPair, 0, len(extra)+3)
	pairs = append(pairs,
		headerPair{name: "host", value: collapseHeaderValue(host)},
		headerPair{name: "x-amz-content-sha256", value: collapseHeaderValue(payloadHash)},
		headerPair{name: "x-amz-date", value: collapseHeaderValue(amzDate)},
	)
	for _, h := range extra {
		pairs = append(pairs, headerPair{
			name:  strings.ToLower(h.Name),
			value: collapseHeaderValue(h.Value),
		})
	}

	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].name < pairs[j].name
	})

	var ch strings.Builder
	var sh strings.Builder
	for idx, p := range pairs {
		if idx > 0 && pairs[idx-1].name == p.name {
			ch.WriteByte(',')
			ch.WriteString(p.value)
		} else {
			if idx > 0 {
				ch.WriteByte('\n')
				sh.WriteByte(';')
			}
			ch.WriteString(p.name)
			ch.WriteByte(':')
			ch.WriteString(p.value)
			sh.WriteString(p.name)
		}
	}
	if len(pairs) > 0 {
		ch.WriteByte('\n')
	}
	return ch.String(), sh.String()
}

func collapseHeaderValue(raw string) string {
	trimmed := strings.Trim(raw, " \t")
	var b strings.Builder
	b.Grow(len(trimmed))
	inSpace := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
		} else {
			b.WriteByte(c)
			inSpace = false
		}
	}
	return b.String()
}

func buildCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct {
		k string
		v string
	}
	parts := strings.Split(rawQuery, "&")
	pairs := make([]kv, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		rawK, rawV, hasEq := strings.Cut(part, "=")
		if !hasEq {
			rawV = ""
		}
		pairs = append(pairs, kv{
			k: sigv4URIEncode(rawK),
			v: sigv4URIEncode(rawV),
		})
	}

	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})

	var out strings.Builder
	for idx, p := range pairs {
		if idx > 0 {
			out.WriteByte('&')
		}
		out.WriteString(p.k)
		out.WriteByte('=')
		out.WriteString(p.v)
	}
	return out.String()
}

func sigv4URIEncode(raw string) string {
	const hexDigits = "0123456789ABCDEF"
	var out strings.Builder
	out.Grow(len(raw))

	for i := 0; i < len(raw); {
		b := raw[i]
		if b == '%' && i+2 < len(raw) {
			if decoded, err := strconv.ParseUint(raw[i+1:i+3], 16, 8); err == nil {
				b = byte(decoded)
				i += 3
			} else {
				i++
			}
		} else {
			i++
		}

		if (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || b == '~' {
			out.WriteByte(b)
		} else {
			out.WriteByte('%')
			out.WriteByte(hexDigits[b>>4])
			out.WriteByte(hexDigits[b&0x0F])
		}
	}
	return out.String()
}
