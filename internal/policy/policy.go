// Package policy evaluates deterministic allow/approve/deny routing rules.
package policy

import (
	"strings"

	"github.com/koocodes/koop/internal/config"
)

// Evaluation holds the matched rule (if any) or indicates default-deny.
type Evaluation struct {
	Matched bool
	Rule    config.Rule
}

// Action returns the matched rule action, or ActionDeny when no rule matched.
func (e Evaluation) Action() config.Action {
	if e.Matched {
		return e.Rule.Action
	}
	return config.ActionDeny
}

// Evaluate evaluates rules in order for method and target, failing closed with ActionDeny.
func Evaluate(rules []config.Rule, method, target string) config.Action {
	return EvaluateDetailed(rules, method, target).Action()
}

// EvaluateDetailed returns the first matching rule, or Matched=false if none matched.
func EvaluateDetailed(rules []config.Rule, method, target string) Evaluation {
	path := StripQuery(target)
	for _, rule := range rules {
		if MatchMethod(rule.Method, method) && MatchPath(rule.Path, path) {
			return Evaluation{Matched: true, Rule: rule}
		}
	}
	return Evaluation{Matched: false}
}

// StripQuery removes any ?query or #fragment suffix from target.
func StripQuery(target string) string {
	if idx := strings.IndexAny(target, "?#"); idx >= 0 {
		return target[:idx]
	}
	return target
}

// MatchMethod reports whether matcher accepts the HTTP method.
func MatchMethod(matcher config.MethodMatcher, method string) bool {
	if matcher.Any {
		return true
	}
	return matcher.Exact == method
}

// MatchPath matches a glob pattern supporting '*' wildcards (matching any byte sequence) against path.
func MatchPath(pattern, path string) bool {
	pIdx := 0
	sIdx := 0
	starIdx := -1
	matchIdx := 0

	for sIdx < len(path) {
		if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = sIdx
			pIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == path[sIdx] {
			pIdx++
			sIdx++
		} else if starIdx >= 0 {
			pIdx = starIdx + 1
			matchIdx++
			sIdx = matchIdx
		} else {
			return false
		}
	}

	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}

	return pIdx == len(pattern)
}
