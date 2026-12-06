// Package redact removes credentials and similar secrets from log text
// before it leaves the cluster.
//
// It is a best-effort net, not a guarantee: it catches the shapes secrets
// usually take in logs (key=value pairs with a sensitive key, Authorization
// headers, URLs with passwords, private keys, JWTs and the token formats of
// common providers, card numbers), and installs can add their own patterns.
// What it cannot know is a secret printed bare, with nothing marking it as
// one. That is why reading logs is a tier of its own, off by default,
// signed, audited and run with the reader's RBAC when impersonation is on.
package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// rule replaces matches of re. A named group "keep" before the secret and
// "tail" after it stay in the text: the key of a key=value pair stays
// readable, and so does the host of a URL whose password is removed.
type rule struct {
	name string
	re   *regexp.Regexp
	luhn bool // only matches that pass the Luhn check (card numbers)
	// hints: the regexp runs only on lines containing one of these
	// (lowercase; checked against the lowercased line). Most lines contain
	// none, which keeps redaction fast. None: every line.
	hints []string
	// pre, if set, replaces hints as the cheap check.
	pre func(line string) bool
}

func mark(name string) string { return "[REDACTED:" + name + "]" }

var builtin = []rule{
	// Whole blocks: everything from BEGIN to END (or to the end of the text
	// when the END line is not there).
	{name: "private-key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|\z)`)},
	{name: "jwt", hints: []string{"eyj"}, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{name: "aws-key-id", hints: []string{"akia", "asia", "agpa", "aida", "aroa", "anpa"}, re: regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}\b`)},
	{name: "github-token", hints: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})`)},
	{name: "gitlab-token", hints: []string{"glpat-"}, re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)},
	{name: "slack-token", hints: []string{"xox"}, re: regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},
	{name: "slack-webhook", hints: []string{"hooks.slack.com"}, re: regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/]+`)},
	{name: "google-api-key", hints: []string{"aiza"}, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},
	{name: "stripe-key", hints: []string{"_live_", "_test_"}, re: regexp.MustCompile(`\b[rsp]k_(?:live|test)_[0-9A-Za-z]{16,}`)},
	{name: "openai-key", hints: []string{"sk-"}, re: regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}`)},
	// scheme://user:password@host keeps scheme, user and host.
	{name: "url-password", hints: []string{"://"}, re: regexp.MustCompile(`(?P<keep>[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s/]+(?P<tail>@)`)},
	// Authorization: Bearer x / Basic x, also without the header name.
	{name: "auth-header", hints: []string{"bearer", "basic", "token"}, re: regexp.MustCompile(`(?i)(?P<keep>\b(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{8,}`)},
	// password=x, "apiKey": "x", secret: x, --token x, PASSWORD='x'.
	{name: "credential", hints: []string{"pass", "pwd", "secret", "token", "key", "credential", "auth", "session", "cookie"}, re: regexp.MustCompile(
		`(?i)(?P<keep>(?:\b|_)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|credentials?|auth[_-]?token|session[_-]?(?:id|token)|cookie|set-cookie)\b["']?\s*(?:[:=]|\s)\s*["']?)` +
			`[^\s"',;&}]{3,}`)},
	{name: "card-number", luhn: true, pre: digitRun, re: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`)},
}

type Redactor struct {
	rules []rule
}

// The private-key rule spans lines; it runs on the whole text, and only
// when the text holds a PEM marker.
const blockRule = "private-key"

// digitRun reports whether line has 13 or more digits in a row, allowing
// single spaces or dashes between them: what a card number looks like.
func digitRun(line string) bool {
	n := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c >= '0' && c <= '9':
			if n++; n >= 13 {
				return true
			}
		case (c == ' ' || c == '-') && n > 0 && i+1 < len(line) && line[i+1] >= '0' && line[i+1] <= '9':
		default:
			n = 0
		}
	}
	return false
}

// New builds a redactor with the built-in rules and extra patterns (RE2
// syntax), each replaced as a whole.
func New(extra []string) (*Redactor, error) {
	r := &Redactor{rules: append([]rule(nil), builtin...)}
	for i, p := range extra {
		if strings.TrimSpace(p) == "" {
			continue
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("redact pattern %d: %w", i+1, err)
		}
		r.rules = append(r.rules, rule{name: "custom", re: re})
	}
	return r, nil
}

// Text returns s with every match replaced, and how many were.
func (r *Redactor) Text(s string) (string, int) {
	n := 0
	for _, ru := range r.rules {
		if ru.name == blockRule && strings.Contains(s, "PRIVATE KEY") {
			s = r.apply(ru, s, &n)
		}
	}
	var out strings.Builder
	out.Grow(len(s))
	for len(s) > 0 {
		line := s
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			line = s[:i+1]
		}
		s = s[len(line):]
		lower := ""
		for _, ru := range r.rules {
			if ru.name == blockRule {
				continue
			}
			switch {
			case ru.pre != nil:
				if !ru.pre(line) {
					continue
				}
			case len(ru.hints) > 0:
				if lower == "" {
					lower = strings.ToLower(line)
				}
				if !containsAny(lower, ru.hints) {
					continue
				}
			}
			line = r.apply(ru, line, &n)
		}
		out.WriteString(line)
	}
	return out.String(), n
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func (r *Redactor) apply(ru rule, s string, n *int) string {
	keep, tail := ru.re.SubexpIndex("keep"), ru.re.SubexpIndex("tail")
	return ru.re.ReplaceAllStringFunc(s, func(m string) string {
		if ru.luhn && !luhn(m) {
			return m
		}
		out := mark(ru.name)
		if keep > 0 || tail > 0 {
			sub := ru.re.FindStringSubmatch(m)
			if keep > 0 {
				out = sub[keep] + out
			}
			if tail > 0 {
				out += sub[tail]
			}
		}
		// Text already redacted (by the agent, before a second pass in the
		// control plane) matches again; it is not another value.
		if out != m {
			*n++
		}
		return out
	})
}

func luhn(s string) bool {
	sum, digits := 0, 0
	double := false
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
		digits++
	}
	return digits >= 13 && digits <= 19 && sum%10 == 0
}
