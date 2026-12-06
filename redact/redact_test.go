package redact

import (
	"strings"
	"testing"
)

func TestRedactsSecrets(t *testing.T) {
	r, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		in, secret, want string // want: a substring that must remain
	}{
		{`level=info msg="login" password=hunter2-PLANTED user=bob`, "hunter2-PLANTED", "user=bob"},
		{`{"user":"bob","apiKey":"k-PLANTED-123","ok":true}`, "k-PLANTED-123", `"apiKey":"[REDACTED:credential]"`},
		{`DB_PASSWORD='s3cr3t-PLANTED'`, "s3cr3t-PLANTED", "DB_PASSWORD="},
		{`client_secret: cs-PLANTED-x`, "cs-PLANTED-x", "client_secret: "},
		{`connecting to postgres://app:pw-PLANTED@db.prod:5432/app`, "pw-PLANTED", "postgres://app:[REDACTED:url-password]@db.prod:5432/app"},
		{`GET /api Authorization: Bearer abcDEF123.PLANTED.tok`, "abcDEF123.PLANTED.tok", "Authorization: Bearer [REDACTED:auth-header]"},
		{`curl -H "Authorization: Basic dXNlcjpQTEFOVEVE"`, "dXNlcjpQTEFOVEVE", "Basic "},
		{`token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJQTEFOVEVEIn0.c2lnbmF0dXJlLXBsYW50ZWQ`, "eyJzdWIiOiJQTEFOVEVEIn0", "[REDACTED"},
		{`aws id AKIAIOSFODNN7PLANTED in use`, "AKIAIOSFODNN7PLANTED", "aws id [REDACTED:aws-key-id] in use"},
		{`pushing with ghp_PLANTEDabcdefghijklmnopqrstuvwxyz0123`, "ghp_PLANTEDabcdefghijklmnopqrstuvwxyz0123", "pushing with"},
		{`slack xoxb-1234567890-PLANTED-abc`, "xoxb-1234567890-PLANTED-abc", "slack"},
		{`posting to https://hooks.slack.com/services/T000/B000/PLANTEDxyz`, "PLANTEDxyz", "posting to"},
		{`maps key AIzaSyPLANTED_abcdefghijklmnopqrstuvwxy`, "AIzaSyPLANTED_abcdefghijklmnopqrstuvwxy", "maps key"},
		{`charging with sk_live_PLANTEDabcdefghijkl`, "sk_live_PLANTEDabcdefghijkl", "charging with"},
		{`llm sk-proj-PLANTEDabcdefghijklmnopqrstuvwxyz012345`, "sk-proj-PLANTEDabcdefghijklmnopqrstuvwxyz012345", "llm"},
		{`paid with card 4111 1111 1111 1111 today`, "4111 1111 1111 1111", "today"},
		{"key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEPLANTED\n-----END RSA PRIVATE KEY-----\nnext line", "MIIEPLANTED", "next line"},
		{"-----BEGIN PRIVATE KEY-----\nMIIEPLANTED cut off", "MIIEPLANTED", "[REDACTED:private-key]"},
	}
	for _, c := range cases {
		got, n := r.Text(c.in)
		if strings.Contains(got, c.secret) || n == 0 {
			t.Errorf("not redacted (%d): %q -> %q", n, c.in, got)
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("lost context: %q -> %q, want it to contain %q", c.in, got, c.want)
		}
	}
}

func TestLeavesOrdinaryLinesAlone(t *testing.T) {
	r, _ := New(nil)
	for _, in := range []string{
		`2026-12-03T10:00:00.123456789Z level=info msg="request served" path=/api/orders status=200 duration=12ms`,
		`GET /healthz 200 OK`,
		`order 1234567890123 shipped`, // 13 digits, fails Luhn
		`connecting to https://db.prod:5432/app`,
		`user bob logged in from 10.0.0.12`,
		`panic: runtime error: index out of range [3] with length 3`,
		`the author field is required`,
	} {
		if got, n := r.Text(in); got != in || n != 0 {
			t.Errorf("changed an ordinary line: %q -> %q", in, got)
		}
	}
}

func TestCustomPatterns(t *testing.T) {
	r, err := New([]string{`acme-[0-9a-f]{8}`, ""})
	if err != nil {
		t.Fatal(err)
	}
	got, n := r.Text("using license acme-deadbeef now")
	if got != "using license [REDACTED:custom] now" || n != 1 {
		t.Fatalf("got %q %d", got, n)
	}
	if _, err := New([]string{"("}); err == nil {
		t.Fatal("accepted a bad pattern")
	}
}

func BenchmarkRedact2MiB(b *testing.B) {
	r, _ := New(nil)
	var sb strings.Builder
	for sb.Len() < 2<<20 {
		sb.WriteString(`2026-12-03T10:00:00.123456789Z level=info msg="request served" path=/api/orders/1234 status=200 duration=12ms user=bob@example.com` + "\n")
	}
	s := sb.String()
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		r.Text(s)
	}
}

// A second pass over redacted text (the control plane's, after the
// agent's) changes nothing and counts nothing.
func TestRedactIdempotent(t *testing.T) {
	r, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"login ok for bob password=hunter2",
		"GET /api Authorization: Bearer abcdef0123456789",
		"connecting to postgres://app:s3cret@db.default:5432/app",
	} {
		once, n1 := r.Text(in)
		twice, n2 := r.Text(once)
		if n1 == 0 || n2 != 0 || twice != once {
			t.Errorf("%q: first pass %d -> %q, second pass %d -> %q", in, n1, once, n2, twice)
		}
	}
}
