package protocol

import (
	"strings"
	"testing"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func repoParams() map[string]string {
	return map[string]string{
		HelmSource: HelmSourceRepo, HelmChart: "nginx", HelmVersion: "15.1.0",
		HelmChartURL: "https://charts.example.com/nginx-15.1.0.tgz", HelmChartDigest: testDigest,
	}
}

func TestCheckHelmParams(t *testing.T) {
	with := func(k, v string) map[string]string {
		p := repoParams()
		if v == "" {
			delete(p, k)
		} else {
			p[k] = v
		}
		return p
	}
	oci := map[string]string{
		HelmSource: HelmSourceOCI, HelmChart: "podinfo", HelmVersion: "6.5.0",
		HelmChartRef: "oci://ghcr.io/stefanprodan/charts/podinfo@" + testDigest, HelmChartDigest: testDigest,
	}
	cases := []struct {
		name     string
		action   string
		release  string
		params   map[string]string
		userOnly bool
		err      string
	}{
		{"repo ok", ActionHelmInstall, "web", repoParams(), false, ""},
		{"oci ok", ActionHelmInstall, "web", oci, false, ""},
		{"http url", ActionHelmInstall, "web", with(HelmChartURL, "http://charts.example.com/x.tgz"), false, "https"},
		{"url with creds", ActionHelmInstall, "web", with(HelmChartURL, "https://u:p@charts.example.com/x.tgz"), false, "credentials"},
		{"bad digest", ActionHelmInstall, "web", with(HelmChartDigest, "sha256:abc"), false, "chartDigest"},
		{"no version", ActionHelmInstall, "web", with(HelmVersion, ""), false, "version"},
		{"range version", ActionHelmInstall, "web", with(HelmVersion, "^1.0.0"), false, "version"},
		{"oci unpinned", ActionHelmInstall, "web", map[string]string{
			HelmSource: HelmSourceOCI, HelmChart: "podinfo", HelmVersion: "6.5.0",
			HelmChartRef: "oci://ghcr.io/stefanprodan/charts/podinfo:6.5.0", HelmChartDigest: testDigest}, false, "pinned"},
		{"unknown param", ActionHelmInstall, "web", with("wait", "true"), false, "no param"},
		{"long name", ActionHelmInstall, strings.Repeat("a", 54), repoParams(), false, "at most"},
		{"upper name", ActionHelmInstall, "Web", repoParams(), false, "lowercase"},
		{"user expectAbsent", ActionHelmInstall, "web", with(HelmExpectAbsent, "true"), true, "set by kooper8"},
		{"cp expectAbsent", ActionHelmInstall, "web", with(HelmExpectAbsent, "true"), false, ""},
		{"user expectObjects", ActionHelmInstall, "web", with(HelmExpectObjects, testDigest), true, "set by kooper8"},
		{"skipCRDs", ActionHelmInstall, "web", with(HelmSkipCRDs, "true"), true, ""},
		{"skipCRDs bad", ActionHelmInstall, "web", with(HelmSkipCRDs, "yes"), true, "true or false"},
		{"uninstall", ActionHelmUninstall, "web", nil, true, ""},
		{"uninstall user param", ActionHelmUninstall, "web", map[string]string{HelmExpectRevision: "3"}, true, "no params"},
		{"uninstall expectRevision", ActionHelmUninstall, "web", map[string]string{HelmExpectRevision: "3"}, false, ""},
		{"uninstall bad revision", ActionHelmUninstall, "web", map[string]string{HelmExpectRevision: "0"}, false, "positive"},
		{"upgrade values only", ActionHelmUpgrade, "web", nil, true, ""},
		{"upgrade reuse", ActionHelmUpgrade, "web", map[string]string{HelmReuseValues: "true"}, true, ""},
		{"upgrade reuse bad", ActionHelmUpgrade, "web", map[string]string{HelmReuseValues: "yes"}, true, "true or false"},
		{"upgrade new chart", ActionHelmUpgrade, "web", repoParams(), true, ""},
		{"upgrade partial source", ActionHelmUpgrade, "web", map[string]string{HelmChart: "nginx"}, true, "version"},
		{"upgrade skipCRDs", ActionHelmUpgrade, "web", map[string]string{HelmSkipCRDs: "true"}, true, "no param"},
		{"upgrade user expectRevision", ActionHelmUpgrade, "web", map[string]string{HelmExpectRevision: "2"}, true, "set by kooper8"},
		{"upgrade cp preconditions", ActionHelmUpgrade, "web", map[string]string{HelmExpectRevision: "2", HelmExpectObjects: testDigest}, false, ""},
		{"upgrade bad revision", ActionHelmUpgrade, "web", map[string]string{HelmExpectRevision: "x"}, false, "positive"},
		{"rollback previous", ActionHelmRollback, "web", nil, true, ""},
		{"rollback to", ActionHelmRollback, "web", map[string]string{HelmToRevision: "3"}, true, ""},
		{"rollback to zero", ActionHelmRollback, "web", map[string]string{HelmToRevision: "0"}, true, "positive"},
		{"rollback user expect", ActionHelmRollback, "web", map[string]string{HelmExpectRevision: "3"}, true, "set by kooper8"},
		{"rollback cp preconditions", ActionHelmRollback, "web", map[string]string{HelmExpectRevision: "3", HelmExpectObjects: testDigest}, false, ""},
		{"rollback values", ActionHelmRollback, "web", map[string]string{HelmReuseValues: "true"}, true, "no param"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckHelmParams(c.action, "default", c.release, c.params, c.userOnly)
			switch {
			case c.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
				t.Fatalf("error = %v, want one containing %q", err, c.err)
			}
		})
	}
	if err := CheckHelmParams(ActionHelmInstall, "", "web", repoParams(), false); err == nil {
		t.Fatal("no namespace accepted")
	}
}

func TestParseHelmValues(t *testing.T) {
	if v, err := ParseHelmValues(nil); err != nil || len(v) != 0 {
		t.Fatalf("empty: %v %v", v, err)
	}
	if _, err := ParseHelmValues([]byte(`[1]`)); err == nil {
		t.Fatal("array accepted")
	}
	if _, err := ParseHelmValues([]byte(`{} {}`)); err == nil {
		t.Fatal("two objects accepted")
	}
	big := `{"a":"` + strings.Repeat("x", MaxHelmValuesBytes) + `"}`
	if _, err := ParseHelmValues([]byte(big)); err == nil {
		t.Fatal("oversized values accepted")
	}
	v, err := ParseHelmValues([]byte(`{"replicaCount":2,"image":{"tag":"1.2"}}`))
	if err != nil || v["image"].(map[string]any)["tag"] != "1.2" {
		t.Fatalf("values: %v %v", v, err)
	}
}
