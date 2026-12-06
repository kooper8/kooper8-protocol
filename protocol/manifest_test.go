package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

const deploy = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","labels":{"app":"web"}},
 "spec":{"template":{"spec":{%s"containers":[{"name":"web","image":"nginx:1.27"%s}]%s}}}}`

// d is the deployment with extra pod fields, container fields and pod
// fields after the containers.
func d(a, b, c string) string {
	s := deploy
	s = strings.Replace(s, "%s", a, 1)
	s = strings.Replace(s, "%s", b, 1)
	s = strings.Replace(s, "%s", c, 1)
	return s
}

func TestParseManifest(t *testing.T) {
	m, err := ParseManifest([]byte(d("", "", "")), "shop", "web")
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "Deployment" || m.Namespace != "shop" || m.Name != "web" || m.ServiceAccount != "default" ||
		m.Object["metadata"].(map[string]any)["namespace"] != "shop" {
		t.Fatalf("parsed: %+v", m)
	}
	if m, _ := ParseManifest([]byte(d(`"serviceAccountName":"builder",`, "", "")), "shop", ""); m.ServiceAccount != "builder" {
		t.Fatalf("service account: %q", m.ServiceAccount)
	}
	cm := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg","namespace":"shop"},"data":{"a":"b"}}`
	if m, err := ParseManifest([]byte(cm), "", ""); err != nil || m.ServiceAccount != "" {
		t.Fatalf("configmap: %+v %v", m, err)
	}

	refused := map[string]string{
		`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}`:                                       "cannot be applied",
		`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"x"}}`: "cannot be applied",
		`{"apiVersion":"apps/v1beta1","kind":"Deployment","metadata":{"name":"web"}}`:                       "apiVersion apps/v1",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"status":{}}`:                `may not set "status"`,
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"data":{}}`:                  `no field "data"`,
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","ownerReferences":[]}}`:       "metadata.ownerReferences",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","finalizers":["x"]}}`:         "metadata.finalizers",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"other"}}`:                          `names "other"`,
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"kube-system"}}`:  "namespace \"kube-system\"",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","labels":{"a":1}}}`:           "map of strings",
		`{"apiVersion":"v1","kind":"Service","metadata":{"name":"web"},"spec":{"externalIPs":["1.2.3.4"]}}`: "externalIPs",
		d(`"hostNetwork":true,`, "", ""):                                       "hostNetwork",
		d(`"hostPID":true,`, "", ""):                                           "hostPID",
		d(`"hostIPC":true,`, "", ""):                                           "hostIPC",
		d(`"nodeName":"n1",`, "", ""):                                          "nodeName",
		d(`"securityContext":{"sysctls":[{"name":"x","value":"1"}]},`, "", ""): "sysctls",
		d("", "", `,"volumes":[{"name":"root","hostPath":{"path":"/"}}]`):      "hostPath",
		d("", `,"securityContext":{"privileged":true}`, ""):                    "privileged",
		d("", `,"securityContext":{"allowPrivilegeEscalation":true}`, ""):      "privilege escalation",
		d("", `,"securityContext":{"capabilities":{"add":["SYS_ADMIN"]}}`, ""): "adds capabilities",
		d("", `,"securityContext":{"procMount":"Unmasked"}`, ""):               "procMount",
		d("", `,"ports":[{"containerPort":80,"hostPort":80}]`, ""):             "hostPort",
		`{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"web"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"hostPID":true}}}}}}`: "spec.jobTemplate.spec.template.spec.hostPID",
		`[1,2]`: "one JSON object",
	}
	for in, want := range refused {
		if _, err := ParseManifest([]byte(in), "shop", "web"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s:\n  got %v, want %q", in, err, want)
		}
	}
	// Dropped capabilities and a non-privileged context are fine.
	ok := d("", `,"securityContext":{"privileged":false,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}`, "")
	if _, err := ParseManifest([]byte(ok), "shop", "web"); err != nil {
		t.Fatal(err)
	}
	big, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "c"},
		"data": map[string]any{"x": strings.Repeat("a", MaxManifestBytes)}})
	if _, err := ParseManifest(big, "shop", "c"); err == nil {
		t.Fatal("an oversized manifest")
	}
}
