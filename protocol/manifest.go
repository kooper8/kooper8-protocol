package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ActionApplyManifest applies one object, given as a manifest, with
// server-side apply: a bounded "edit this YAML". It is its own capability
// tier (TierApply), off unless the install turns it on, and it takes only
// the kinds in ApplyKinds, namespaced, with pod specs that cannot reach the
// node (CheckManifest). Its dry run reports the fields the manifest changes
// and the manifest that would put them back (MutationResult.Apply).
const ActionApplyManifest = "apply_manifest"

// TierApply is the capability tier of apply_manifest.
const TierApply = "apply"

// Params of apply_manifest.
const (
	// ApplyDelete: delete the object the manifest names instead of
	// applying it (the inverse of a plan that created it).
	ApplyDelete = "delete"
	// ApplyExpectAbsent is a precondition the control plane adds when it
	// executes a plan whose preflight found no object: one created since
	// fails the apply as stale.
	ApplyExpectAbsent = "expectAbsent"
)

// MaxManifestBytes bounds a manifest.
const MaxManifestBytes = 256 << 10

// ApplyKinds are the kinds apply_manifest takes, with the one apiVersion
// each. Never Secrets, RBAC, admission webhooks, CRDs, Namespaces, nodes or
// anything cluster-scoped: those are how a namespace edit becomes control
// of the cluster.
var ApplyKinds = map[string]string{
	"Deployment":              "apps/v1",
	"StatefulSet":             "apps/v1",
	"DaemonSet":               "apps/v1",
	"Job":                     "batch/v1",
	"CronJob":                 "batch/v1",
	"Service":                 "v1",
	"ConfigMap":               "v1",
	"HorizontalPodAutoscaler": "autoscaling/v2",
	"PodDisruptionBudget":     "policy/v1",
}

// ApplyReport is apply_manifest's answer beyond the before and after
// summaries.
type ApplyReport struct {
	// Created: the object did not exist. Deleted: the command deleted it.
	Created bool `json:"created,omitempty"`
	Deleted bool `json:"deleted,omitempty"`
	// Changes are the fields the manifest sets whose value differs, with
	// their value before and after. String values pass through the agent's
	// redactor; Redacted counts the values it replaced.
	Changes   []FieldChange `json:"changes"`
	Redacted  int           `json:"redacted,omitempty"`
	Truncated bool          `json:"truncated,omitempty"`
	// Inverse is a manifest that puts back what the manifest changes: the
	// fields it sets, with their values before (fields it adds are left
	// out, so server-side apply removes them). Empty when there is none,
	// and InverseNote says why: the object was created (its inverse is a
	// delete), or a value before was redacted and so cannot be restored.
	Inverse     json.RawMessage `json:"inverse,omitempty"`
	InverseNote string          `json:"inverseNote,omitempty"`
}

// FieldChange is one changed field. Before or After is absent when the
// field is.
type FieldChange struct {
	Path   string          `json:"path"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}

// MaxApplyChanges bounds an ApplyReport's Changes.
const MaxApplyChanges = 200

// Manifest is a checked manifest's identity.
type Manifest struct {
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	// ServiceAccount is the pod template's service account ("" when the
	// kind has no pod template; "default" when it names none). The agent
	// refuses a change of it to anything but default, since a pod can act
	// as any account in its namespace.
	ServiceAccount string
	Object         map[string]any
}

// ParseManifest decodes and checks a manifest: an object of an allowed
// kind and apiVersion, in namespace (filled in when it names none), named
// name when name is not empty, with no field that hands out the node.
func ParseManifest(raw []byte, namespace, name string) (*Manifest, error) {
	if len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("the manifest is over %d KiB", MaxManifestBytes>>10)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, errors.New("the manifest must be one JSON object")
	}
	m, err := CheckManifest(obj, namespace, name)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// CheckManifest checks obj (see ParseManifest) and fills in its namespace.
func CheckManifest(obj map[string]any, namespace, name string) (*Manifest, error) {
	m := &Manifest{Object: obj}
	m.APIVersion, _ = obj["apiVersion"].(string)
	m.Kind, _ = obj["kind"].(string)
	want, ok := ApplyKinds[m.Kind]
	if !ok {
		return nil, fmt.Errorf("kind %q cannot be applied; the kinds are %s", m.Kind, strings.Join(applyKindNames(), ", "))
	}
	if m.APIVersion != want {
		return nil, fmt.Errorf("%s must be apiVersion %s", m.Kind, want)
	}
	for k := range obj {
		switch k {
		case "apiVersion", "kind", "metadata", "spec":
		case "data", "binaryData", "immutable":
			if m.Kind != "ConfigMap" {
				return nil, fmt.Errorf("%s has no field %q", m.Kind, k)
			}
		default:
			return nil, fmt.Errorf("the manifest may not set %q", k)
		}
	}
	md, _ := obj["metadata"].(map[string]any)
	if md == nil {
		return nil, errors.New("metadata.name is required")
	}
	for k := range md {
		switch k {
		case "name", "namespace", "labels", "annotations":
		default:
			return nil, fmt.Errorf("the manifest may not set metadata.%s", k)
		}
	}
	m.Name, _ = md["name"].(string)
	if m.Name == "" {
		return nil, errors.New("metadata.name is required")
	}
	if name != "" && m.Name != name {
		return nil, fmt.Errorf("the manifest names %q, not %q", m.Name, name)
	}
	ns, _ := md["namespace"].(string)
	switch {
	case ns == "" && namespace == "":
		return nil, errors.New("metadata.namespace is required")
	case ns == "":
		md["namespace"] = namespace
		ns = namespace
	case namespace != "" && ns != namespace:
		return nil, fmt.Errorf("the manifest is for namespace %q, not %q", ns, namespace)
	}
	m.Namespace = ns
	for _, f := range []string{"labels", "annotations"} {
		if v, ok := md[f]; ok {
			mm, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("metadata.%s must be a map of strings", f)
			}
			for _, x := range mm {
				if _, ok := x.(string); !ok {
					return nil, fmt.Errorf("metadata.%s must be a map of strings", f)
				}
			}
		}
	}
	spec, _ := obj["spec"].(map[string]any)
	if m.Kind == "Service" && spec != nil {
		if ips, _ := spec["externalIPs"].([]any); len(ips) > 0 {
			// Any service could intercept traffic to those IPs (CVE-2020-8554).
			return nil, errors.New("spec.externalIPs may not be set")
		}
	}
	if path, ps := podSpec(m.Kind, spec); ps != nil {
		if err := checkPodSpec(path, ps); err != nil {
			return nil, err
		}
		m.ServiceAccount = "default"
		if sa, _ := ps["serviceAccountName"].(string); sa != "" {
			m.ServiceAccount = sa
		} else if sa, _ := ps["serviceAccount"].(string); sa != "" {
			m.ServiceAccount = sa
		}
	}
	return m, nil
}

func applyKindNames() []string {
	out := make([]string, 0, len(ApplyKinds))
	for k := range ApplyKinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// podSpec is the pod template's spec of a workload manifest, and its path.
func podSpec(kind string, spec map[string]any) (string, map[string]any) {
	if spec == nil {
		return "", nil
	}
	get := func(m map[string]any, keys ...string) map[string]any {
		for _, k := range keys {
			if m == nil {
				return nil
			}
			m, _ = m[k].(map[string]any)
		}
		return m
	}
	switch kind {
	case "Deployment", "StatefulSet", "DaemonSet", "Job":
		return "spec.template.spec", get(spec, "template", "spec")
	case "CronJob":
		return "spec.jobTemplate.spec.template.spec", get(spec, "jobTemplate", "spec", "template", "spec")
	}
	return "", nil
}

// checkPodSpec refuses what lets a pod reach its node or the cluster
// beyond its namespace. Pod Security Admission, where the cluster uses
// it, applies on top.
func checkPodSpec(path string, ps map[string]any) error {
	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if b, _ := ps[f].(bool); b {
			return fmt.Errorf("%s.%s may not be set", path, f)
		}
	}
	if s, _ := ps["nodeName"].(string); s != "" {
		return fmt.Errorf("%s.nodeName may not be set; use a node selector", path)
	}
	if sc, _ := ps["securityContext"].(map[string]any); sc != nil {
		if s, _ := sc["sysctls"].([]any); len(s) > 0 {
			return fmt.Errorf("%s.securityContext.sysctls may not be set", path)
		}
	}
	vols, _ := ps["volumes"].([]any)
	for i, v := range vols {
		vm, _ := v.(map[string]any)
		if _, ok := vm["hostPath"]; ok {
			return fmt.Errorf("%s.volumes[%d] is a hostPath volume", path, i)
		}
	}
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		cs, _ := ps[list].([]any)
		for i, c := range cs {
			cm, _ := c.(map[string]any)
			at := fmt.Sprintf("%s.%s[%d]", path, list, i)
			ports, _ := cm["ports"].([]any)
			for _, p := range ports {
				pm, _ := p.(map[string]any)
				if hp, ok := pm["hostPort"]; ok && hp != float64(0) {
					return fmt.Errorf("%s sets a hostPort", at)
				}
			}
			sc, _ := cm["securityContext"].(map[string]any)
			if sc == nil {
				continue
			}
			if b, _ := sc["privileged"].(bool); b {
				return fmt.Errorf("%s is privileged", at)
			}
			if b, _ := sc["allowPrivilegeEscalation"].(bool); b {
				return fmt.Errorf("%s allows privilege escalation", at)
			}
			if pm, _ := sc["procMount"].(string); pm != "" && pm != "Default" {
				return fmt.Errorf("%s sets procMount %s", at, pm)
			}
			if caps, _ := sc["capabilities"].(map[string]any); caps != nil {
				if add, _ := caps["add"].([]any); len(add) > 0 {
					return fmt.Errorf("%s adds capabilities", at)
				}
			}
		}
	}
	return nil
}
