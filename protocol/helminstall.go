package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ActionHelmInstall installs a Helm chart as a new release (Namespace: the
// release's namespace, Name: the release name). The agent fetches the chart
// itself from the URL or OCI reference in Params, checks it against the
// digest the control plane pinned, and installs it with the Helm SDK as the
// requesting person (impersonation), so the cluster's RBAC decides what the
// chart may create. Its own capability tier (TierHelm), off unless the
// install turns it on.
//
// The values are the command's Manifest: one JSON object, at most
// MaxHelmValuesBytes. They are not params, so they never reach the audit
// log in clear.
//
// Its dry run renders the chart and dry-runs every object it creates, as
// the person, and answers with MutationResult.Helm. Executing it does not
// wait for the release's workloads; the control plane verifies those.
const ActionHelmInstall = "helm_install"

// ActionHelmUninstall uninstalls a release (Namespace, Name). Same tier.
const ActionHelmUninstall = "helm_uninstall"

// ActionHelmUpgrade upgrades an existing release (Namespace, Name) as the
// requesting person. Without chart source params it keeps the release's
// current chart (a change of values only, nothing fetched); with them,
// the agent fetches and checks that chart as helm_install does. The values
// are the command's Manifest. With reuseValues=true they are merged over
// the release's current values (Helm's --reset-then-reuse-values); with
// false they replace them (--reset-values). Same tier.
//
// Its dry run renders the upgrade and dry-runs each change as the person:
// a create for a new object, a patch for one that stays, a delete for one
// that goes. Executing it does not wait for the workloads.
const ActionHelmUpgrade = "helm_upgrade"

// ActionHelmRollback rolls a release (Namespace, Name) back to an earlier
// revision (param toRevision; without it, the one before the latest), as
// the requesting person: Helm re-applies that revision's chart, values
// and manifest as a new revision. Its dry run lists each object it
// creates, updates and deletes, dry-run as the person, as an upgrade's
// does. Same tier.
const ActionHelmRollback = "helm_rollback"

// TierHelm is the capability tier of the Helm write actions.
const TierHelm = "helm"

// HelmReleaseKind is the kind of a Helm action's target, as plans name it.
const HelmReleaseKind = "HelmRelease"

// Params of helm_install. The chart source params are set by the control
// plane from its own resolution of a repository, never by a person.
const (
	HelmSource       = "source"       // HelmSourceRepo | HelmSourceOCI
	HelmChart        = "chart"        // the chart's name (Chart.yaml name)
	HelmVersion      = "version"      // its exact version (Chart.yaml version)
	HelmChartURL     = "chartURL"     // source=repo: the https URL of the .tgz
	HelmChartRef     = "chartRef"     // source=oci: oci://host/path/name@sha256:<manifest digest>
	HelmChartDigest  = "chartDigest"  // sha256:<hex> of the .tgz (OCI: the chart layer's digest)
	HelmSkipCRDs     = "skipCRDs"     // "true": do not install the chart's crds/
	HelmDisableHooks = "disableHooks" // "true": do not run the chart's hooks
	HelmReuseValues  = "reuseValues"  // upgrade, "true": merge the values over the release's current ones
	HelmToRevision   = "toRevision"   // rollback: the revision to go back to

	// Preconditions the control plane adds when it executes a plan.
	HelmExpectAbsent   = "expectAbsent"   // install: no release of that name exists
	HelmExpectObjects  = "expectObjects"  // install: HelmReport.ObjectsDigest of the preflight
	HelmExpectRevision = "expectRevision" // uninstall, upgrade, rollback: the latest revision the preflight saw
	// HelmExpectObjects also applies to upgrade and rollback: the changes they make.
)

// What an upgrade does to each object (HelmPlannedObject.Change).
const (
	HelmChangeCreate = "create"
	HelmChangeUpdate = "update"
	HelmChangeDelete = "delete"
)

const (
	HelmSourceRepo = "repo"
	HelmSourceOCI  = "oci"
)

// Bounds.
const (
	// MaxHelmValuesBytes bounds the values (JSON); the agent's inbound
	// frame limit bounds the whole command.
	MaxHelmValuesBytes = 32 << 10
	MaxHelmChartBytes  = 10 << 20
	MaxHelmObjects     = 500
	MaxHelmNotesBytes  = 8 << 10
	// MaxReleaseName is Helm's own limit.
	MaxReleaseName = 53
)

// HelmReport is helm_install's and helm_uninstall's answer beyond the
// before and after summaries.
type HelmReport struct {
	Release     string `json:"release"`
	Namespace   string `json:"namespace"`
	Chart       string `json:"chart,omitempty"`
	Version     string `json:"version,omitempty"`
	AppVersion  string `json:"appVersion,omitempty"`
	ChartDigest string `json:"chartDigest,omitempty"`
	// Objects the release creates (install) or deletes (uninstall), hooks
	// included.
	Objects []HelmPlannedObject `json:"objects"`
	// CRDs the chart installs from its crds/ directory (their names).
	CRDs []string `json:"crds,omitempty"`
	// ObjectsDigest identifies Objects (apiVersion, kind, namespace, name
	// and hook of each), so an execution renders what was approved.
	ObjectsDigest string `json:"objectsDigest,omitempty"`
	// Notes is the chart's NOTES.txt as rendered, redacted and truncated.
	Notes string `json:"notes,omitempty"`
	// Kept: objects an uninstall leaves (helm.sh/resource-policy: keep).
	Kept []HelmObject `json:"kept,omitempty"`
	// Revision and Status of the release, after an execution (install,
	// upgrade) or as found (uninstall; upgrade's dry run: the revision it
	// would make).
	Revision int    `json:"revision,omitempty"`
	Status   string `json:"status,omitempty"`
	// Upgrade and rollback: the release as it is, before them.
	PreviousRevision int    `json:"previousRevision,omitempty"`
	PreviousChart    string `json:"previousChart,omitempty"`
	PreviousVersion  string `json:"previousVersion,omitempty"`
	// RollbackTo: rollback, the revision it goes back to.
	RollbackTo int `json:"rollbackTo,omitempty"`
	// ValuesChanged: upgrade and rollback, the paths of the user-supplied values that
	// change (dotted, e.g. image.tag). Only the paths: values may be secret.
	ValuesChanged []string `json:"valuesChanged,omitempty"`
	// Truncated: Objects was cut at MaxHelmObjects.
	Truncated bool `json:"truncated,omitempty"`
}

// HelmPlannedObject is one object of a release.
type HelmPlannedObject struct {
	HelmObject
	APIVersion string `json:"apiVersion"`
	// Hook is the object's hook events (e.g. "pre-install"); empty for a
	// regular object.
	Hook          string `json:"hook,omitempty"`
	ClusterScoped bool   `json:"clusterScoped,omitempty"`
	// Change: upgrade and rollback, what happens to it (HelmChangeCreate, …).
	Change string `json:"change,omitempty"`
	// Verified: a server-side dry run of its change passed, as the person.
	Verified bool `json:"verified,omitempty"`
	// Exists: an object of that name exists already (the install would
	// fail on it).
	Exists bool `json:"exists,omitempty"`
	// Error: why it could not be verified (RBAC, admission, or a kind
	// the chart's own CRDs define).
	Error string `json:"error,omitempty"`
}

var (
	helmDigestRe  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	helmNameRe    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	helmChartRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	helmVersionRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// CheckHelmParams checks a Helm action's target and params. An install
// needs its chart source; an upgrade may name one. userOnly refuses the preconditions the control
// plane adds when it executes a plan.
func CheckHelmParams(action, namespace, name string, params map[string]string, userOnly bool) error {
	if namespace == "" {
		return errors.New("namespace is required")
	}
	if err := CheckReleaseName(name); err != nil {
		return err
	}
	switch action {
	case ActionHelmUninstall:
		for k, v := range params {
			if k != HelmExpectRevision || userOnly {
				return fmt.Errorf("%s takes no params", action)
			}
			if n, err := strconv.Atoi(v); err != nil || n < 1 {
				return errors.New("expectRevision must be a positive integer")
			}
		}
		return nil
	case ActionHelmUpgrade:
		return checkUpgradeParams(params, userOnly)
	case ActionHelmRollback:
		return checkRollbackParams(params, userOnly)
	case ActionHelmInstall:
	default:
		return fmt.Errorf("unknown helm action %q", action)
	}
	for k, v := range params {
		switch k {
		case HelmSource, HelmChart, HelmVersion, HelmChartURL, HelmChartRef, HelmChartDigest:
		case HelmSkipCRDs, HelmDisableHooks, HelmExpectAbsent:
			if v != "true" && v != "false" {
				return fmt.Errorf("%s must be true or false", k)
			}
			if k == HelmExpectAbsent && userOnly {
				return fmt.Errorf("%s is set by kooper8", k)
			}
		case HelmExpectObjects:
			if userOnly {
				return fmt.Errorf("%s is set by kooper8", k)
			}
			if !helmDigestRe.MatchString(v) {
				return errors.New("expectObjects must be sha256:<hex>")
			}
		default:
			return fmt.Errorf("helm_install takes no param %q", k)
		}
	}
	return checkHelmSource(params)
}

func checkUpgradeParams(params map[string]string, userOnly bool) error {
	source := false
	for k, v := range params {
		switch k {
		case HelmSource, HelmChart, HelmVersion, HelmChartURL, HelmChartRef, HelmChartDigest:
			source = true
		case HelmDisableHooks, HelmReuseValues:
			if v != "true" && v != "false" {
				return fmt.Errorf("%s must be true or false", k)
			}
		case HelmExpectRevision:
			if userOnly {
				return fmt.Errorf("%s is set by kooper8", k)
			}
			if n, err := strconv.Atoi(v); err != nil || n < 1 {
				return errors.New("expectRevision must be a positive integer")
			}
		case HelmExpectObjects:
			if userOnly {
				return fmt.Errorf("%s is set by kooper8", k)
			}
			if !helmDigestRe.MatchString(v) {
				return errors.New("expectObjects must be sha256:<hex>")
			}
		default:
			return fmt.Errorf("helm_upgrade takes no param %q", k)
		}
	}
	if source {
		return checkHelmSource(params)
	}
	return nil
}

func checkRollbackParams(params map[string]string, userOnly bool) error {
	for k, v := range params {
		switch k {
		case HelmToRevision:
			if n, err := strconv.Atoi(v); err != nil || n < 1 {
				return errors.New("toRevision must be a positive integer")
			}
		case HelmDisableHooks:
			if v != "true" && v != "false" {
				return fmt.Errorf("%s must be true or false", k)
			}
		case HelmExpectRevision, HelmExpectObjects:
			if userOnly {
				return fmt.Errorf("%s is set by kooper8", k)
			}
			if k == HelmExpectRevision {
				if n, err := strconv.Atoi(v); err != nil || n < 1 {
					return errors.New("expectRevision must be a positive integer")
				}
			} else if !helmDigestRe.MatchString(v) {
				return errors.New("expectObjects must be sha256:<hex>")
			}
		default:
			return fmt.Errorf("helm_rollback takes no param %q", k)
		}
	}
	return nil
}

// CheckReleaseName checks a Helm release name.
func CheckReleaseName(name string) error {
	switch {
	case name == "":
		return errors.New("the release name is required")
	case len(name) > MaxReleaseName:
		return fmt.Errorf("a release name is at most %d characters", MaxReleaseName)
	case !helmNameRe.MatchString(name):
		return errors.New("a release name is lowercase letters, digits and '-', starting and ending with a letter or digit")
	}
	return nil
}

func checkHelmSource(params map[string]string) error {
	if !helmChartRe.MatchString(params[HelmChart]) {
		return errors.New("chart must be a chart name")
	}
	if !helmVersionRe.MatchString(params[HelmVersion]) {
		return errors.New("version must be an exact semantic version")
	}
	if !helmDigestRe.MatchString(params[HelmChartDigest]) {
		return errors.New("chartDigest must be sha256:<hex>")
	}
	switch params[HelmSource] {
	case HelmSourceRepo:
		if params[HelmChartRef] != "" {
			return errors.New("a repo chart has no chartRef")
		}
		u, err := url.Parse(params[HelmChartURL])
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("chartURL must be an https URL without credentials")
		}
	case HelmSourceOCI:
		if params[HelmChartURL] != "" {
			return errors.New("an OCI chart has no chartURL")
		}
		if _, _, err := SplitOCIRef(params[HelmChartRef]); err != nil {
			return err
		}
	default:
		return errors.New("source must be repo or oci")
	}
	return nil
}

// SplitOCIRef splits oci://host/path/name@sha256:<hex> into the repository
// (host/path/name) and the manifest digest.
func SplitOCIRef(ref string) (repo, digest string, err error) {
	rest, ok := strings.CutPrefix(ref, "oci://")
	if !ok {
		return "", "", errors.New("chartRef must start with oci://")
	}
	repo, digest, ok = strings.Cut(rest, "@")
	if !ok || !helmDigestRe.MatchString(digest) {
		return "", "", errors.New("chartRef must be pinned by digest: oci://host/path@sha256:<hex>")
	}
	host, path, _ := strings.Cut(repo, "/")
	if host == "" || path == "" || strings.ContainsAny(repo, " \t\n?#") || strings.Contains(path, "..") {
		return "", "", errors.New("chartRef must be oci://host/path")
	}
	return repo, digest, nil
}

// ParseHelmValues decodes and bounds helm_install's and helm_upgrade's values: one JSON
// object (empty means none).
func ParseHelmValues(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	if len(raw) > MaxHelmValuesBytes {
		return nil, fmt.Errorf("the values are over %d KiB", MaxHelmValuesBytes>>10)
	}
	var v map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil || v == nil {
		return nil, errors.New("the values must be one JSON object")
	}
	if dec.More() {
		return nil, errors.New("the values must be one JSON object")
	}
	return v, nil
}
