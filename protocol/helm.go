package protocol

import "time"

// ActionHelmHistory reads the revisions Helm keeps for one release
// (Namespace: the release's namespace, Name: its name) and says what
// changed between them: chart and app version, the keys of the values
// set, and each rendered object added, removed or changed, with a diff.
// Read-only, in the read-meta tier, as the agent's own ServiceAccount; the
// agent refuses it unless installed with collect.helmHistory=true, as it
// reads the release Secrets' data.
//
// What leaves the cluster: values are reduced to their key paths, and a
// ConfigMap's or Secret's data to its keys (whether each was added,
// removed or changed), never a value. Everything else is the rendered
// manifest, run through the agent's redactor.
//
// Params: revision (optional): instead of the changes, the files of that
// revision and of the kept revision before it, as HelmRevisionFiles, for
// reading and diffing whole files. Same rules: values-prod.yaml with every
// value replaced, ConfigMap and Secret values replaced, the rest redacted.
const ActionHelmHistory = "helm_history"

// HelmHiddenValue replaces every value that must not leave the cluster.
const HelmHiddenValue = "(hidden)"

// Object and value change kinds.
const (
	HelmAdded   = "added"
	HelmRemoved = "removed"
	HelmChanged = "changed"
)

// HelmHistory is helm_history's output.
type HelmHistory struct {
	Namespace string `json:"namespace"`
	Release   string `json:"release"`
	// Revisions Helm still keeps (--history-max, 10 by default), oldest
	// first: "since the first release" is since the first of these.
	Revisions []HelmRevisionChanges `json:"revisions"`
	// Overall: the oldest kept revision against the newest; nil with
	// fewer than two.
	Overall *HelmChanges `json:"overall,omitempty"`
	// Undecodable: revisions whose Secret could not be read as a release.
	Undecodable []int `json:"undecodable,omitempty"`
	// Truncated: diffs were dropped to keep the answer small (per
	// revision first, then overall); the lists of changes are complete.
	Truncated bool `json:"truncated,omitempty"`
}

// HelmRevisionChanges is one revision and what changed in it.
type HelmRevisionChanges struct {
	Revision     int        `json:"revision"`
	Status       string     `json:"status"`
	Description  string     `json:"description,omitempty"`
	UpdatedAt    *time.Time `json:"updatedAt,omitempty"`
	Chart        string     `json:"chart,omitempty"`
	ChartVersion string     `json:"chartVersion,omitempty"`
	AppVersion   string     `json:"appVersion,omitempty"`
	// Changes since the previous kept revision; nil for the oldest.
	Changes *HelmChanges `json:"changes,omitempty"`
	// Objects the oldest kept revision rendered (only on it).
	Objects []HelmObject `json:"objects,omitempty"`
}

// HelmChanges is what changed from revision From to revision To.
type HelmChanges struct {
	From    int                `json:"from"`
	To      int                `json:"to"`
	Values  []HelmValueChange  `json:"values"`
	Objects []HelmObjectChange `json:"objects"`
}

// HelmValueChange: one key path of the values set (e.g. image.tag,
// ingress.hosts[0].host) added, removed or changed. Never the value.
type HelmValueChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
}

type HelmObject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// HelmObjectChange is one rendered object added, removed or changed.
type HelmObjectChange struct {
	HelmObject
	Change string `json:"change"`
	// Diff: unified diff of the object as YAML (a ConfigMap's or
	// Secret's values replaced by a placeholder). Empty when truncated.
	Diff string `json:"diff,omitempty"`
	// HiddenKeys: data keys of a ConfigMap or Secret whose value changed;
	// the diff cannot show it.
	HiddenKeys []string `json:"hiddenKeys,omitempty"`
}

// HelmRevisionFiles is helm_history's output with the revision param.
type HelmRevisionFiles struct {
	Namespace string     `json:"namespace"`
	Release   string     `json:"release"`
	Revision  int        `json:"revision"`
	Files     []HelmFile `json:"files"`
	// Previous: the kept revision before Revision (0: none), and its files.
	Previous      int        `json:"previous,omitempty"`
	PreviousFiles []HelmFile `json:"previousFiles,omitempty"`
}

// HelmFile is one file of a revision: values-prod.yaml, a template's rendered
// objects under its "# Source:" path (e.g. web/templates/deployment.yaml),
// or a hook. Objects are re-serialized as YAML with keys sorted.
type HelmFile struct {
	Path    string       `json:"path"`
	Hook    bool         `json:"hook,omitempty"`
	Objects []HelmObject `json:"objects,omitempty"`
	Content string       `json:"content"`
	// Omitted: the file was too large to send; Content is empty.
	Omitted bool `json:"omitted,omitempty"`
}
