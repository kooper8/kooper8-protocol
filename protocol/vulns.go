package protocol

import "time"

// ActionVulnReports reads the image scan results Trivy Operator keeps as
// VulnerabilityReports (aquasecurity.github.io/v1alpha1): per container
// image, its digest, the workload that runs it, and each finding. Read-only,
// in the read-meta tier, as the agent's own ServiceAccount (the chart grants
// list with collect.vulnerabilityReports=true).
//
// Params: minSeverity (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN; default LOW):
// findings below it are counted but not listed.
const ActionVulnReports = "vulnerability_reports"

// Why VulnReports are not available, in VulnReports.Code.
const (
	// VulnNoScanner: the cluster does not serve VulnerabilityReports
	// (Trivy Operator is not installed).
	VulnNoScanner = "no_scanner"
	// VulnForbidden: the agent's ServiceAccount may not list them (the
	// chart was installed without collect.vulnerabilityReports=true).
	VulnForbidden = "forbidden"
)

// Severities, most severe first, as scanners write them.
var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// VulnReports is vulnerability_reports' output.
type VulnReports struct {
	// Available: the cluster serves the API and the agent may list it.
	// Otherwise Reason says why (no scanner installed, no permission) and
	// Code says it for a program: VulnNoScanner or VulnForbidden.
	Available bool         `json:"available"`
	Reason    string       `json:"reason,omitempty"`
	Code      string       `json:"code,omitempty"`
	Reports   []VulnReport `json:"reports"`
	// Truncated: more reports, or more findings, than fit one answer;
	// counts stay complete for the reports that are listed.
	Truncated bool `json:"truncated,omitempty"`
}

// VulnReport is one container image's scan, as its report says.
type VulnReport struct {
	Namespace string `json:"namespace"`
	// The scanned workload, from the report's labels: often a ReplicaSet.
	OwnerKind  string    `json:"ownerKind,omitempty"`
	OwnerName  string    `json:"ownerName,omitempty"`
	Container  string    `json:"container,omitempty"`
	Registry   string    `json:"registry,omitempty"`
	Repository string    `json:"repository"`
	Tag        string    `json:"tag,omitempty"`
	Digest     string    `json:"digest,omitempty"` // sha256:...
	OS         string    `json:"os,omitempty"`
	Scanner    string    `json:"scanner,omitempty"`
	ScannedAt  time.Time `json:"scannedAt"`
	Counts     VulnCount `json:"counts"`
	// Vulnerabilities at or above minSeverity; Omitted counts those cut to
	// keep the answer small.
	Vulnerabilities []Vuln `json:"vulnerabilities"`
	Omitted         int    `json:"omitted,omitempty"`
}

type VulnCount struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Vuln is one finding: an advisory against a package in the image.
type Vuln struct {
	ID        string  `json:"id"` // CVE-..., GHSA-...
	Severity  string  `json:"severity"`
	Score     float64 `json:"score,omitempty"`
	Package   string  `json:"package"`
	Installed string  `json:"installed"`
	Fixed     string  `json:"fixed,omitempty"` // empty: no fixed version yet
	Title     string  `json:"title,omitempty"`
	Link      string  `json:"link,omitempty"` // https only
}
