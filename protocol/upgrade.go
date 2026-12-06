package protocol

// ActionAPIUsage reads which API versions the cluster serves and which
// deprecated ones clients have requested (the API server's
// apiserver_requested_deprecated_apis metric). Read-only, in the
// read-meta tier; it runs as the agent's own ServiceAccount.
const ActionAPIUsage = "api_usage"

// APIUsage is api_usage's output.
type APIUsage struct {
	// Served lists group/version (core: "v1") the API server serves.
	Served []string `json:"served"`
	// Deprecated: deprecated APIs requested since the API server started
	// (this API server: with several, each counts its own requests).
	Deprecated []DeprecatedAPI `json:"deprecated"`
	// MetricsError says why Deprecated is unknown (no access to /metrics).
	MetricsError string `json:"metricsError,omitempty"`
}

type DeprecatedAPI struct {
	Group          string `json:"group"`
	Version        string `json:"version"`
	Resource       string `json:"resource"`
	Subresource    string `json:"subresource,omitempty"`
	RemovedRelease string `json:"removedRelease,omitempty"` // e.g. "1.32"; empty: no removal planned
}
