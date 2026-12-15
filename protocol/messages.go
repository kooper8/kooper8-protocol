// Package protocol is the agent <-> control plane wire protocol.
//
// v2 (proto/kubeagent/v2/agent.proto, generated into kubeagentv2) is the
// current protocol. This file holds the v1 JSON messages, still spoken to
// agents that do not offer v2; codec.go converts between the two.
//
// Agent -> backend: hello, resource, event, metrics, command_result, stats, snapshot
// Backend -> agent: command (signed)
package protocol

import (
	"encoding/json"
	"time"
)

// Envelope is the outer frame of every message in both directions.
type Envelope struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

func Encode(msgType string, data any) ([]byte, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Type: msgType, Data: raw})
}

type Hello struct {
	ClusterID         string   `json:"clusterId"`
	AgentVersion      string   `json:"agentVersion"`
	WriteEnabled      bool     `json:"writeEnabled"`
	ImpersonateActors bool     `json:"impersonateActors"`
	Actions           []string `json:"actions"`
	KubeVersion       string   `json:"kubeVersion"`
	Kinds             []string `json:"kinds,omitempty"` // collected kinds; empty from early agents (Pod, Deployment, Node only)
	Tiers             []string `json:"tiers,omitempty"` // capability tiers; empty from agents before them
	// Features are optional command features the agent implements (see
	// FeatureDryRun, FeaturePrehash); empty from agents before them.
	Features []string `json:"features,omitempty"`
	// TrustedKeyIDs are the KeyIDs of the command signing keys the agent
	// trusts; empty from agents before them.
	TrustedKeyIDs []string `json:"trustedKeyIds,omitempty"`
}

// Resource is an upsert/delete of a sanitized object.
type Resource struct {
	Kind   string `json:"kind"`   // see ValidKind
	Action string `json:"action"` // upsert | delete
	Object any    `json:"object"`
}

type Metrics struct {
	CollectedAt time.Time        `json:"collectedAt"`
	Nodes       []UsageSample    `json:"nodes"`
	Pods        []PodUsageSample `json:"pods"`
}

type UsageSample struct {
	Name        string `json:"name"`
	CPUMilli    int64  `json:"cpuMilli"`
	MemoryBytes int64  `json:"memoryBytes"`
}

type PodUsageSample struct {
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	CPUMilli    int64  `json:"cpuMilli"`
	MemoryBytes int64  `json:"memoryBytes"`
}

// SignedCommand is what the backend sends. Payload is the exact byte string
// that was signed (base64 of JSON). Signing raw bytes avoids JSON
// canonicalization bugs between the TypeScript backend and the Go agent.
type SignedCommand struct {
	Payload   string `json:"payload"`   // base64(JSON(CommandPayload))
	Signature string `json:"signature"` // base64(Ed25519(payload bytes)), or Ed25519ph (FeaturePrehash)
	KeyID     string `json:"keyId,omitempty"`
}

type CommandPayload struct {
	ID        string            `json:"id"`
	ClusterID string            `json:"clusterId"`
	Action    string            `json:"action"`
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	Params    map[string]string `json:"params,omitempty"`
	Actor     *Actor            `json:"actor,omitempty"`
	IssuedAt  int64             `json:"issuedAt"`  // unix seconds
	ExpiresAt int64             `json:"expiresAt"` // unix seconds
	Nonce     string            `json:"nonce"`

	// Change Contract fields (FeatureDryRun). An agent without the feature
	// rejects a payload carrying them, since it decodes strictly.
	//
	// DryRun asks the API server to evaluate the change without persisting
	// it (dryRun=All): admission, defaulting and validation run, nothing is
	// written.
	DryRun bool `json:"dryRun,omitempty"`
	// ResourceVersion is a precondition: the change applies only to this
	// version of the target, so a plan approved against one state cannot
	// land on another. The API server enforces it atomically.
	ResourceVersion string `json:"resourceVersion,omitempty"`
	// Plan names the Change Contract ("id:hash") the command executes, for
	// the agent's own audit log.
	Plan string `json:"plan,omitempty"`

	// Manifest is apply_manifest's object, or helm_install's values, as
	// JSON. Only those actions take it.
	Manifest json.RawMessage `json:"manifest,omitempty"`
}

// Actor is the human who requested the command. Used for audit and,
// when enabled, for Kubernetes impersonation.
type Actor struct {
	User   string   `json:"user"`
	Groups []string `json:"groups,omitempty"`
}

type CommandResult struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

// FeatureDryRun: the agent takes DryRun, ResourceVersion and Plan on its
// write actions, and answers them with a MutationResult.
const FeatureDryRun = "dry-run"

// FeaturePrehash: the agent also accepts a command signed with Ed25519ph
// over the payload's SHA-512 (see VerifyPrehashed) instead of Ed25519 over
// the payload itself. A key service with a message limit, such as AWS KMS,
// needs it for long commands.
const FeaturePrehash = "ed25519ph-sha512"

// The write actions. Each targets one object of Kind.
const (
	ActionRestartDeployment = "restart_deployment"
	ActionScaleDeployment   = "scale_deployment"
	ActionDeletePod         = "delete_pod"
	ActionCordonNode        = "cordon_node"
	ActionUncordonNode      = "uncordon_node"
	ActionRolloutUndo       = "rollout_undo"
	ActionScaleStatefulSet  = "scale_statefulset"
	ActionSuspendCronJob    = "suspend_cronjob"
	// ActionDrainNode cordons a node and evicts its pods through the
	// Eviction API, so disruption budgets are honored. Its dry run is the
	// simulation: which pods it would evict, which it leaves, and which
	// budgets would hold it up (MutationResult.Drain).
	ActionDrainNode = "drain_node"
)

// Params of drain_node.
const (
	// DrainDeleteEmptyDir allows evicting pods with emptyDir volumes
	// (their data is lost), as kubectl's --delete-emptydir-data.
	DrainDeleteEmptyDir = "deleteEmptyDirData"
	// DrainExpectPods is a precondition the control plane adds when it
	// executes a drain plan: the digest of the pods the preflight said it
	// would evict. A different set fails the drain as stale.
	DrainExpectPods = "expectPods"
)

// ActionKinds maps each write action to the kind of its target.
var ActionKinds = map[string]string{
	ActionRestartDeployment: "Deployment",
	ActionScaleDeployment:   "Deployment",
	ActionRolloutUndo:       "Deployment",
	ActionScaleStatefulSet:  "StatefulSet",
	ActionSuspendCronJob:    "CronJob",
	ActionDeletePod:         "Pod",
	ActionCordonNode:        "Node",
	ActionUncordonNode:      "Node",
	ActionDrainNode:         "Node",
	ActionDebugPod:          "Pod",
	ActionEndDebug:          "Pod",
	ActionHelmInstall:       HelmReleaseKind,
	ActionHelmUninstall:     HelmReleaseKind,
	ActionHelmUpgrade:       HelmReleaseKind,
	ActionHelmRollback:      HelmReleaseKind,
}

// PreconditionFailed starts the error of a command whose target changed
// since its ResourceVersion was read.
const PreconditionFailed = "precondition failed"

// MutationResult is the output of a write action that carries a Change
// Contract field. Before and After are the target as the agent collects it
// (its sanitized summary, the same shape as Resource.object), so they can be
// compared with the ledger's. After is null when the change deletes the
// target.
type MutationResult struct {
	Kind    string          `json:"kind"`
	DryRun  bool            `json:"dryRun,omitempty"`
	Before  json.RawMessage `json:"before"`
	After   json.RawMessage `json:"after"`
	Message string          `json:"message"`
	// Drain is drain_node's simulation (dry run) or outcome.
	Drain *DrainReport `json:"drain,omitempty"`
	// Apply is apply_manifest's report.
	Apply *ApplyReport `json:"apply,omitempty"`
	// Debug is debug_pod's or end_debug's report.
	Debug *DebugReport `json:"debug,omitempty"`
	// Helm is helm_install's or helm_uninstall's report.
	Helm *HelmReport `json:"helm,omitempty"`
}

// DrainPod is one pod a drain considers.
type DrainPod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	OwnerKind string `json:"ownerKind,omitempty"`
	OwnerName string `json:"ownerName,omitempty"`
	// Reason: why it is skipped, or what holds up its eviction.
	Reason string `json:"reason,omitempty"`
}

// DrainPDB is a disruption budget over pods the drain evicts.
type DrainPDB struct {
	Namespace          string   `json:"namespace"`
	Name               string   `json:"name"`
	DisruptionsAllowed int32    `json:"disruptionsAllowed"`
	Pods               []string `json:"pods"` // namespace/name, on this node
	// Blocks: it allows no disruption now, so its pods cannot be evicted
	// until something else changes. Waits: it allows fewer disruptions
	// than it has pods here, so the drain evicts them one by one as
	// replacements become ready elsewhere.
	Blocks bool `json:"blocks,omitempty"`
	Waits  bool `json:"waits,omitempty"`
}

// DrainReport is what a drain would do (dry run) or did.
type DrainReport struct {
	Evict []DrainPod `json:"evict"`
	// Skip are pods a drain leaves: DaemonSet pods, static (mirror) pods,
	// finished pods, pods already terminating.
	Skip []DrainPod `json:"skip,omitempty"`
	PDBs []DrainPDB `json:"pdbs,omitempty"`
	// Digest identifies the Evict set (namespace, name and UID of each).
	Digest string `json:"digest"`
	// After execution: evicted, and still on the node when the agent
	// stopped retrying (with the reason, e.g. a budget).
	Evicted []DrainPod `json:"evicted,omitempty"`
	Pending []DrainPod `json:"pending,omitempty"`
}

// Snapshot marks the start and end of a full resend of state (see the
// Snapshot message in agent.proto).
type Snapshot struct {
	Phase string   `json:"phase"` // begin | end
	Kinds []string `json:"kinds,omitempty"`
}

// Stats lets the backend see if the agent is dropping data under load.
type Stats struct {
	Dropped uint64 `json:"dropped"`
}

// The read_logs action (read-logs tier): its params are container,
// tailLines, sinceSeconds and previous; its CommandResult.output is a
// LogResult as JSON.
const (
	ActionReadLogs     = "read_logs"
	MaxLogTailLines    = 5000
	MaxLogSinceSeconds = 7 * 24 * 3600
)

type LogResult struct {
	Container string `json:"container"`
	// Lines are the newest lines that fit the agent's output cap, each
	// prefixed with the API server's RFC 3339 timestamp.
	Lines []string `json:"lines"`
	// Redacted counts the values replaced by [REDACTED:rule] markers.
	Redacted int `json:"redacted"`
	// Truncated: older lines were left out to fit the cap, or a line was cut.
	Truncated bool `json:"truncated,omitempty"`
}
