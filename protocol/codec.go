package protocol

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

// Websocket subprotocols. The agent offers both, v2 first; the gateway
// picks the first of its own list that the agent offered. No subprotocol
// at all means v1 (agents built before v2 offer none).
const (
	SubprotocolV2 = "kubeagent.v2.proto"
	SubprotocolV1 = "kubeagent.v1.json"
)

// Subprotocols is the preference order, for both Dial and Accept.
var Subprotocols = []string{SubprotocolV2, SubprotocolV1}

// ErrUnknownType is returned for a well-formed v1 frame of a type this
// build does not know. Receivers skip such frames (forward compatibility),
// unlike malformed frames, which end the connection.
var ErrUnknownType = errors.New("unknown message type")

// Codec encodes and decodes frames for one negotiated protocol version.
// Both versions decode into the generated v2 types, so code above the
// codec never sees v1 JSON.
type Codec struct{ v2 bool }

var (
	V1 = Codec{}
	V2 = Codec{v2: true}
)

// CodecFor maps a negotiated subprotocol to its codec.
func CodecFor(subprotocol string) Codec {
	if subprotocol == SubprotocolV2 {
		return V2
	}
	return V1
}

// Binary reports whether frames are binary websocket messages (v2) or
// text (v1).
func (c Codec) Binary() bool { return c.v2 }

func (c Codec) String() string {
	if c.v2 {
		return "v2"
	}
	return "v1"
}

func (c Codec) MarshalAgent(f *pb.AgentFrame) ([]byte, error) {
	if c.v2 {
		return proto.Marshal(f)
	}
	return agentToV1(f)
}

func (c Codec) UnmarshalAgent(b []byte) (*pb.AgentFrame, error) {
	if c.v2 {
		f := &pb.AgentFrame{}
		if err := proto.Unmarshal(b, f); err != nil {
			return nil, err
		}
		if f.Msg == nil {
			return nil, ErrUnknownType // a oneof member from a newer agent
		}
		return f, nil
	}
	return agentFromV1(b)
}

func (c Codec) MarshalServer(f *pb.ServerFrame) ([]byte, error) {
	if c.v2 {
		return proto.Marshal(f)
	}
	cmd := f.GetCommand()
	if cmd == nil {
		return nil, fmt.Errorf("v1 cannot carry %T", f.Msg)
	}
	return Encode("command", SignedCommandToV1(cmd))
}

func (c Codec) UnmarshalServer(b []byte) (*pb.ServerFrame, error) {
	if c.v2 {
		f := &pb.ServerFrame{}
		if err := proto.Unmarshal(b, f); err != nil {
			return nil, err
		}
		if f.Msg == nil {
			return nil, ErrUnknownType
		}
		return f, nil
	}
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, err
	}
	if env.Type != "command" {
		return nil, ErrUnknownType
	}
	var sc SignedCommand
	if err := json.Unmarshal(env.Data, &sc); err != nil {
		return nil, err
	}
	cmd, err := SignedCommandFromV1(sc)
	if err != nil {
		return nil, err
	}
	return &pb.ServerFrame{Msg: &pb.ServerFrame_Command{Command: cmd}}, nil
}

// ---- frame constructors (agent side) ----

func HelloFrame(h *pb.Hello) *pb.AgentFrame {
	return &pb.AgentFrame{Msg: &pb.AgentFrame_Hello{Hello: h}}
}

func SnapshotFrame(phase pb.Snapshot_Phase, kinds []string) *pb.AgentFrame {
	return &pb.AgentFrame{Msg: &pb.AgentFrame_Snapshot{Snapshot: &pb.Snapshot{Phase: phase, Kinds: kinds}}}
}

func EventFrame(e *pb.Event) *pb.AgentFrame {
	return &pb.AgentFrame{Msg: &pb.AgentFrame_Event{Event: e}}
}

func MetricsFrame(m *pb.Metrics) *pb.AgentFrame {
	return &pb.AgentFrame{Msg: &pb.AgentFrame_Metrics{Metrics: m}}
}

func StatsFrame(dropped uint64) *pb.AgentFrame {
	return &pb.AgentFrame{Msg: &pb.AgentFrame_Stats{Stats: &pb.Stats{Dropped: dropped}}}
}

func CommandResultFrame(r CommandResult) *pb.AgentFrame {
	return &pb.AgentFrame{Msg: &pb.AgentFrame_CommandResult{CommandResult: &pb.CommandResult{
		Id: r.ID, Ok: r.OK, Error: r.Error, Output: r.Output,
	}}}
}

// ResourceFrame marshals a sanitized object once; the JSON is reused as is
// by the v1 encoding.
func ResourceFrame(kind string, action pb.ResourceAction, ref *pb.ObjectRef, obj any) (*pb.AgentFrame, error) {
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return &pb.AgentFrame{Msg: &pb.AgentFrame_Resource{Resource: &pb.Resource{
		Kind: kind, Action: action, Ref: ref, ObjectJson: raw,
	}}}, nil
}

// ---- v1 <-> v2 shim ----

// Event is the v1 JSON shape of a sanitized event, and what the admin API
// serves for both versions.
type Event struct {
	UID       string    `json:"uid"`
	Namespace string    `json:"namespace"`
	Type      string    `json:"type"`
	Reason    string    `json:"reason"`
	Message   string    `json:"message"`
	ObjKind   string    `json:"objKind"`
	ObjName   string    `json:"objName"`
	Count     int32     `json:"count"`
	LastSeen  time.Time `json:"lastSeen"`
}

func EventFromPB(e *pb.Event) Event {
	return Event{
		UID: e.GetUid(), Namespace: e.GetNamespace(), Type: e.GetType(), Reason: e.GetReason(),
		Message: e.GetMessage(), ObjKind: e.GetObjKind(), ObjName: e.GetObjName(), Count: e.GetCount(),
		LastSeen: tsTime(e.GetLastSeen()),
	}
}

func EventToPB(e Event) *pb.Event {
	return &pb.Event{
		Uid: e.UID, Namespace: e.Namespace, Type: e.Type, Reason: e.Reason, Message: e.Message,
		ObjKind: e.ObjKind, ObjName: e.ObjName, Count: e.Count, LastSeen: timeTS(e.LastSeen),
	}
}

func MetricsFromPB(m *pb.Metrics) Metrics {
	out := Metrics{CollectedAt: tsTime(m.GetCollectedAt()), Nodes: []UsageSample{}, Pods: []PodUsageSample{}}
	for _, n := range m.GetNodes() {
		out.Nodes = append(out.Nodes, UsageSample{Name: n.GetName(), CPUMilli: n.GetCpuMilli(), MemoryBytes: n.GetMemoryBytes()})
	}
	for _, p := range m.GetPods() {
		out.Pods = append(out.Pods, PodUsageSample{Namespace: p.GetNamespace(), Name: p.GetName(), CPUMilli: p.GetCpuMilli(), MemoryBytes: p.GetMemoryBytes()})
	}
	return out
}

func MetricsToPB(m Metrics) *pb.Metrics {
	out := &pb.Metrics{CollectedAt: timeTS(m.CollectedAt)}
	for _, n := range m.Nodes {
		out.Nodes = append(out.Nodes, &pb.NodeUsage{Name: n.Name, CpuMilli: n.CPUMilli, MemoryBytes: n.MemoryBytes})
	}
	for _, p := range m.Pods {
		out.Pods = append(out.Pods, &pb.PodUsage{Namespace: p.Namespace, Name: p.Name, CpuMilli: p.CPUMilli, MemoryBytes: p.MemoryBytes})
	}
	return out
}

func HelloFromPB(h *pb.Hello) Hello {
	return Hello{
		ClusterID: h.GetClusterId(), AgentVersion: h.GetAgentVersion(), WriteEnabled: h.GetWriteEnabled(),
		ImpersonateActors: h.GetImpersonateActors(), Actions: h.GetActions(), KubeVersion: h.GetKubeVersion(),
		Kinds: h.GetKinds(),
		Tiers: h.GetTiers(), Features: h.GetFeatures(),
		TrustedKeyIDs: h.GetTrustedKeyIds(),
	}
}

func HelloToPB(h Hello) *pb.Hello {
	return &pb.Hello{
		ClusterId: h.ClusterID, AgentVersion: h.AgentVersion, WriteEnabled: h.WriteEnabled,
		ImpersonateActors: h.ImpersonateActors, Actions: h.Actions, KubeVersion: h.KubeVersion,
		Kinds: h.Kinds,
		Tiers: h.Tiers, Features: h.Features,
		TrustedKeyIds: h.TrustedKeyIDs,
	}
}

func SignedCommandToV1(c *pb.SignedCommand) SignedCommand {
	return SignedCommand{
		Payload:   base64.StdEncoding.EncodeToString(c.GetPayload()),
		Signature: base64.StdEncoding.EncodeToString(c.GetSignature()),
		KeyID:     c.GetKeyId(),
	}
}

func SignedCommandFromV1(sc SignedCommand) (*pb.SignedCommand, error) {
	payload, err := base64.StdEncoding.DecodeString(sc.Payload)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(sc.Signature)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return &pb.SignedCommand{Payload: payload, Signature: sig, KeyId: sc.KeyID}, nil
}

type resourceV1 struct {
	Kind   string          `json:"kind"`
	Action string          `json:"action"`
	Object json.RawMessage `json:"object"`
}

func agentToV1(f *pb.AgentFrame) ([]byte, error) {
	switch m := f.Msg.(type) {
	case *pb.AgentFrame_Hello:
		return Encode("hello", HelloFromPB(m.Hello))
	case *pb.AgentFrame_Resource:
		r := m.Resource
		action := "upsert"
		if r.GetAction() == pb.ResourceAction_RESOURCE_ACTION_DELETE {
			action = "delete"
		}
		obj := json.RawMessage(r.GetObjectJson())
		if len(obj) == 0 {
			var err error
			if obj, err = json.Marshal(refV1(r.GetRef())); err != nil {
				return nil, err
			}
		}
		return Encode("resource", resourceV1{Kind: r.GetKind(), Action: action, Object: obj})
	case *pb.AgentFrame_Event:
		return Encode("event", EventFromPB(m.Event))
	case *pb.AgentFrame_Metrics:
		return Encode("metrics", MetricsFromPB(m.Metrics))
	case *pb.AgentFrame_CommandResult:
		r := m.CommandResult
		return Encode("command_result", CommandResult{ID: r.GetId(), OK: r.GetOk(), Error: r.GetError(), Output: r.GetOutput()})
	case *pb.AgentFrame_Stats:
		return Encode("stats", Stats{Dropped: m.Stats.GetDropped()})
	case *pb.AgentFrame_Snapshot:
		phase := "begin"
		if m.Snapshot.GetPhase() == pb.Snapshot_PHASE_END {
			phase = "end"
		}
		return Encode("snapshot", Snapshot{Phase: phase, Kinds: m.Snapshot.GetKinds()})
	default:
		return nil, fmt.Errorf("v1 cannot carry %T", f.Msg)
	}
}

type objectRefV1 struct {
	UID       string `json:"uid"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

func refV1(r *pb.ObjectRef) objectRefV1 {
	return objectRefV1{UID: r.GetUid(), Namespace: r.GetNamespace(), Name: r.GetName()}
}

func agentFromV1(b []byte) (*pb.AgentFrame, error) {
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, err
	}
	switch env.Type {
	case "hello":
		var h Hello
		if err := json.Unmarshal(env.Data, &h); err != nil {
			return nil, err
		}
		return HelloFrame(HelloToPB(h)), nil
	case "resource":
		var r resourceV1
		var ref objectRefV1
		if err := json.Unmarshal(env.Data, &r); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(r.Object, &ref); err != nil {
			return nil, err
		}
		action := pb.ResourceAction_RESOURCE_ACTION_UPSERT
		if r.Action == "delete" {
			action = pb.ResourceAction_RESOURCE_ACTION_DELETE
		}
		return &pb.AgentFrame{Msg: &pb.AgentFrame_Resource{Resource: &pb.Resource{
			Kind: r.Kind, Action: action,
			Ref:        &pb.ObjectRef{Uid: ref.UID, Namespace: ref.Namespace, Name: ref.Name},
			ObjectJson: r.Object,
		}}}, nil
	case "event":
		var e Event
		if err := json.Unmarshal(env.Data, &e); err != nil {
			return nil, err
		}
		return EventFrame(EventToPB(e)), nil
	case "metrics":
		var m Metrics
		if err := json.Unmarshal(env.Data, &m); err != nil {
			return nil, err
		}
		return MetricsFrame(MetricsToPB(m)), nil
	case "command_result":
		var r CommandResult
		if err := json.Unmarshal(env.Data, &r); err != nil {
			return nil, err
		}
		return CommandResultFrame(r), nil
	case "stats":
		var s Stats
		if err := json.Unmarshal(env.Data, &s); err != nil {
			return nil, err
		}
		return StatsFrame(s.Dropped), nil
	case "snapshot":
		var s Snapshot
		if err := json.Unmarshal(env.Data, &s); err != nil {
			return nil, err
		}
		switch s.Phase {
		case "begin":
			return SnapshotFrame(pb.Snapshot_PHASE_BEGIN, s.Kinds), nil
		case "end":
			return SnapshotFrame(pb.Snapshot_PHASE_END, s.Kinds), nil
		}
		return nil, fmt.Errorf("snapshot: unknown phase %q", s.Phase)
	default:
		return nil, ErrUnknownType
	}
}

func tsTime(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime().UTC()
}

func timeTS(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}
