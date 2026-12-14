package protocol

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

func frames(t *testing.T) []*pb.AgentFrame {
	t.Helper()
	res, err := ResourceFrame("Pod", pb.ResourceAction_RESOURCE_ACTION_UPSERT,
		&pb.ObjectRef{Uid: "u1", Namespace: "ns", Name: "p"},
		map[string]any{"uid": "u1", "namespace": "ns", "name": "p", "phase": "Running"})
	if err != nil {
		t.Fatal(err)
	}
	del, _ := ResourceFrame("Pod", pb.ResourceAction_RESOURCE_ACTION_DELETE,
		&pb.ObjectRef{Uid: "u1", Namespace: "ns", Name: "p"},
		map[string]any{"uid": "u1", "namespace": "ns", "name": "p"})
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	return []*pb.AgentFrame{
		HelloFrame(&pb.Hello{ClusterId: "c1", AgentVersion: "1.2.3", WriteEnabled: true, Actions: []string{"scale"}, KubeVersion: "v1.37.0", Kinds: []string{"Pod", "Application.argoproj.io"}, Tiers: []string{"read-meta", "read-logs", "write"}, Features: []string{"dry-run"}, TrustedKeyIds: []string{"0123456789abcdef"}}),
		res, del,
		EventFrame(EventToPB(Event{UID: "e1", Namespace: "ns", Type: "Warning", Reason: "BackOff", Message: "m", ObjKind: "Pod", ObjName: "p", Count: 3, LastSeen: at})),
		MetricsFrame(MetricsToPB(Metrics{CollectedAt: at, Nodes: []UsageSample{{Name: "n", CPUMilli: 5, MemoryBytes: 6}}, Pods: []PodUsageSample{{Namespace: "ns", Name: "p", CPUMilli: 1, MemoryBytes: 2}}})),
		CommandResultFrame(CommandResult{ID: "x", OK: false, Error: "denied"}),
		StatsFrame(7),
		SnapshotFrame(pb.Snapshot_PHASE_BEGIN, []string{"Pod", "Node"}),
		SnapshotFrame(pb.Snapshot_PHASE_END, []string{"Pod", "Node"}),
	}
}

func TestAgentFramesRoundTripBothCodecs(t *testing.T) {
	for _, c := range []Codec{V1, V2} {
		for _, f := range frames(t) {
			b, err := c.MarshalAgent(f)
			if err != nil {
				t.Fatalf("%s marshal %T: %v", c, f.Msg, err)
			}
			got, err := c.UnmarshalAgent(b)
			if err != nil {
				t.Fatalf("%s unmarshal %T: %v", c, f.Msg, err)
			}
			if !proto.Equal(normalize(f), normalize(got)) {
				t.Errorf("%s round trip %T:\n got %v\nwant %v", c, f.Msg, got, f)
			}
		}
	}
}

// normalize compacts embedded JSON, which v1 re-indents through
// json.RawMessage (it does not, but a future encoder might).
func normalize(f *pb.AgentFrame) *pb.AgentFrame {
	f = proto.Clone(f).(*pb.AgentFrame)
	if r := f.GetResource(); r != nil {
		var v any
		_ = json.Unmarshal(r.ObjectJson, &v)
		r.ObjectJson, _ = json.Marshal(v)
	}
	return f
}

// The v1 encoder must produce exactly what agents and gateways built before
// v2 send and expect.
func TestV1WireFormatUnchanged(t *testing.T) {
	cases := []struct {
		f    *pb.AgentFrame
		want string
	}{
		{frames(t)[0], `{"type":"hello","data":{"clusterId":"c1","agentVersion":"1.2.3","writeEnabled":true,"impersonateActors":false,"actions":["scale"],"kubeVersion":"v1.37.0","kinds":["Pod","Application.argoproj.io"],"tiers":["read-meta","read-logs","write"],"features":["dry-run"],"trustedKeyIds":["0123456789abcdef"]}}`},
		{frames(t)[1], `{"type":"resource","data":{"kind":"Pod","action":"upsert","object":{"name":"p","namespace":"ns","phase":"Running","uid":"u1"}}}`},
		{frames(t)[2], `{"type":"resource","data":{"kind":"Pod","action":"delete","object":{"name":"p","namespace":"ns","uid":"u1"}}}`},
		{frames(t)[3], `{"type":"event","data":{"uid":"e1","namespace":"ns","type":"Warning","reason":"BackOff","message":"m","objKind":"Pod","objName":"p","count":3,"lastSeen":"2026-12-02T10:00:00Z"}}`},
		{frames(t)[6], `{"type":"stats","data":{"dropped":7}}`},
	}
	for _, c := range cases {
		b, err := V1.MarshalAgent(c.f)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != c.want {
			t.Errorf("v1 %T:\n got %s\nwant %s", c.f.Msg, b, c.want)
		}
	}
}

func TestServerCommandBothCodecs(t *testing.T) {
	cmd := &pb.SignedCommand{Payload: []byte(`{"id":"1"}`), Signature: []byte{1, 2, 3}, KeyId: "k"}
	f := &pb.ServerFrame{Msg: &pb.ServerFrame_Command{Command: cmd}}
	for _, c := range []Codec{V1, V2} {
		b, err := c.MarshalServer(f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.UnmarshalServer(b)
		if err != nil || !proto.Equal(got, f) {
			t.Fatalf("%s: %v %v", c, got, err)
		}
	}
	b, _ := V1.MarshalServer(f)
	want := `{"type":"command","data":{"payload":"eyJpZCI6IjEifQ==","signature":"AQID","keyId":"k"}}`
	if string(b) != want {
		t.Errorf("v1 command:\n got %s\nwant %s", b, want)
	}
	// The verifier sees the same base64 as before, whichever encoding
	// carried the command.
	if v1 := SignedCommandToV1(cmd); v1.Payload != "eyJpZCI6IjEifQ==" || v1.Signature != "AQID" {
		t.Errorf("SignedCommandToV1 = %+v", v1)
	}
}

func TestUnknownAndMalformed(t *testing.T) {
	if _, err := V1.UnmarshalAgent([]byte(`{"type":"from_the_future","data":{}}`)); !errors.Is(err, ErrUnknownType) {
		t.Errorf("v1 unknown type: %v", err)
	}
	if _, err := V1.UnmarshalAgent([]byte(`{not json`)); err == nil || errors.Is(err, ErrUnknownType) {
		t.Errorf("v1 malformed: %v", err)
	}
	if _, err := V1.UnmarshalServer([]byte(`{"type":"command","data":{"payload":"!!","signature":"AQID"}}`)); err == nil {
		t.Error("v1 bad base64 accepted")
	}
	// A oneof member this build does not know (field 99) decodes to an
	// empty frame, which is skipped, not fatal.
	future := protowire.AppendTag(nil, 99, protowire.BytesType)
	future = protowire.AppendBytes(future, []byte{})
	if _, err := V2.UnmarshalAgent(future); !errors.Is(err, ErrUnknownType) {
		t.Errorf("v2 unknown oneof: %v", err)
	}
	if _, err := V2.UnmarshalServer(future); !errors.Is(err, ErrUnknownType) {
		t.Errorf("v2 unknown server oneof: %v", err)
	}
	if _, err := V2.UnmarshalAgent([]byte{0xff, 0xff, 0xff}); err == nil || errors.Is(err, ErrUnknownType) {
		t.Errorf("v2 malformed: %v", err)
	}
}

func TestCodecFor(t *testing.T) {
	if CodecFor(SubprotocolV2) != V2 || CodecFor(SubprotocolV1) != V1 || CodecFor("") != V1 {
		t.Fatal("CodecFor")
	}
}
