# oper8 protocol

The wire protocol between the agent and the control plane, as its own Go module: `github.com/oper8-live/oper8-protocol`. Both sides require it; it depends on protobuf only.

| Path | What |
|---|---|
| `proto/kubeagent/v2/agent.proto` | The v2 schema (protobuf). The agent and gateway negotiate v2 or v1 JSON as a websocket subprotocol |
| `protocol/kubeagentv2` | Go generated from the schema. Committed; do not edit by hand |
| `protocol` | Message types, the v2/v1 codec and the v1 JSON shim, enrollment request and response types, ID rules, and the rules both sides apply to debug sessions, `apply_manifest`, upgrade readiness and vulnerability reports |
| `redact` | The log redactor: the agent runs it over pod logs before they leave the cluster, the control plane over investigation evidence before it reaches a model |
| `buf.yaml`, `buf.gen.yaml` | buf configuration: `STANDARD` lint, `WIRE` breaking-change rules, Go generation into this module |

## Using it

```bash
go get github.com/oper8-live/oper8-protocol@latest
```

[oper8-agent](https://github.com/oper8-live/oper8-agent), the agent that runs in your cluster, requires it, and so does the oper8 control plane. The agent reports the protocol versions it speaks when it connects; the control plane must accept a new message before any agent sends one, because agents in customers' clusters upgrade on their own schedule.

## Working on it

```bash
buf lint && buf format --diff --exit-code
buf generate                                  # needs protoc-gen-go v1.36.12
buf breaking --against '.git#branch=main'
go test ./...
```

CI (`.github/workflows/ci.yml`) runs all of these and fails if the generated code is stale. `buf breaking` uses the `WIRE` rules: field numbers and types must stay compatible, because agents already installed keep speaking the version they were built with. Add fields; never renumber or reuse one.

Releases are tags (`vX.Y.Z`): tag, then bump the version in the agent and the control plane.

## License

Apache-2.0; see [LICENSE](LICENSE).
