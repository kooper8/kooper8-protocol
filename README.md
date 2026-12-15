# oper8 protocol

[![CI](https://github.com/oper8-live/oper8-protocol/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oper8-live/oper8-protocol/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-oper8.live-0a7d5a)](https://oper8.live/docs)

The wire protocol between the [oper8 agent](https://github.com/oper8-live/oper8-agent) and the [oper8](https://oper8.live) control plane, as a Go module. Both sides import it.

**[See how the agent connects →](https://oper8.live/docs)**

```bash
go get github.com/oper8-live/oper8-protocol@latest
```

| Path | What |
|---|---|
| [`proto/kubeagent/v2`](proto/kubeagent/v2/agent.proto) | The protobuf schema |
| `protocol/kubeagentv2` | Go generated from it. Do not edit by hand |
| `protocol` | Message types, the v2 and v1 JSON codecs, enrollment types, and validation rules both sides apply |
| `redact` | The log redactor: run by the agent before logs leave the cluster, and by the control plane before evidence reaches a model |

## Develop

```bash
buf lint && buf format --diff --exit-code
buf generate                                  # needs protoc-gen-go v1.36.12
buf breaking --against '.git#branch=main'
go test ./...
```

**Keep changes backward compatible.** Installed agents keep speaking the version they were built with, so add fields and never renumber or reuse one. The control plane must accept a new message before any agent sends it.

To release, push a tag `vX.Y.Z`, then bump the version in the agent and the control plane.

## License

[Apache-2.0](LICENSE)
