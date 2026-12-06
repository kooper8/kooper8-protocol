// The wire protocol shared by the agent and the control plane: the v2
// protobuf schema and its generated Go, the codec and v1 JSON shim,
// enrollment and ID rules, apply_manifest's rules, and the log redactor.
// Both sides require this module; it depends on protobuf only.
module github.com/oper8-live/oper8-protocol

go 1.24

require google.golang.org/protobuf v1.36.12
