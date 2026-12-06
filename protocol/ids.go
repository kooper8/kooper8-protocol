package protocol

import "regexp"

// Cluster IDs become certificate CNs, URL path segments and Kubernetes label
// values, so they are restricted to DNS-1123 labels (lowercase, max 63).
var clusterIDRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func ValidClusterID(id string) bool { return clusterIDRe.MatchString(id) }

// A resource kind is a Kubernetes Kind (CamelCase, 63 characters at most),
// optionally qualified with its API group: Pod, StatefulSet,
// Application.argoproj.io. Kinds appear in URL paths and as map keys, so
// they are checked before anything stores them.
var kindRe = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,62}(\.[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)?$`)

func ValidKind(k string) bool { return kindRe.MatchString(k) }
