package protocol

import (
	"strings"
	"testing"
)

func TestValidKind(t *testing.T) {
	for _, k := range []string{"Pod", "StatefulSet", "HorizontalPodAutoscaler", "Application.argoproj.io", "Certificate.cert-manager.io", "Foo.v1.example.com"} {
		if !ValidKind(k) {
			t.Errorf("ValidKind(%q) = false", k)
		}
	}
	for _, k := range []string{"", "pod", "Pod.", "Pod.Argoproj.io", "Pod/x", "Pod ", "../Pod", "Pod.-x", "P" + strings.Repeat("o", 63), "Pod." + strings.Repeat("a", 254)} {
		if ValidKind(k) {
			t.Errorf("ValidKind(%q) = true", k)
		}
	}
}
