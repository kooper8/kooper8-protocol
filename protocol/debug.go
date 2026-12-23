package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Debug sessions: just-in-time access to one pod. debug_pod adds an
// ephemeral container (an allowlisted image, non-root, no capabilities,
// no volumes, its shell killed after the session) and a Role and
// RoleBinding that let one person attach to that pod only, until the
// session expires. The agent deletes expired grants itself; end_debug
// deletes one early. There is still no exec relay: the person attaches
// with their own kubectl, and Kubernetes checks the grant.
const (
	ActionDebugPod = "debug_pod"
	ActionEndDebug = "end_debug"
	TierDebug      = "debug"

	// Params. image, target and minutes are the proposer's; user and
	// session are set by the control plane.
	DebugImage   = "image"
	DebugTarget  = "target"
	DebugMinutes = "minutes"
	DebugUser    = "user"
	DebugSession = "session"

	MaxDebugMinutes     = 60
	DefaultDebugMinutes = 15

	// Labels and annotations on the grant (Role and RoleBinding).
	DebugSessionLabel   = "kooper8.dev/debug-session"
	DebugExpiresAnnot   = "kooper8.dev/expires-at"
	DebugUserAnnot      = "kooper8.dev/debug-user"
	DebugPodAnnot       = "kooper8.dev/debug-pod"
	DebugPlanAnnot      = "kooper8.dev/plan"
	DebugContainerAnnot = "kooper8.dev/debug-container"
)

// DebugReport is what debug_pod did, or would do.
type DebugReport struct {
	Session   string    `json:"session"`
	Container string    `json:"container"`
	Image     string    `json:"image"`
	Target    string    `json:"target,omitempty"`
	User      string    `json:"user"`
	Minutes   int       `json:"minutes"`
	ExpiresAt time.Time `json:"expiresAt"`
	// Attach is the command the person runs.
	Attach string `json:"attach"`
	// Ended: end_debug removed the grant (or found it gone).
	Ended bool `json:"ended,omitempty"`
}

var debugSessionRe = regexp.MustCompile(`^[a-z0-9]{6,20}$`)

// DebugName is the container, Role and RoleBinding name of a session.
func DebugName(session string) string { return "kooper8-debug-" + session }

// CheckDebugParams validates debug_pod's or end_debug's params.
func CheckDebugParams(action string, params map[string]string) error {
	if !debugSessionRe.MatchString(params[DebugSession]) {
		return errors.New("session must be 6-20 lowercase letters and digits")
	}
	if action == ActionEndDebug {
		for k := range params {
			if k != DebugSession {
				return errors.New("end_debug takes only session")
			}
		}
		return nil
	}
	for k := range params {
		switch k {
		case DebugImage, DebugTarget, DebugMinutes, DebugUser, DebugSession:
		default:
			return fmt.Errorf("debug_pod takes no param %q", k)
		}
	}
	if img := params[DebugImage]; img == "" || len(img) > 256 || strings.ContainsAny(img, " \t\n") {
		return errors.New("image is required")
	}
	if t := params[DebugTarget]; t != "" && !dnsLabelRe.MatchString(t) {
		return errors.New("target must be a container name")
	}
	if _, err := DebugMinutesOf(params); err != nil {
		return err
	}
	u := params[DebugUser]
	switch {
	case u == "":
		return errors.New("debug_pod has no user to grant access to")
	case strings.HasPrefix(u, "system:"):
		return fmt.Errorf("refusing to grant access to system user %q", u)
	case len(u) > 253 || strings.ContainsAny(u, " \t\n"):
		return errors.New("invalid user")
	}
	return nil
}

var dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// DebugMinutesOf is the session's length: minutes, or the default.
func DebugMinutesOf(params map[string]string) (int, error) {
	s := params[DebugMinutes]
	if s == "" {
		return DefaultDebugMinutes, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > MaxDebugMinutes {
		return 0, fmt.Errorf("minutes must be 1-%d", MaxDebugMinutes)
	}
	return n, nil
}
