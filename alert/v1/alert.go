// Package v1 defines the bounded JSON wire contract for platform alerts.
//
// Alerts are operational signals, not an audit journal. They deliberately carry
// only allowlisted metadata and fixed-template summaries: no raw error text,
// request payloads, tokens, or key material may enter this API.
package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const SchemaVersion = 1

type Alert struct {
	// DedupKey makes AlertID stable across retries of the same condition. It is
	// not serialized; only the derived alert_id is on the wire.
	DedupKey string

	OccurredAt string
	Source     string
	Severity   string
	Code       string
	Summary    string

	Stream        string
	Sequence      uint64
	FirstSequence uint64
	LastSequence  uint64
	EventID       string
	AttemptID     string
	Caller        string
	Operation     string
	Phase         string
	Reason        string
}

// AlertID is deterministic for the same source, code, and dedup key so retries
// can use it as Nats-Msg-Id without producing duplicate alerts.
func (a Alert) AlertID() string {
	h := sha256.Sum256([]byte(a.Source + "\x00" + a.Code + "\x00" + a.DedupKey))
	return hex.EncodeToString(h[:])
}

// Subject is the NATS subject for this alert. Source and code are validated as
// single subject tokens by Marshal.
func (a Alert) Subject() string {
	return "alert." + a.Source + "." + a.Code
}

// Marshal validates bounded, allowlisted fields and emits the wire JSON.
func (a Alert) Marshal() ([]byte, error) {
	if !validToken(a.Source) || !validToken(a.Code) {
		return nil, fmt.Errorf("invalid alert source or code")
	}
	if !oneOf(a.Severity, "info", "warning", "error", "critical") {
		return nil, fmt.Errorf("invalid alert severity")
	}
	if len(a.Summary) == 0 || len(a.Summary) > 256 || !printable(a.Summary) {
		return nil, fmt.Errorf("invalid alert summary")
	}
	if a.DedupKey == "" || len(a.DedupKey) > 256 || !safeIdentifier(a.DedupKey) {
		return nil, fmt.Errorf("invalid alert dedup key")
	}
	occurredAt := a.OccurredAt
	if occurredAt == "" {
		occurredAt = time.Now().UTC().Format(time.RFC3339Nano)
	} else if _, err := time.Parse(time.RFC3339Nano, occurredAt); err != nil {
		return nil, fmt.Errorf("invalid alert timestamp")
	}
	for _, s := range []string{a.Stream, a.EventID, a.AttemptID, a.Caller, a.Operation, a.Phase, a.Reason} {
		if len(s) > 128 || !safeIdentifier(s) {
			return nil, fmt.Errorf("invalid alert identifier")
		}
	}

	var b strings.Builder
	b.Grow(700)
	b.WriteString(`{"schema_version":` + strconv.Itoa(SchemaVersion))
	add := func(k, v string) { b.WriteString(`,"` + k + `":` + strconv.Quote(v)) }
	add("alert_id", a.AlertID())
	add("occurred_at", occurredAt)
	add("source", a.Source)
	add("severity", a.Severity)
	add("code", a.Code)
	add("summary", a.Summary)
	add("stream", a.Stream)
	b.WriteString(`,"sequence":` + strconv.FormatUint(a.Sequence, 10))
	b.WriteString(`,"first_sequence":` + strconv.FormatUint(a.FirstSequence, 10))
	b.WriteString(`,"last_sequence":` + strconv.FormatUint(a.LastSequence, 10))
	add("event_id", a.EventID)
	add("attempt_id", a.AttemptID)
	add("caller", a.Caller)
	add("operation", a.Operation)
	add("phase", a.Phase)
	add("reason", a.Reason)
	b.WriteByte('}')
	return []byte(b.String()), nil
}

func oneOf(v string, choices ...string) bool {
	for _, choice := range choices {
		if v == choice {
			return true
		}
	}
	return false
}

func validToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i, c := range s {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			if i == 0 && (c == '-' || c == '_') {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func safeIdentifier(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/' || c == '@' || c == ':') {
			return false
		}
	}
	return true
}

func printable(s string) bool {
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
