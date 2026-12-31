// Package v1 defines the bounded JSON wire contract for the Keyhole audit journal.
// It deliberately has no protobuf generation dependency: Keyhole's TinyGo guest
// uses this package directly, and only explicitly enumerated fields are encoded.
package v1

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const SchemaVersion = 1

var attemptSequence uint64

type KeyholeEvent struct {
	AttemptID, Producer, Phase, Operation, Outcome, Reason         string
	AuthnMethod, Principal, TokenID, Caller, Org, Project, Subsystem, Kind string
	ResourceHash                                                   string // SHA-256 of the resource ID; never include payload or raw key name.
	ResourceVersion, WrappingKeyVersion, SealingKeyVersion         uint64
}

func NewAttemptID() (string, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	// Some TinyGo WASI guest instances replay their random source on each
	// invocation. Mix in producer time and a process-local sequence so distinct
	// attempts do not collapse into one Nats-Msg-Id during JetStream deduplication.
	// This is an event correlation ID, not an authentication secret.
	return attemptIDFromMaterial(entropy, time.Now().UnixNano(), atomic.AddUint64(&attemptSequence, 1)), nil
}

func attemptIDFromMaterial(entropy [16]byte, timestamp int64, sequence uint64) string {
	var material [32]byte
	copy(material[:16], entropy[:])
	binary.BigEndian.PutUint64(material[16:24], uint64(timestamp))
	binary.BigEndian.PutUint64(material[24:], sequence)
	digest := sha256.Sum256(material[:])
	return hex.EncodeToString(digest[:16])
}

func ValidAttemptID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func HashResource(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// EventID is stable for a retry of the same phase, regardless of transport
// uncertainty. A new attempt always gets a fresh ID.
func (e KeyholeEvent) EventID() string {
	h := sha256.Sum256([]byte(e.AttemptID + ":" + e.Producer + ":" + e.Phase))
	return hex.EncodeToString(h[:])
}

// Marshal validates bounded, allowlisted fields. No raw request, ciphertext,
// plaintext, token, client-supplied identity, or error text can enter this API.
func (e KeyholeEvent) Marshal() ([]byte, error) {
	if !ValidAttemptID(e.AttemptID) || !oneOf(e.Producer, "cqrs", "domain") ||
		!oneOf(e.Phase, "attempt", "denied", "failure", "release_committed", "wrap_committed", "reply_publish_ok", "reply_publish_failed") ||
		!oneOf(e.Operation, "wrap", "unwrap", "unknown") ||
		!oneOf(e.Outcome, "received", "denied", "failed", "committed") ||
		!oneOf(e.Reason, "none", "invalid_request", "authorization_denied", "key_unavailable", "crypto_failed", "audit_unavailable", "reply_transport") ||
		!oneOf(e.AuthnMethod, "zitadel_token", "legacy_unverified", "bootstrap_route", "nats_acl_route", "unknown") {
		return nil, fmt.Errorf("invalid keyhole audit enum or attempt ID")
	}
	fields := []string{e.Principal, e.TokenID, e.Caller, e.Org, e.Project, e.Subsystem, e.Kind, e.ResourceHash}
	for _, s := range fields {
		if len(s) > 128 || !safeIdentifier(s) {
			return nil, fmt.Errorf("invalid keyhole audit identifier")
		}
	}
	if e.AuthnMethod != "zitadel_token" && (e.Principal != "" || e.TokenID != "") {
		return nil, fmt.Errorf("unverified principal or token ID cannot be recorded")
	}
	if e.AuthnMethod != "nats_acl_route" && e.Caller != "" {
		return nil, fmt.Errorf("caller identity requires nats_acl_route authn")
	}
	if e.ResourceHash != "" && len(e.ResourceHash) != 64 {
		return nil, fmt.Errorf("invalid resource hash")
	}
	var b strings.Builder
	b.Grow(600)
	b.WriteString(`{"schema_version":` + strconv.Itoa(SchemaVersion))
	add := func(k, v string) { b.WriteString(`,"` + k + `":` + strconv.Quote(v)) }
	add("event_id", e.EventID())
	add("attempt_id", e.AttemptID)
	add("occurred_at", time.Now().UTC().Format(time.RFC3339Nano))
	add("producer", e.Producer)
	add("phase", e.Phase)
	add("operation", e.Operation)
	add("outcome", e.Outcome)
	add("reason", e.Reason)
	add("authn_method", e.AuthnMethod)
	add("principal", e.Principal)
	add("token_id", e.TokenID)
	add("caller", e.Caller)
	add("org", e.Org)
	add("project", e.Project)
	add("subsystem", e.Subsystem)
	add("kind", e.Kind)
	add("resource_id_sha256", e.ResourceHash)
	b.WriteString(`,"resource_version":` + strconv.FormatUint(e.ResourceVersion, 10))
	b.WriteString(`,"wrapping_key_version":` + strconv.FormatUint(e.WrappingKeyVersion, 10))
	b.WriteString(`,"sealing_key_version":` + strconv.FormatUint(e.SealingKeyVersion, 10))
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

func safeIdentifier(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/' || c == '@' || c == ':') {
			return false
		}
	}
	return true
}
