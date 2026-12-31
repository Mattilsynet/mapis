package v1

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestWireContractRejectsUntrustedAndUnboundedFields(t *testing.T) {
	id, err := NewAttemptID()
	if err != nil || !ValidAttemptID(id) {
		t.Fatalf("attempt ID unavailable: %v", err)
	}
	e := KeyholeEvent{AttemptID: id, Producer: "domain", Phase: "release_committed", Operation: "unwrap", Outcome: "committed", Reason: "none", AuthnMethod: "legacy_unverified", ResourceHash: HashResource("private/key-name")}
	b, err := e.Marshal()
	if err != nil || !json.Valid(b) {
		t.Fatalf("invalid audit event: %v", err)
	}
	if bytes.Contains(b, []byte("private/key-name")) || bytes.Contains(b, []byte("plaintext")) {
		t.Fatal("resource name or payload appeared in audit event")
	}
	retry := e
	if e.EventID() != retry.EventID() {
		t.Fatal("retry changed event ID")
	}
	retry.Phase = "failure"
	if e.EventID() == retry.EventID() {
		t.Fatal("different phases shared an event ID")
	}
	e.Principal = "forged"
	if _, err := e.Marshal(); err == nil {
		t.Fatal("unverified principal was accepted")
	}
	e.Principal = ""
	e.TokenID = "forged-token-id"
	if _, err := e.Marshal(); err == nil {
		t.Fatal("unverified token ID was accepted")
	}
	e.TokenID = ""
	e.Caller = "internal-trust-manager"
	if _, err := e.Marshal(); err == nil {
		t.Fatal("caller identity without nats_acl_route was accepted")
	}
	e.AuthnMethod = "nats_acl_route"
	if _, err := e.Marshal(); err != nil {
		t.Fatalf("nats_acl_route caller identity was rejected: %v", err)
	}
	e.Caller = "secret\nAuthorization: Bearer leaked"
	if _, err := e.Marshal(); err == nil {
		t.Fatal("unbounded caller identity was accepted")
	}
	e.Caller = ""
	e.Kind = "secret\nAuthorization: Bearer leaked"
	if _, err := e.Marshal(); err == nil {
		t.Fatal("unbounded metadata was accepted")
	}
	e.Kind = "zitadelpat"
	for _, phase := range []string{"reply_publish_ok", "reply_publish_failed"} {
		e.Phase = phase
		if _, err := e.Marshal(); err != nil {
			t.Fatalf("reply transport phase %q was rejected: %v", phase, err)
		}
	}
	e.Phase = "failure"
	e.Reason = "reply_transport"
	if _, err := e.Marshal(); err != nil {
		t.Fatalf("reply transport reason was rejected: %v", err)
	}
}

func TestAttemptIDDoesNotDependOnUniqueGuestRandomBytes(t *testing.T) {
	// Reinstantiated WASI guests may present the same random bytes. Time must
	// distinguish invocations, and a sequence must distinguish same-tick calls.
	var repeated [16]byte
	first := attemptIDFromMaterial(repeated, 123, 1)
	if !ValidAttemptID(first) {
		t.Fatalf("invalid attempt ID %q", first)
	}
	if first == attemptIDFromMaterial(repeated, 123, 2) {
		t.Fatal("same-tick attempts shared an ID")
	}
	if first == attemptIDFromMaterial(repeated, 124, 1) {
		t.Fatal("reinstantiated guest attempts shared an ID")
	}
	for i := 0; i < 64; i++ {
		id, err := NewAttemptID()
		if err != nil || !ValidAttemptID(id) {
			t.Fatalf("attempt %d: id=%q err=%v", i, id, err)
		}
	}
}
