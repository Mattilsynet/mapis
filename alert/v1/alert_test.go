package v1

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAlertContractIsBoundedAndDeterministic(t *testing.T) {
	a := Alert{
		DedupKey: "KEYHOLE_AUDIT:42",
		Source:   "keyhole-audit-archive",
		Severity: "error",
		Code:     "audit_event_quarantined",
		Summary:  "invalid keyhole audit event quarantined",
		Stream:   "KEYHOLE_AUDIT",
		Sequence: 42,
	}
	b, err := a.Marshal()
	if err != nil || !json.Valid(b) {
		t.Fatalf("invalid alert: %v", err)
	}
	if a.Subject() != "alert.keyhole-audit-archive.audit_event_quarantined" {
		t.Fatalf("unexpected subject: %q", a.Subject())
	}
	if a.AlertID() != a.AlertID() || len(a.AlertID()) != 64 {
		t.Fatalf("alert ID is not deterministic: %q", a.AlertID())
	}
	retry := a
	if retry.AlertID() != a.AlertID() {
		t.Fatal("retry changed alert ID")
	}
	retry.Code = "archive_write_failed"
	if retry.AlertID() == a.AlertID() {
		t.Fatal("different codes shared an alert ID")
	}
	if bytes.Contains(b, []byte("DedupKey")) || bytes.Contains(b, []byte("secret")) {
		t.Fatalf("unexpected field in alert wire: %s", b)
	}
}

func TestAlertContractRejectsUnsafeFields(t *testing.T) {
	base := Alert{DedupKey: "k", Source: "keyhole-cqrs", Severity: "warning", Code: "request_denied", Summary: "request denied"}
	for name, mutate := range map[string]func(*Alert){
		"source wildcard": func(a *Alert) { a.Source = "keyhole.*" },
		"code dot":        func(a *Alert) { a.Code = "request.denied" },
		"severity":        func(a *Alert) { a.Severity = "fatal" },
		"summary newline": func(a *Alert) { a.Summary = "denied\nAuthorization: Bearer leaked" },
		"summary long":    func(a *Alert) { a.Summary = strings.Repeat("x", 257) },
		"dedup key":       func(a *Alert) { a.DedupKey = "bad key" },
		"caller":          func(a *Alert) { a.Caller = "caller\nforged" },
		"timestamp":       func(a *Alert) { a.OccurredAt = "not-a-time" },
	} {
		t.Run(name, func(t *testing.T) {
			a := base
			mutate(&a)
			if _, err := a.Marshal(); err == nil {
				t.Fatal("unsafe alert was accepted")
			}
		})
	}
}
