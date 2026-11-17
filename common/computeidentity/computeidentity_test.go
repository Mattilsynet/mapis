package computeidentity

import (
	"strings"
	"testing"
)

func TestValidateOrgProjectName(t *testing.T) {
	valid := []string{"mapv2", "frontend", "a", "a1", "my-project", "x0"}
	for _, v := range valid {
		if err := ValidateOrg(v); err != nil {
			t.Errorf("ValidateOrg(%q) = %v, want nil", v, err)
		}
		if err := ValidateProject(v); err != nil {
			t.Errorf("ValidateProject(%q) = %v, want nil", v, err)
		}
	}
	invalid := []string{"", "MapV2", "frontend_1", "frontend.", "-frontend", "frontend-", "a b", "frontend/1"}
	for _, v := range invalid {
		if err := ValidateOrg(v); err == nil {
			t.Errorf("ValidateOrg(%q) = nil, want error", v)
		}
		if err := ValidateProject(v); err == nil {
			t.Errorf("ValidateProject(%q) = nil, want error", v)
		}
	}
	// "global" is the reserved legacy global org marker.
	if err := ValidateOrg("global"); err == nil {
		t.Error("ValidateOrg(\"global\") = nil, want error")
	}
	// "all" is the reserved legacy global project placeholder.
	if err := ValidateProject("all"); err == nil {
		t.Error("ValidateProject(\"all\") = nil, want error")
	}
}

func TestValidateName(t *testing.T) {
	valid := []string{"app", "web-api", "a", "1", "space-game-nats-creds", "x123"}
	for _, v := range valid {
		if err := ValidateName(v); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", v, err)
		}
	}
	invalid := []string{"", "App", "-app", "app-", "app_name", "app.name", "app/1", strings.Repeat("a", 64)}
	for _, v := range invalid {
		if err := ValidateName(v); err == nil {
			t.Errorf("ValidateName(%q) = nil, want error", v)
		}
	}
}

// TestSlugGrammarBoundaries pins the exact regexp-derived grammar semantics that
// the byte-scan validators must preserve (multi-hyphen allowed, trailing hyphen
// rejected, 63-char name boundary).
func TestSlugGrammarBoundaries(t *testing.T) {
	for _, v := range []string{"a--b", "a-1", "1-2", strings.Repeat("a", 63)} {
		if err := ValidateName(v); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range []string{"a--b", "a-1"} {
		if err := ValidateOrg(v); err != nil {
			t.Errorf("ValidateOrg(%q) = %v, want nil", v, err)
		}
		if err := ValidateProject(v); err != nil {
			t.Errorf("ValidateProject(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range []string{"a-", "1-", "-", "a--"} {
		if err := ValidateName(v); err == nil {
			t.Errorf("ValidateName(%q) = nil, want error", v)
		}
	}
	if err := ValidateName(strings.Repeat("a", 64)); err == nil {
		t.Error("ValidateName(64-char) = nil, want error")
	}
}

func TestResourceFQRN(t *testing.T) {
	got, err := ResourceFQRN("org-a", "project-one", "app")
	if err != nil {
		t.Fatalf("ResourceFQRN: %v", err)
	}
	if got != "compute/org-a/project-one/compute/app" {
		t.Fatalf("FQRN = %q", got)
	}
	if _, err := ResourceFQRN("Org-A", "project-one", "app"); err == nil {
		t.Fatal("expected error for non-canonical org")
	}
	if _, err := ResourceFQRN("org-a", "project-one", "App"); err == nil {
		t.Fatal("expected error for non-canonical name")
	}
}

func TestParseProjectAnchorFQRN(t *testing.T) {
	org, project, err := ParseProjectAnchorFQRN("project/org-a/all/project/project-one")
	if err != nil {
		t.Fatal(err)
	}
	if org != "org-a" || project != "project-one" {
		t.Fatalf("identity = %q/%q", org, project)
	}
	for _, value := range []string{
		"project/global/all/project/project-one",
		"project/org-a/all/project/all",
		"project/org-a/project-one",
		" project/org-a/all/project/project-one ",
	} {
		if _, _, err := ParseProjectAnchorFQRN(value); err == nil {
			t.Errorf("ParseProjectAnchorFQRN(%q) unexpectedly succeeded", value)
		}
	}
}

func TestProjectAnchorFQRN(t *testing.T) {
	got, err := ProjectAnchorFQRN("org-a", "project-one")
	if err != nil {
		t.Fatalf("ProjectAnchorFQRN: %v", err)
	}
	if got != "project/org-a/all/project/project-one" {
		t.Fatalf("anchor = %q", got)
	}
}

func TestParseResourceFQRN(t *testing.T) {
	org, project, name, err := ParseResourceFQRN("compute/org-a/project-one/compute/app")
	if err != nil {
		t.Fatalf("ParseResourceFQRN: %v", err)
	}
	if org != "org-a" || project != "project-one" || name != "app" {
		t.Fatalf("parsed %q/%q/%q", org, project, name)
	}
	for _, value := range []string{
		"compute/global/all/compute/app", // legacy global identity
		"compute/org-a/project-one/other/app",
		"other/org-a/project-one/compute/app",
		"compute/org-a/project-one/compute/App",
		"compute/org-a/project-one/compute/app/extra",
		" compute/org-a/project-one/compute/app ",
		"",
	} {
		if _, _, _, err := ParseResourceFQRN(value); err == nil {
			t.Errorf("ParseResourceFQRN(%q) unexpectedly succeeded", value)
		}
	}
}

func TestValidateConsistent(t *testing.T) {
	if err := ValidateConsistent("org-a", "project-one", "app", "compute/org-a/project-one/compute/app"); err != nil {
		t.Fatalf("expected consistent, got %v", err)
	}
	if err := ValidateConsistent("org-a", "project-one", "app", "compute/org-a/project-two/compute/app"); err == nil {
		t.Fatal("expected error for project mismatch")
	}
	if err := ValidateConsistent("org-a", "project-one", "app", "compute/org-b/project-one/compute/app"); err == nil {
		t.Fatal("expected error for org mismatch")
	}
	if err := ValidateConsistent("org-a", "project-one", "app", "compute/org-a/project-one/compute/other"); err == nil {
		t.Fatal("expected error for name mismatch")
	}
}

func TestResourceKey(t *testing.T) {
	got, err := ResourceKey("org-a", "project-one", "app")
	if err != nil {
		t.Fatalf("ResourceKey: %v", err)
	}
	if got != "compute.org-a.project-one.compute.app" {
		t.Fatalf("key = %q", got)
	}
}

func TestProjectIndexKey(t *testing.T) {
	got, err := ProjectIndexKey("org-a", "project-one")
	if err != nil {
		t.Fatalf("ProjectIndexKey: %v", err)
	}
	if got != "compute.org-a.project-one.index.compute" {
		t.Fatalf("index key = %q", got)
	}
}

func TestRuntimeCatalogKey(t *testing.T) {
	if got := RuntimeCatalogKey(); got != "compute.index.runtime" {
		t.Fatalf("runtime catalog key = %q", got)
	}
}

func TestIdempotencyKey(t *testing.T) {
	got, err := IdempotencyKey("org-a", "project-one", "create", "key-1")
	if err != nil {
		t.Fatalf("IdempotencyKey: %v", err)
	}
	if !strings.HasPrefix(got, "compute.org-a.project-one.idempotency.CREATE.") {
		t.Fatalf("idempotency key = %q", got)
	}
	if got2, _ := IdempotencyKey("org-a", "project-one", "create", "key-1"); got2 != got {
		t.Fatalf("idempotency key not deterministic: %q vs %q", got, got2)
	}
	if got3, _ := IdempotencyKey("org-a", "project-one", "create", "key-2"); got3 == got {
		t.Fatalf("different keys must produce different idempotency keys")
	}
	if got4, _ := IdempotencyKey("org-a", "project-two", "create", "key-1"); got4 == got {
		t.Fatalf("different projects must produce different idempotency keys")
	}
	if _, err := IdempotencyKey("org-a", "project-one", "AGGREGATE", "key-1"); err == nil {
		t.Fatal("expected error for unsupported operation")
	}
	if _, err := IdempotencyKey("org-a", "project-one", "create", "  "); err == nil {
		t.Fatal("expected error for blank idempotency key")
	}
}
