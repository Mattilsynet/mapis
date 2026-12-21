package fqrn

import "testing"

func TestAssignmentApplies(t *testing.T) {
	target, _ := Parse("secret/acme/frontend/secret/db")
	tests := []struct {
		assignment string
		want       bool
	}{
		{"secret/acme/frontend/secret/db", true},
		{"project/acme/all/project/frontend", true},
		{"organization/global/all/organization/acme", true},
		{"project/acme/all/project/backend", false},
		{"organization/global/all/organization/other", false},
		{"secret/acme/frontend/secret/other", false},
	}
	for _, tt := range tests {
		assignment, err := Parse(tt.assignment)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.assignment, err)
		}
		if got := AssignmentApplies(assignment, target); got != tt.want {
			t.Errorf("AssignmentApplies(%q) = %v, want %v", tt.assignment, got, tt.want)
		}
	}
}

func TestParseRejectsAliasesAndMalformedResources(t *testing.T) {
	for _, value := range []string{
		"orgs/acme",
		"secret.acme.frontend.secret.db",
		"secret/acme//secret/db",
		"secret/acme/frontend/secret/../db",
		" project/acme/all/project/frontend",
	} {
		if _, err := Parse(value); err == nil {
			t.Errorf("Parse(%q) unexpectedly succeeded", value)
		}
	}
}

func TestParseAcceptsProjectServiceActivationResource(t *testing.T) {
	value := "project/acme/frontend/projectserviceactivation/dns"
	resource, err := Parse(value)
	if err != nil {
		t.Fatalf("Parse(%q): %v", value, err)
	}
	if resource.Service != "project" || resource.Org != "acme" || resource.Project != "frontend" || resource.Type != "projectserviceactivation" || resource.ID != "dns" {
		t.Fatalf("resource = %+v", resource)
	}
	if resource.Canonical() != value {
		t.Fatalf("Canonical() = %q, want %q", resource.Canonical(), value)
	}
}

func TestParseAcceptsDNSHostnameIDs(t *testing.T) {
	for _, value := range []string{
		"dns/acme/frontend/zone/example.com",
		"dns/acme/frontend/recordset/example.com--www--a",
	} {
		resource, err := Parse(value)
		if err != nil {
			t.Fatalf("Parse(%q): %v", value, err)
		}
		if resource.Canonical() != value {
			t.Fatalf("Canonical() = %q, want %q", resource.Canonical(), value)
		}
	}
}

func TestAllowedResourceSet(t *testing.T) {
	allowed, present := AllowedResourceSet([]string{
		"compute/acme/frontend/compute/web\nsecret/acme/frontend/secret/db,invalid",
	})
	if !present {
		t.Fatal("expected present allow list")
	}
	if !Allowed(allowed, "compute/acme/frontend/compute/web") {
		t.Fatal("expected compute resource to be allowed")
	}
	if !Allowed(allowed, "secret/acme/frontend/secret/db") {
		t.Fatal("expected secret resource to be allowed")
	}
	if Allowed(allowed, "compute/acme/frontend/compute/other") {
		t.Fatal("unexpected resource allowed")
	}

	allowed, present = AllowedResourceSet([]string{"  \n "})
	if !present || len(allowed) != 0 {
		t.Fatalf("expected present empty set, got present=%v allowed=%v", present, allowed)
	}

	_, present = AllowedResourceSet(nil)
	if present {
		t.Fatal("expected absent allow list")
	}
}

func TestScopeOrg(t *testing.T) {
	tests := []struct {
		resource string
		want     string
		wantErr  bool
	}{
		{resource: "compute/acme/frontend/compute/web-api", want: "acme"},
		{resource: "secret/acme/frontend/secret/db", want: "acme"},
		{resource: "dns/acme/frontend/zone/example.com", want: "acme"},
		{resource: "iam/acme/all/role/iam-admin", want: "acme"},
		{resource: "project/acme/all/project/frontend", want: "acme"},
		{resource: "organization/global/all/organization/acme", want: "acme"},
		{resource: "orgs/acme", want: "acme"},
		{resource: " /Organization/Global/All/Organization/AcMe/ ", want: "acme"},
		{resource: "organization/global/all/organization", wantErr: true},
		{resource: "", wantErr: true},
	}
	for _, tt := range tests {
		got, err := ScopeOrg(tt.resource)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ScopeOrg(%q) unexpectedly succeeded: %q", tt.resource, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ScopeOrg(%q): %v", tt.resource, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ScopeOrg(%q) = %q, want %q", tt.resource, got, tt.want)
		}
	}
}
