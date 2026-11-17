// Package computeidentity owns the canonical compute scope identity contract:
// FQRNs, authorization anchors, persistent storage keys, and strict
// binding/FQRN/name consistency validation.
//
// Every compute tier (GUI request builders, main CQRS ingress, compute-cqrs,
// compute domain, migration tool, and runtime sync daemon) must consume this
// package so no tier maintains a divergent identity or storage-key formatter.
//
// Identity segments must already be canonical lowercase slugs. Validation is
// strict: it never silently lowercases or rewrites contradictory persisted or
// request identity.
package computeidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/Mattilsynet/mapis/common/fqrn"
)

const (
	// Service is the canonical compute service token.
	Service = "compute"
	// Type is the canonical compute resource type token.
	Type = "compute"
)

// isLowerAlnum reports whether c is a lowercase ASCII letter or digit.
func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// isOrgProjectSlug reports whether s matches the canonical org/project slug
// grammar: lowercase letter start, lowercase alphanumeric end, lowercase
// alphanumerics and hyphens in between. It is implemented with a byte scan
// rather than a regexp because bounded-repetition regexp patterns overflow the
// TinyGo WASM stack while compiling at module init (native tests cannot catch
// this).
func isOrgProjectSlug(s string) bool {
	if s == "" {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case isLowerAlnum(c):
		case c == '-':
			if i == len(s)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isComputeName reports whether s matches the canonical compute resource name
// grammar as declared by the compute service descriptor idPattern: lowercase
// alphanumeric start, lowercase alphanumeric end, lowercase alphanumerics and
// hyphens in between, at most 63 characters. It is implemented with a byte
// scan rather than a regexp for the same TinyGo WASM stack reason as
// isOrgProjectSlug.
func isComputeName(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	if !isLowerAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case isLowerAlnum(c):
		case c == '-':
			if i == len(s)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ValidateOrg rejects any organization slug that is not a canonical lowercase
// slug. It never normalizes. The reserved legacy global marker "global" is
// rejected: global identities are migration input only and must never be used
// as a request/authorization scope.
func ValidateOrg(org string) error {
	if !isOrgProjectSlug(org) {
		return fmt.Errorf("invalid organization %q", org)
	}
	if org == "global" {
		return fmt.Errorf("invalid organization %q: global scope is not allowed", org)
	}
	return nil
}

// ValidateProject rejects any project slug that is not a canonical lowercase
// slug. It never normalizes. The reserved legacy global placeholder "all" is
// rejected: it collides with the legacy global identity grammar and must never
// be used as a scoped project.
func ValidateProject(project string) error {
	if !isOrgProjectSlug(project) {
		return fmt.Errorf("invalid project %q", project)
	}
	if project == "all" {
		return fmt.Errorf("invalid project %q: 'all' scope is not allowed", project)
	}
	return nil
}

// ValidateName rejects any compute name that is not a canonical lowercase
// resource name. It never normalizes.
func ValidateName(name string) error {
	if !isComputeName(name) {
		return fmt.Errorf("invalid compute name %q", name)
	}
	return nil
}

// ResourceFQRN returns the canonical compute resource FQRN
// compute/<org>/<project>/compute/<name>.
func ResourceFQRN(org, project, name string) (string, error) {
	if err := ValidateOrg(org); err != nil {
		return "", err
	}
	if err := ValidateProject(project); err != nil {
		return "", err
	}
	if err := ValidateName(name); err != nil {
		return "", err
	}
	r, err := fqrn.Parse("compute/" + org + "/" + project + "/compute/" + name)
	if err != nil {
		return "", fmt.Errorf("invalid compute FQRN: %w", err)
	}
	return r.Canonical(), nil
}

// ProjectAnchorFQRN returns the canonical project anchor FQRN
// project/<org>/all/project/<project> used as the authorization target for
// compute CREATE and LIST.
func ProjectAnchorFQRN(org, project string) (string, error) {
	if err := ValidateOrg(org); err != nil {
		return "", err
	}
	if err := ValidateProject(project); err != nil {
		return "", err
	}
	r, err := fqrn.ProjectAnchor(org, project)
	if err != nil {
		return "", fmt.Errorf("invalid project anchor: %w", err)
	}
	return r.Canonical(), nil
}

// ParseProjectAnchorFQRN strictly parses a canonical project anchor FQRN and
// returns its organization and project. Legacy aliases, global organization
// identities, and the legacy "all" project placeholder are rejected.
func ParseProjectAnchorFQRN(value string) (org, project string, err error) {
	parts := strings.Split(strings.TrimSpace(value), "/")
	if len(parts) != 5 || parts[0] != "project" || parts[2] != "all" || parts[3] != "project" {
		return "", "", fmt.Errorf("invalid project anchor")
	}
	if err := ValidateOrg(parts[1]); err != nil {
		return "", "", fmt.Errorf("invalid project anchor")
	}
	if err := ValidateProject(parts[4]); err != nil {
		return "", "", fmt.Errorf("invalid project anchor")
	}
	canonical, err := ProjectAnchorFQRN(parts[1], parts[4])
	if err != nil || canonical != value {
		return "", "", fmt.Errorf("invalid project anchor")
	}
	return parts[1], parts[4], nil
}

// ParseResourceFQRN strictly parses a canonical compute resource FQRN and
// returns its org, project, and name. Legacy aliases, global identities, and
// malformed values are rejected.
func ParseResourceFQRN(value string) (org, project, name string, err error) {
	r, err := fqrn.Parse(value)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid compute FQRN")
	}
	if r.Service != Service || r.Type != Type || r.Region != "" {
		return "", "", "", fmt.Errorf("invalid compute FQRN")
	}
	if r.Canonical() != value {
		return "", "", "", fmt.Errorf("invalid compute FQRN")
	}
	if err := ValidateOrg(r.Org); err != nil {
		return "", "", "", fmt.Errorf("invalid compute FQRN")
	}
	if err := ValidateProject(r.Project); err != nil {
		return "", "", "", fmt.Errorf("invalid compute FQRN")
	}
	if err := ValidateName(r.ID); err != nil {
		return "", "", "", fmt.Errorf("invalid compute FQRN")
	}
	return r.Org, r.Project, r.ID, nil
}

// ValidateConsistent checks that the binding identity (org/project/name) agrees
// exactly with the canonical compute FQRN. Any contradiction is rejected before
// forwarding or persistence.
func ValidateConsistent(org, project, name, fqrnValue string) error {
	canonical, err := ResourceFQRN(org, project, name)
	if err != nil {
		return err
	}
	if fqrnValue != canonical {
		return fmt.Errorf("compute FQRN %q does not match binding identity %s/%s/%s", fqrnValue, org, project, name)
	}
	return nil
}

// ResourceKey returns the persistent KV key for a canonical compute resource:
// compute.<org>.<project>.compute.<name>.
func ResourceKey(org, project, name string) (string, error) {
	if err := ValidateOrg(org); err != nil {
		return "", err
	}
	if err := ValidateProject(project); err != nil {
		return "", err
	}
	if err := ValidateName(name); err != nil {
		return "", err
	}
	return "compute." + org + "." + project + ".compute." + name, nil
}

// ProjectIndexKey returns the project-scoped compute index key:
// compute.<org>.<project>.index.compute.
func ProjectIndexKey(org, project string) (string, error) {
	if err := ValidateOrg(org); err != nil {
		return "", err
	}
	if err := ValidateProject(project); err != nil {
		return "", err
	}
	return "compute." + org + "." + project + ".index.compute", nil
}

// RuntimeCatalogKey returns the runtime reconciliation catalog key:
// compute.index.runtime.
func RuntimeCatalogKey() string {
	return "compute.index.runtime"
}

// IdempotencyKey returns the scoped idempotency record key derived from an
// explicit idempotency key:
// compute.<org>.<project>.idempotency.<operation>.<sha256-key>.
func IdempotencyKey(org, project, operation, key string) (string, error) {
	if err := ValidateOrg(org); err != nil {
		return "", err
	}
	if err := ValidateProject(project); err != nil {
		return "", err
	}
	operation = strings.ToUpper(strings.TrimSpace(operation))
	switch operation {
	case "CREATE", "UPDATE", "DELETE":
	default:
		return "", fmt.Errorf("invalid idempotency operation %q", operation)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", fmt.Errorf("invalid idempotency key")
	}
	sum := sha256.Sum256([]byte(key))
	return "compute." + org + "." + project + ".idempotency." + operation + "." + hex.EncodeToString(sum[:]), nil
}
