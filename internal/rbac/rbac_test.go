package rbac

import "testing"

func TestRBACDefaultPolicyFailClosed(t *testing.T) {
	p := DefaultPolicy()
	if !p.Allow(RoleAdmin, PermAdmin) {
		t.Fatal("admin should have PermAdmin")
	}
	if !p.Allow(RoleDeveloper, PermFileWrite) || p.Allow(RoleDeveloper, PermAdmin) {
		t.Fatal("developer permissions mismatch")
	}
	if !p.Allow(RoleReadOnly, PermFileRead) || p.Allow(RoleReadOnly, PermExec) {
		t.Fatal("readonly permissions mismatch")
	}
	if p.Allow("unknown-role", PermFileRead) {
		t.Fatal("unknown role must be denied")
	}
}
