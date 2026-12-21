// Package rbac implements fail-closed role-based access control [SERVER-002].
package rbac

import "errors"

// Permission names enforced across HSSH operations.
const (
	PermShell        = "shell"
	PermExec         = "exec"
	PermFileRead     = "file:read"
	PermFileWrite    = "file:write"
	PermForward      = "forward"
	PermSessionsList = "sessions:list"
	PermSessionsKill = "sessions:kill"
	PermAdmin        = "admin"
	PermAll          = "*"
)

// Built-in roles.
const (
	RoleAdmin     = "admin"
	RoleOperator  = "operator"
	RoleDeveloper = "developer"
	RoleReadOnly  = "readonly"
)

// ErrDenied is returned when a role lacks the required permission.
var ErrDenied = errors.New("rbac: permission denied")

// Policy maps role names to granted permission sets.
type Policy struct {
	roles map[string]map[string]bool
}

// DefaultPolicy returns the built-in fail-closed RBAC policy.
func DefaultPolicy() *Policy {
	return &Policy{
		roles: map[string]map[string]bool{
			RoleAdmin: {PermAll: true},
			RoleOperator: {
				PermShell:        true,
				PermExec:         true,
				PermFileRead:     true,
				PermForward:      true,
				PermSessionsList: true,
				PermSessionsKill: true,
			},
			RoleDeveloper: {
				PermShell:        true,
				PermExec:         true,
				PermFileRead:     true,
				PermFileWrite:    true,
				PermForward:      true,
				PermSessionsList: true,
			},
			RoleReadOnly: {
				PermFileRead:     true,
				PermSessionsList: true,
			},
		},
	}
}

// DefineRole registers or replaces a custom role.
func (p *Policy) DefineRole(name string, perms ...string) {
	set := make(map[string]bool, len(perms))
	for _, perm := range perms {
		set[perm] = true
	}
	p.roles[name] = set
}

// Allow reports whether role is granted perm (fail-closed for unknown roles).
func (p *Policy) Allow(role, perm string) bool {
	if p == nil {
		return false
	}
	set, ok := p.roles[role]
	if !ok {
		return false
	}
	return set[PermAll] || set[perm]
}

// Check returns nil if allowed, otherwise ErrDenied.
func (p *Policy) Check(role, perm string) error {
	if !p.Allow(role, perm) {
		return ErrDenied
	}
	return nil
}
