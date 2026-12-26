// Package domain holds the types every part of the service shares: who calls,
// the refusals, and the rules for names.
package domain

// TenantID names one tenant.
type TenantID string

// TenantHeader is the request header that selects one of the granted tenants.
const TenantHeader = "X-Any-Secrets-Tenant"

// Principal is an authenticated caller acting in one tenant.
type Principal struct {
	Subject, Name string
	TenantID      TenantID
	Groups        []string
}

// By names the caller in records: Name, else Subject.
func (p Principal) By() string {
	if p.Name != "" {
		return p.Name
	}
	return p.Subject
}
