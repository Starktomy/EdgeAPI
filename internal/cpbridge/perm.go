package cpbridge

import (
	"strings"
)

// Admin is the signed-in console principal as EdgeAPI describes it.
type Admin struct {
	ID       int64
	Username string
	Fullname string
	IsSuper  bool
	Modules  []string
}

// Allow reports whether the admin may use a module, with EdgeAdmin's semantics: super
// admins may use everything and "common" only needs a signed-in admin.
func (a *Admin) Allow(module string) bool {
	if a.IsSuper || module == "common" {
		return true
	}
	for _, m := range a.Modules {
		if m == module {
			return true
		}
	}
	return false
}

// selfMethods act on the caller's own account. EdgeAdmin's profile pages pin their adminId to
// the session; the bridge does the same for every non-super caller, so a profile edit can never
// reach another account (such as a super admin's password).
var selfMethods = map[string]bool{
	"AdminService/FindEnabledAdmin":      true,
	"AdminService/FindAdminFullname":     true,
	"AdminService/ComposeAdminDashboard": true,
	"AdminService/UpdateAdminInfo":       true,
	"AdminService/UpdateAdminLogin":      true,
	"AdminService/UpdateAdminTheme":      true,
	"AdminService/UpdateAdminLang":       true,
}

// Decision is the outcome of an authorization check.
type Decision int

const (
	Deny Decision = iota
	AllowAsIs
	AllowAsSelf // allowed once the request's adminId is replaced with the caller's
)

// Authorize maps a fully-qualified "Service/Method" to a decision for the admin. Methods
// EdgeAdmin never exposed are super-admin only. Account management beyond the caller's own
// profile is also super-only: EdgeAdmin let any holder of the admin module create super
// admins, which the console does not carry over.
func Authorize(a *Admin, key string) Decision {
	if a == nil {
		return Deny
	}
	if a.IsSuper {
		return AllowAsIs
	}
	if selfMethods[key] {
		return AllowAsSelf
	}
	if strings.HasPrefix(key, "AdminService/") && key != "AdminService/CheckAdminUsername" && key != "AdminService/CountAllEnabledAdmins" {
		return Deny
	}
	for _, m := range methodModules[key] {
		if a.Allow(m) {
			return AllowAsIs
		}
	}
	return Deny
}
