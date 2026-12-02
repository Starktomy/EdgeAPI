package cpbridge

import (
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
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

// sensitiveFields are response fields that carry credentials. A caller sees them only with the
// module that owns them: a server-module admin listing DNS providers for ACME gets their names,
// not their API keys. Super admins see everything; "super" means super admins only.
var sensitiveFields = map[protoreflect.FullName]string{
	"pb.DNSProvider.apiParamsJSON":       "dns",
	"pb.NodeGrant.password":              "node",
	"pb.NodeGrant.privateKey":            "node",
	"pb.NodeGrant.passphrase":            "node",
	"pb.NodeLogin.params":                "node",
	"pb.Node.secret":                     "node",
	"pb.NodeCluster.secret":              "node",
	"pb.ACMEProviderAccount.eabKey":      "server",
	"pb.UserAccessKey.secret":            "user",
	"pb.Login.paramsJSON":                "super",
	"pb.MessageMediaInstance.paramsJSON": "admin",
	"pb.APINode.secret":                  "super",
	"pb.DBNode.password":                 "super",
}

// CanSee reports whether the admin may read a response field.
func (a *Admin) CanSee(field protoreflect.FullName) bool {
	module, ok := sensitiveFields[field]
	if !ok || a.IsSuper {
		return true
	}
	return module != "super" && a.Allow(module)
}

// sysSettingModules narrows SysSettingService to the setting codes each module's pages used:
// the method grant alone would let, say, a server-module admin rewrite the admin security
// config. Codes not listed (internal counters, install flags) are super-admin only.
var sysSettingModules = map[string][]string{
	"accessLogQueue":      {"server", "setting"},
	"adminUIConfig":       {"setting"},
	"adminSecurityConfig": {"setting"},
	"databaseConfig":      {"setting"},
	"checkUpdates":        {"setting"},
	"userRegisterConfig":  {"user", "setting"},
	"userServerConfig":    {"user", "setting"},
	"userUIConfig":        {"user", "setting"},
	"nodeMonitor":         {"node", "setting"},
	"clusterHealthCheck":  {"node", "setting"},
}

// AllowArgs applies argument-level rules after the method grant passed.
func AllowArgs(a *Admin, key string, req protoreflect.Message) bool {
	if a.IsSuper {
		return true
	}
	switch key {
	case "SysSettingService/ReadSysSetting", "SysSettingService/UpdateSysSetting":
		fd := req.Descriptor().Fields().ByName("code")
		if fd == nil {
			return false
		}
		code := req.Get(fd).String()
		if key == "SysSettingService/ReadSysSetting" && code == "adminUIConfig" {
			return true // branding is shown to every signed-in admin
		}
		for _, m := range sysSettingModules[code] {
			if a.Allow(m) {
				return true
			}
		}
		return false

	case "LoginService/FindEnabledLogin":
		if !a.Allow("user") {
			return false
		}
		return int64Field(req, "adminId") == 0 && int64Field(req, "userId") > 0

	case "LoginService/UpdateLogin":
		if !a.Allow("user") {
			return false
		}
		fd := req.Descriptor().Fields().ByName("login")
		if fd == nil || !req.Has(fd) {
			return false
		}
		login := req.Get(fd).Message()
		return int64Field(login, "adminId") == 0 && int64Field(login, "userId") > 0

	case "UserAccessKeyService/CreateUserAccessKey",
		"UserAccessKeyService/FindAllEnabledUserAccessKeys",
		"UserAccessKeyService/CountAllEnabledUserAccessKeys":
		if !a.Allow("user") {
			return false
		}
		return int64Field(req, "adminId") == 0 && int64Field(req, "userId") > 0

	case "UserAccessKeyService/DeleteUserAccessKey",
		"UserAccessKeyService/UpdateUserAccessKeyIsOn":
		return a.Allow("user")
	}
	return true
}

func int64Field(m protoreflect.Message, name protoreflect.Name) int64 {
	fd := m.Descriptor().Fields().ByName(name)
	if fd == nil {
		return 0
	}
	return m.Get(fd).Int()
}

// superOnlyMethods overrides methodModules for destructive DB/infrastructure operations that
// EdgeAdmin previously gated via UI/handler constraints not present in raw RPCs.
var superOnlyMethods = map[string]bool{
	"DBService/DeleteDBTable":           true,
	"DBService/TruncateDBTable":         true,
	"DBNodeService/DeleteDBNodeTable":   true,
	"DBNodeService/TruncateDBNodeTable": true,
	"DBNodeService/CreateDBNode":        true,
	"DBNodeService/UpdateDBNode":        true,
	"DBNodeService/DeleteDBNode":        true,
}

// narrowedMethods tightens generated module grants where a secondary module had indirect UI
// overlap that would allow cross-module credential/control abuse over raw RPC.
var narrowedMethods = map[string][]string{
	"NodeService/SendCommandToNode":                      {"node"},
	"SSLPolicyService/CreateSSLPolicy":                   {"server"},
	"SSLPolicyService/UpdateSSLPolicy":                   {"server"},
	"SSLPolicyService/FindEnabledSSLPolicyConfig":        {"server"},
	"LoginService/FindEnabledLogin":                      {"user"},
	"LoginService/UpdateLogin":                           {"user"},
	"UserAccessKeyService/CreateUserAccessKey":           {"user"},
	"UserAccessKeyService/FindAllEnabledUserAccessKeys":  {"user"},
	"UserAccessKeyService/CountAllEnabledUserAccessKeys": {"user"},
	"UserAccessKeyService/DeleteUserAccessKey":           {"user"},
	"UserAccessKeyService/UpdateUserAccessKeyIsOn":       {"user"},
}

// extraGrants are methods the console uses that EdgeAdmin reached another way, granted to the
// module whose existing grants already allow the same effect. Keep each one justified here
// rather than editing the generated table.
var extraGrants = map[string][]string{
	// EdgeAdmin removed one address by disabling all of a node's addresses and recreating the
	// rest (DisableAllNodeIPAddressesWithNodeId, granted to "node").
	"NodeIPAddressService/DisableNodeIPAddress": {"node"},
	// Branding (adminUIConfig) is readable by every signed-in admin; AllowArgs enforces codes.
	"SysSettingService/ReadSysSetting": {"common"},
	// AllowArgs restricts UpdateSysSetting to node/user setting codes for those modules.
	"SysSettingService/UpdateSysSetting": {"node", "user"},
	// Site settings optimization section is part of the server module UI.
	"HTTPWebService/UpdateHTTPWebOptimization": {"server"},
	// Cluster DNS bindings page needs available DNS providers for DNS-module admins.
	"DNSProviderService/FindAllEnabledDNSProviders": {"dns"},
	// Cluster policies tab needs cache and WAF policy lists for node-module admins.
	"HTTPCachePolicyService/ListEnabledHTTPCachePolicies":       {"node"},
	"HTTPFirewallPolicyService/ListEnabledHTTPFirewallPolicies": {"node"},
}

// selfMethods act on the caller's own account. EdgeAdmin's profile pages pin their adminId to
// the session; the bridge does the same for every non-super caller, so a profile edit can never
// reach another account (such as a super admin's password). Password changes go through
// POST /api/v1/auth/password instead of UpdateAdminLogin.
var selfMethods = map[string]bool{
	"AdminService/FindEnabledAdmin":      true,
	"AdminService/FindAdminFullname":     true,
	"AdminService/ComposeAdminDashboard": true,
	"AdminService/UpdateAdminInfo":       true,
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
	if superOnlyMethods[key] {
		return Deny
	}
	if selfMethods[key] {
		return AllowAsSelf
	}
	if strings.HasPrefix(key, "AdminService/") && key != "AdminService/CheckAdminUsername" && key != "AdminService/CountAllEnabledAdmins" {
		return Deny
	}
	mods, narrowed := narrowedMethods[key]
	if !narrowed {
		mods = methodModules[key]
	}
	for _, m := range mods {
		if a.Allow(m) {
			return AllowAsIs
		}
	}
	for _, m := range extraGrants[key] {
		if a.Allow(m) {
			return AllowAsIs
		}
	}
	return Deny
}
