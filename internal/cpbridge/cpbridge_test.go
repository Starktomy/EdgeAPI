package cpbridge

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	rpcutils "github.com/TeaOSLab/EdgeAPI/internal/rpc/utils"
	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestDecodeEmbedsJSONFields(t *testing.T) {
	req := &pb.UpdateServerNamesRequest{}
	body := `{"serverId": 42, "serverNamesJSON": [{"name": "example.com"}]}`
	if err := decodeMessage([]byte(body), req.ProtoReflect()); err != nil {
		t.Fatal(err)
	}
	if req.ServerId != 42 || string(req.ServerNamesJSON) != `[{"name":"example.com"}]` {
		t.Fatalf("got %d %q", req.ServerId, req.ServerNamesJSON)
	}
	if err := decodeMessage([]byte(`{"noSuchField": 1}`), (&pb.UpdateServerNamesRequest{}).ProtoReflect()); err == nil {
		t.Fatal("unknown field was accepted")
	}
	if err := decodeMessage([]byte(`[1]`), (&pb.UpdateServerNamesRequest{}).ProtoReflect()); err == nil {
		t.Fatal("non-object body was accepted")
	}
}

func TestEncodeRendersConsoleJSON(t *testing.T) {
	resp := &pb.FindEnabledServerResponse{Server: &pb.Server{
		Id: 1 << 40, Name: "site", ServerNamesJSON: []byte(`[{"name":"a.example"}]`), IncludeNodes: []byte{0xff},
	}}
	raw, err := json.Marshal(encodeMessage(resp.ProtoReflect(), nil))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Server struct {
			ID              int64            `json:"id"`
			ServerNamesJSON []map[string]any `json:"serverNamesJSON"`
			IncludeNodes    string           `json:"includeNodes"`
			HTTPJSON        *json.RawMessage `json:"httpJSON"`
			NodeCluster     *map[string]any  `json:"nodeCluster"`
			UserID          *int64           `json:"userId"`
		} `json:"server"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	s := got.Server
	if s.ID != 1<<40 || len(s.ServerNamesJSON) != 1 || s.ServerNamesJSON[0]["name"] != "a.example" {
		t.Fatalf("unexpected: %s", raw)
	}
	if s.IncludeNodes != "/w==" || s.HTTPJSON != nil || s.NodeCluster != nil || s.UserID == nil {
		t.Fatalf("unexpected defaults: %s", raw)
	}
	// What the console sends back decodes to the same message.
	var echo map[string]any
	_ = json.Unmarshal(raw, &echo)
	body, _ := json.Marshal(echo["server"])
	back := &pb.Server{}
	if err := decodeMessage(body, back.ProtoReflect()); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(back, resp.Server) {
		t.Fatalf("round trip changed the message: %v", back)
	}
}

func TestSecurityConsoleAuthorization(t *testing.T) {
	server := &Admin{ID: 7, Modules: []string{"server"}}
	cases := []struct {
		admin *Admin
		key   string
		want  Decision
	}{
		{server, "ServerService/ListEnabledServersMatch", AllowAsIs},
		{server, "NodeService/DeleteNode", Deny},                  // node module not granted
		{server, "MessageService/CountUnreadMessages", AllowAsIs}, // common read
		{server, "NodeClusterService/CreateNodeCluster", Deny},    // common writes are dropped
		{server, "AdminService/UpdateAdminLogin", Deny},           // password changes go through /api/v1/auth/password
		{server, "AdminService/FindEnabledAdmin", AllowAsSelf},
		{&Admin{ID: 8, Modules: []string{"admin"}}, "AdminService/CreateAdmin", Deny},
		{&Admin{ID: 8, Modules: []string{"admin"}}, "AdminService/UpdateAdmin", Deny},
		{&Admin{ID: 8, Modules: []string{"admin"}}, "LoginService/FindEnabledLogin", Deny},
		{&Admin{ID: 8, Modules: []string{"admin"}}, "UserAccessKeyService/CreateUserAccessKey", Deny},
		{&Admin{ID: 8, Modules: []string{"setting"}}, "DBService/TruncateDBTable", Deny},
		{&Admin{ID: 8, Modules: []string{"setting"}}, "DBNodeService/DeleteDBNodeTable", Deny},
		{&Admin{ID: 8, Modules: []string{"setting"}}, "SSLPolicyService/FindEnabledSSLPolicyConfig", Deny},
		{&Admin{ID: 8, Modules: []string{"setting"}}, "NodeService/SendCommandToNode", Deny},
		{&Admin{ID: 8, Modules: []string{"node"}}, "NodeService/SendCommandToNode", AllowAsIs},
		{&Admin{ID: 8, Modules: []string{"node"}}, "SysSettingService/ReadSysSetting", AllowAsIs},
		{&Admin{ID: 8, Modules: []string{"node"}}, "SysSettingService/UpdateSysSetting", AllowAsIs},
		{&Admin{ID: 8, Modules: []string{"node"}}, "HTTPCachePolicyService/ListEnabledHTTPCachePolicies", AllowAsIs},
		{&Admin{ID: 8, Modules: []string{"node"}}, "HTTPFirewallPolicyService/ListEnabledHTTPFirewallPolicies", AllowAsIs},
		{&Admin{ID: 8, Modules: []string{"dns"}}, "DNSProviderService/FindAllEnabledDNSProviders", AllowAsIs},
		{server, "HTTPWebService/UpdateHTTPWebOptimization", AllowAsIs},
		{server, "APITokenService/FindAllEnabledAPITokens", Deny}, // never exposed by EdgeAdmin
		{server, "No/Such", Deny},
		{&Admin{ID: 5, Modules: []string{"node"}}, "NodeIPAddressService/DisableNodeIPAddress", AllowAsIs},
		{server, "NodeIPAddressService/DisableNodeIPAddress", Deny},
		{nil, "ServerService/ListEnabledServersMatch", Deny},
		{&Admin{ID: 1, IsSuper: true}, "AdminService/CreateAdmin", AllowAsIs},
	}
	for _, c := range cases {
		if got := Authorize(c.admin, c.key); got != c.want {
			t.Errorf("Authorize(%v, %s) = %v, want %v", c.admin, c.key, got, c.want)
		}
	}
}

func TestSecurityTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, T=59 → 94287082 (low six digits).
	if got := totp([]byte("12345678901234567890"), 59/30); got != "287082" {
		t.Fatalf("totp = %s", got)
	}
	b := &Bridge{usedSteps: map[int64]int64{}}
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32("12345678901234567890")
	now := time.Unix(59, 0)
	if !b.verifyTOTP(1, secret, "287082", now) {
		t.Fatal("valid code rejected")
	}
	if b.verifyTOTP(1, secret, "287082", now) {
		t.Fatal("code replayed within its step")
	}
	if b.verifyTOTP(2, secret, "000000", now) || b.verifyTOTP(2, "short", "287082", now) {
		t.Fatal("bad code or secret accepted")
	}
}

func TestSecurityConsoleRedactsCredentials(t *testing.T) {
	resp := &pb.FindAllEnabledDNSProvidersResponse{DnsProviders: []*pb.DNSProvider{{Id: 1, Name: "dns", ApiParamsJSON: []byte(`{"accessKeySecret":"s3cret"}`)}}}
	render := func(a *Admin) string {
		raw, err := json.Marshal(encodeMessage(resp.ProtoReflect(), a.CanSee))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if out := render(&Admin{ID: 2, Modules: []string{"server"}}); strings.Contains(out, "s3cret") || !strings.Contains(out, `"name":"dns"`) {
		t.Fatalf("server-module admin saw DNS credentials: %s", out)
	}
	if out := render(&Admin{ID: 3, Modules: []string{"dns"}}); !strings.Contains(out, "s3cret") {
		t.Fatalf("dns-module admin lost DNS credentials: %s", out)
	}
	if (&Admin{ID: 4, Modules: []string{"setting", "node"}}).CanSee("pb.DBNode.password") {
		t.Fatal("non-super admin may read database passwords")
	}
}

func TestSecurityConsoleSysSettingCodes(t *testing.T) {
	req := func(code string) protoreflect.Message {
		return (&pb.UpdateSysSettingRequest{Code: code}).ProtoReflect()
	}
	server := &Admin{ID: 2, Modules: []string{"server"}}
	setting := &Admin{ID: 3, Modules: []string{"setting"}}
	if AllowArgs(server, "SysSettingService/UpdateSysSetting", req("adminSecurityConfig")) {
		t.Fatal("server-module admin may rewrite the admin security config")
	}
	if !AllowArgs(server, "SysSettingService/UpdateSysSetting", req("accessLogQueue")) {
		t.Fatal("server-module admin lost the access log queue setting")
	}
	if !AllowArgs(setting, "SysSettingService/UpdateSysSetting", req("adminSecurityConfig")) {
		t.Fatal("setting-module admin lost the security config")
	}
	if AllowArgs(setting, "SysSettingService/UpdateSysSetting", req("ipListVersion")) {
		t.Fatal("internal setting codes must stay super-admin only")
	}
	if !AllowArgs(server, "SysSettingService/ReadSysSetting", (&pb.ReadSysSettingRequest{Code: "adminUIConfig"}).ProtoReflect()) {
		t.Fatal("branding must be readable by every admin")
	}
}

func TestAuditHelpers(t *testing.T) {
	if !IsReadOnly("FindEnabledServer") || IsReadOnly("FindAndInitServerWebConfig") || IsReadOnly("UpdateServerBasic") || IsReadOnly("DeleteServer") {
		t.Fatal("read-only classification is wrong")
	}
	if got := auditTargets([]byte(`{"serverId": 3, "name": "x", "nodeClusterId": 0, "httpWebId": 9}`)); got != "httpWebId=9 serverId=3" {
		t.Fatalf("auditTargets = %q", got)
	}
	if got := truncateRunes("控制台测试abc", 5); got != "控制台测试" {
		t.Fatalf("truncateRunes = %q", got)
	}
}

func TestSecurityAllowArgsIdentityIsolation(t *testing.T) {
	userAdmin := &Admin{ID: 5, Modules: []string{"user"}}
	if AllowArgs(userAdmin, "LoginService/FindEnabledLogin", (&pb.FindEnabledLoginRequest{AdminId: 1, Type: "otp"}).ProtoReflect()) {
		t.Fatal("non-super admin must not query admin LoginService")
	}
	if !AllowArgs(userAdmin, "LoginService/FindEnabledLogin", (&pb.FindEnabledLoginRequest{UserId: 9, Type: "otp"}).ProtoReflect()) {
		t.Fatal("user-module admin should query user LoginService")
	}
	if AllowArgs(userAdmin, "LoginService/UpdateLogin", (&pb.UpdateLoginRequest{Login: &pb.Login{AdminId: 1, UserId: 9, Type: "otp"}}).ProtoReflect()) {
		t.Fatal("UpdateLogin with adminId != 0 must be denied for non-super")
	}
	if AllowArgs(userAdmin, "UserAccessKeyService/CreateUserAccessKey", (&pb.CreateUserAccessKeyRequest{AdminId: 5}).ProtoReflect()) {
		t.Fatal("non-super admin must not create admin AccessKey via console")
	}
	if !AllowArgs(userAdmin, "UserAccessKeyService/CreateUserAccessKey", (&pb.CreateUserAccessKeyRequest{UserId: 9}).ProtoReflect()) {
		t.Fatal("user-module admin should create user AccessKey")
	}
}

type fakeAdminService struct {
	gotAdminID int64
	gotIsRest  bool
}

func (f *fakeAdminService) FindEnabledAdmin(ctx context.Context, req *pb.FindEnabledAdminRequest) (*pb.FindEnabledAdminResponse, error) {
	f.gotAdminID = req.AdminId
	f.gotIsRest = rpcutils.IsRest(ctx)
	return &pb.FindEnabledAdminResponse{Admin: &pb.Admin{Id: req.AdminId, Username: "alice"}}, nil
}

func TestLocalBridgeDirectDispatch(t *testing.T) {
	svc := &fakeAdminService{}
	b := NewLocal(func(name string) (any, bool) {
		if name == "AdminService" {
			return svc, true
		}
		return nil, false
	})
	caller := &Admin{ID: 12, Modules: []string{"server"}}
	raw, err := b.Call(context.Background(), caller, "AdminService", "FindEnabledAdmin", []byte(`{"adminId": 1}`))
	if err != nil {
		t.Fatal(err)
	}
	if svc.gotAdminID != 12 {
		t.Fatalf("AllowAsSelf failed to rewrite adminId: got %d", svc.gotAdminID)
	}
	if svc.gotIsRest {
		t.Fatal("local console call must not set IsRest=true")
	}
	if !strings.Contains(string(raw), `"username":"alice"`) {
		t.Fatalf("unexpected response: %s", raw)
	}
}
