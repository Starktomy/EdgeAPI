// Package cpbridge lets the console use EdgeAPI's CDN services as an authenticated
// administrator principal. Calls are generic (any "Service/Method" from the pb descriptors)
// and run either in-process against EdgeAPI's service instances (NewLocal) or over gRPC
// against an EdgeAPI endpoint (Dial).
package cpbridge

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
	"github.com/TeaOSLab/EdgeCommon/pkg/rpcauth"
	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
	"gopkg.in/yaml.v3"
)

// Config is EdgeAdmin's api_admin.yaml, used only when dialing a remote EdgeAPI over gRPC.
type Config struct {
	OldRPC struct {
		Endpoints []string `yaml:"endpoints"`
	} `yaml:"rpc,omitempty"`
	RPCEndpoints []string `yaml:"rpc.endpoints,flow"`
	NodeID       string   `yaml:"nodeId"`
	Secret       string   `yaml:"secret"`
}

// LoadConfig reads an api_admin.yaml file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if len(cfg.RPCEndpoints) == 0 {
		cfg.RPCEndpoints = cfg.OldRPC.Endpoints
	}
	if len(cfg.RPCEndpoints) == 0 || cfg.NodeID == "" || len(cfg.Secret) < 16 {
		return nil, errors.New("api config needs rpc.endpoints, nodeId and secret")
	}
	return cfg, nil
}

// Bridge dispatches console CDN calls either in-process (local != nil) or over gRPC.
type Bridge struct {
	local ServiceLookup

	cfg   *Config
	conns []*grpc.ClientConn
	next  int

	mu        sync.Mutex
	admins    map[int64]*Admin
	adminsAt  time.Time
	usedSteps map[int64]int64

	secMu      sync.Mutex
	secConfig  *systemconfigs.SecurityConfig
	secFetched time.Time

	cdnMu    sync.Mutex
	cdnCache map[int64]cdnEntry

	auditSem chan struct{}
}

const adminCacheTTL = 30 * time.Second

// Dial connects to every configured endpoint with EdgeAdmin's transport policy.
func Dial(cfg *Config) (*Bridge, error) {
	b := &Bridge{
		cfg:       cfg,
		usedSteps: map[int64]int64{},
		cdnCache:  map[int64]cdnEntry{},
		auditSem:  make(chan struct{}, 32),
	}
	for _, endpoint := range cfg.RPCEndpoints {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("parse endpoint: %w", err)
		}
		creds, err := transportCredentials(u)
		if err != nil {
			return nil, err
		}
		conn, err := grpc.NewClient(u.Host,
			grpc.WithTransportCredentials(creds),
			grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(128<<20), grpc.MaxCallSendMsgSize(128<<20), grpc.UseCompressor("gzip")),
			grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second}))
		if err != nil {
			b.Close()
			return nil, err
		}
		b.conns = append(b.conns, conn)
	}
	return b, nil
}

func transportCredentials(u *url.URL) (credentials.TransportCredentials, error) {
	if u.Hostname() == "" || u.User != nil {
		return nil, errors.New("invalid RPC endpoint")
	}
	switch u.Scheme {
	case "https":
		tlsConfig, err := rpcauth.VerifiedTLSConfig(u.Hostname(), os.Getenv("EDGE_RPC_CA_FILE"))
		if err != nil {
			return nil, err
		}
		return credentials.NewTLS(tlsConfig), nil
	case "http":
		if !rpcauth.PlaintextAllowed(u.Host) {
			return nil, errors.New("plaintext RPC is disabled; use HTTPS or EDGE_ALLOW_LOOPBACK_RPC=true for literal loopback IPs")
		}
		return insecure.NewCredentials(), nil
	}
	return nil, errors.New("RPC endpoints must use HTTPS")
}

// Close releases any gRPC connections.
func (b *Bridge) Close() {
	for _, c := range b.conns {
		_ = c.Close()
	}
}

func (b *Bridge) conn() *grpc.ClientConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		if c.GetState() == connectivity.Ready {
			return c
		}
	}
	b.next = (b.next + 1) % len(b.conns)
	return b.conns[b.next]
}

func (b *Bridge) ctx(parent context.Context, adminID int64) (context.Context, error) {
	token, err := rpcauth.Sign(b.cfg.Secret, b.cfg.NodeID, "admin", adminID)
	if err != nil {
		return nil, err
	}
	return metadata.AppendToOutgoingContext(parent, "nodeId", b.cfg.NodeID, "token", token), nil
}

// ErrForbidden is returned when the admin's modules do not cover the method.
var ErrForbidden = errors.New("permission denied")

// ErrNotFound is returned for an unknown service or method.
var ErrNotFound = errors.New("unknown method")

// Call invokes service/method for the admin with a console JSON body and returns console JSON.
func (b *Bridge) Call(parent context.Context, admin *Admin, service, method string, body []byte) ([]byte, error) {
	if admin == nil || admin.ID <= 0 || method == "" {
		return nil, ErrForbidden // adminId 0 is EdgeAPI's system identity
	}
	key := service + "/" + method
	decision := Authorize(admin, key)
	if decision == Deny {
		return nil, ErrForbidden
	}
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName("pb." + service))
	if err != nil {
		return nil, ErrNotFound
	}
	sd, ok := desc.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil, ErrNotFound
	}
	md := sd.Methods().ByName(protoreflect.Name(method))
	if md == nil {
		// The .proto files name most RPCs in lowerCamelCase; URLs and grants use the Go name.
		md = sd.Methods().ByName(protoreflect.Name(strings.ToLower(method[:1]) + method[1:]))
	}
	if md == nil || md.IsStreamingClient() || md.IsStreamingServer() {
		return nil, ErrNotFound
	}
	if b.local != nil {
		return b.localCall(parent, admin, service, method, key, decision, md, body)
	}

	in := dynamicpb.NewMessage(md.Input())
	if err := decodeMessage(body, in); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}
	if !AllowArgs(admin, key, in) {
		return nil, ErrForbidden
	}
	if decision == AllowAsSelf {
		if fd := md.Input().Fields().ByName("adminId"); fd != nil {
			in.Set(fd, protoreflect.ValueOfInt64(admin.ID))
		}
	}
	ctx, err := b.ctx(parent, admin.ID)
	if err != nil {
		return nil, err
	}
	out := dynamicpb.NewMessage(md.Output())
	if err := b.conn().Invoke(ctx, "/"+string(sd.FullName())+"/"+string(md.Name()), in, out); err != nil {
		return nil, err
	}
	return json.Marshal(encodeMessage(out, admin.CanSee))
}

// Admin returns the current module grants of an enabled admin, or nil if it no longer exists.
func (b *Bridge) Admin(ctx context.Context, adminID int64) (*Admin, error) {
	if b.local != nil {
		return b.localAdmin(adminID)
	}
	b.mu.Lock()
	fresh := time.Since(b.adminsAt) < adminCacheTTL
	a := b.admins[adminID]
	b.mu.Unlock()
	if fresh {
		return a, nil
	}
	sys, err := b.ctx(ctx, 0)
	if err != nil {
		return nil, err
	}
	resp, err := pb.NewAdminServiceClient(b.conn()).FindAllAdminModules(sys, &pb.FindAllAdminModulesRequest{})
	if err != nil {
		return nil, err
	}
	admins := make(map[int64]*Admin, len(resp.AdminModules))
	for _, m := range resp.AdminModules {
		a := &Admin{ID: m.AdminId, Fullname: m.Fullname, IsSuper: m.IsSuper}
		for _, mod := range m.Modules {
			a.Modules = append(a.Modules, mod.Code)
		}
		admins[m.AdminId] = a
	}
	b.mu.Lock()
	b.admins, b.adminsAt = admins, time.Now()
	b.mu.Unlock()
	return admins[adminID], nil
}

// ErrOTPRequired means the password was right but the account needs a one-time code.
var ErrOTPRequired = errors.New("otp required")

// ErrBadCredentials covers a wrong password, a disabled account and a wrong code alike.
var ErrBadCredentials = errors.New("bad credentials")

// Login checks an EdgeAPI admin's password and, when the account has OTP enabled, the code.
func (b *Bridge) Login(ctx context.Context, username, password, otpCode string) (*Admin, error) {
	if b.local != nil {
		return b.localLogin(ctx, username, password, otpCode)
	}
	sys, err := b.ctx(ctx, 0)
	if err != nil {
		return nil, err
	}
	client := pb.NewAdminServiceClient(b.conn())
	resp, err := client.LoginAdmin(sys, &pb.LoginAdminRequest{Username: username, Password: "raw-v1:" + password})
	if err != nil {
		return nil, err
	}
	if !resp.IsOk || resp.AdminId <= 0 {
		return nil, ErrBadCredentials
	}
	otpResp, err := client.CheckAdminOTPWithUsername(sys, &pb.CheckAdminOTPWithUsernameRequest{Username: username})
	if err != nil {
		return nil, err
	}
	if otpResp.RequireOTP {
		if otpCode == "" {
			return nil, ErrOTPRequired
		}
		login, err := pb.NewLoginServiceClient(b.conn()).FindEnabledLogin(sys, &pb.FindEnabledLoginRequest{AdminId: resp.AdminId, Type: "otp"})
		if err != nil {
			return nil, err
		}
		if login.Login == nil || !login.Login.IsOn {
			return nil, ErrBadCredentials
		}
		var params struct {
			Secret string `json:"secret"`
		}
		if json.Unmarshal(login.Login.ParamsJSON, &params) != nil || !b.verifyTOTP(resp.AdminId, params.Secret, otpCode, time.Now()) {
			return nil, ErrBadCredentials
		}
	}
	b.mu.Lock()
	b.adminsAt = time.Time{} // pick up grants changed since the last lookup
	b.mu.Unlock()
	a, err := b.Admin(ctx, resp.AdminId)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, ErrBadCredentials
	}
	copied := *a
	copied.Username = username
	return &copied, nil
}

// verifyTOTP accepts a RFC 6238 code (SHA-1, 6 digits, 30 s) for the current step only, and
// each step once per admin, like EdgeAdmin's challenge manager.
func (b *Bridge) verifyTOTP(adminID int64, secret, code string, now time.Time) bool {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil || len(key) < 10 || len(secret) > 128 || len(code) != 6 {
		return false
	}
	step := now.Unix() / 30
	if subtle.ConstantTimeCompare([]byte(totp(key, step)), []byte(code)) != 1 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.usedSteps[adminID] >= step {
		return false
	}
	b.usedSteps[adminID] = step
	return true
}

func totp(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

// ChangePassword re-checks the current password, then updates the admin's own login.
func (b *Bridge) ChangePassword(ctx context.Context, admin *Admin, current, next string) error {
	if b.local != nil {
		return b.localChangePassword(admin, current, next)
	}
	sys, err := b.ctx(ctx, 0)
	if err != nil {
		return err
	}
	resp, err := pb.NewAdminServiceClient(b.conn()).LoginAdmin(sys, &pb.LoginAdminRequest{Username: admin.Username, Password: "raw-v1:" + current})
	if err != nil {
		return err
	}
	if !resp.IsOk || resp.AdminId != admin.ID {
		return ErrBadCredentials
	}
	self, err := b.ctx(ctx, admin.ID)
	if err != nil {
		return err
	}
	_, err = pb.NewAdminServiceClient(b.conn()).UpdateAdminLogin(self, &pb.UpdateAdminLoginRequest{AdminId: admin.ID, Username: admin.Username, Password: next})
	return err
}
