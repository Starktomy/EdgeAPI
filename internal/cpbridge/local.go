package cpbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TeaOSLab/EdgeAPI/internal/db/models"
	rpcutils "github.com/TeaOSLab/EdgeAPI/internal/rpc/utils"
	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ServiceLookup resolves an in-process EdgeAPI RPC service implementation by its short
// service name (e.g. "ServerService").
type ServiceLookup func(serviceName string) (any, bool)

// NewLocal constructs an in-process console bridge that dispatches directly to EdgeAPI's
// service instances and DAOs without a gRPC loopback or api_admin.yaml.
func NewLocal(lookup ServiceLookup) *Bridge {
	return &Bridge{
		local:     lookup,
		usedSteps: map[int64]int64{},
		cdnCache:  map[int64]cdnEntry{},
		auditSem:  make(chan struct{}, 32),
	}
}

var (
	contextType = reflect.TypeOf((*context.Context)(nil)).Elem()
	errorType   = reflect.TypeOf((*error)(nil)).Elem()
	protoType   = reflect.TypeOf((*protoreflect.ProtoMessage)(nil)).Elem()
)

func (b *Bridge) localCall(parent context.Context, admin *Admin, service, method, key string, decision Decision, md protoreflect.MethodDescriptor, body []byte) ([]byte, error) {
	inst, ok := b.local(service)
	if !ok || inst == nil {
		return nil, ErrNotFound
	}
	goMethod := method
	if len(goMethod) > 0 {
		goMethod = strings.ToUpper(goMethod[:1]) + goMethod[1:]
	}
	m := reflect.ValueOf(inst).MethodByName(goMethod)
	if !m.IsValid() {
		return nil, ErrNotFound
	}
	mt := m.Type()
	if mt.NumIn() != 2 || mt.NumOut() != 2 || !mt.In(0).Implements(contextType) || !mt.Out(1).Implements(errorType) {
		return nil, ErrNotFound
	}
	if mt.In(1).Kind() != reflect.Ptr || !mt.In(1).Implements(protoType) || !mt.Out(0).Implements(protoType) {
		return nil, ErrNotFound
	}

	reqVal := reflect.New(mt.In(1).Elem())
	reqProto := reqVal.Interface().(protoreflect.ProtoMessage).ProtoReflect()
	if err := decodeMessage(body, reqProto); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}
	if !AllowArgs(admin, key, reqProto) {
		return nil, ErrForbidden
	}
	if decision == AllowAsSelf {
		if fd := md.Input().Fields().ByName("adminId"); fd != nil {
			reqProto.Set(fd, protoreflect.ValueOfInt64(admin.ID))
		}
	}

	callCtx := rpcutils.NewConsoleContext(parent, admin.ID)
	results := m.Call([]reflect.Value{reflect.ValueOf(callCtx), reqVal})
	if !results[1].IsNil() {
		return nil, results[1].Interface().(error)
	}
	if results[0].IsNil() {
		return []byte("{}"), nil
	}
	respProto := results[0].Interface().(protoreflect.ProtoMessage).ProtoReflect()
	return json.Marshal(encodeMessage(respProto, admin.CanSee))
}

func (b *Bridge) localAdmin(adminID int64) (*Admin, error) {
	admin, err := models.SharedAdminDAO.FindEnabledAdmin(nil, adminID)
	if err != nil {
		return nil, err
	}
	if admin == nil || !admin.IsOn || !admin.CanLogin {
		return nil, nil
	}
	var modules []*systemconfigs.AdminModule
	if len(admin.Modules) > 0 {
		if err := json.Unmarshal(admin.Modules, &modules); err != nil {
			return nil, err
		}
	}
	out := &Admin{
		ID:       int64(admin.Id),
		Username: admin.Username,
		Fullname: admin.Fullname,
		IsSuper:  admin.IsSuper,
	}
	for _, mod := range modules {
		if mod != nil {
			out.Modules = append(out.Modules, mod.Code)
		}
	}
	return out, nil
}

func (b *Bridge) localLogin(ctx context.Context, username, password, otpCode string) (*Admin, error) {
	if username == "" || password == "" {
		return nil, ErrBadCredentials
	}
	adminID, err := models.SharedAdminDAO.CheckAdminPassword(nil, username, "raw-v1:"+password)
	if err != nil {
		return nil, err
	}
	if adminID <= 0 {
		return nil, ErrBadCredentials
	}
	requireOTP, err := models.SharedLoginDAO.CheckLoginIsOn(nil, adminID, 0, models.LoginTypeOTP)
	if err != nil {
		return nil, err
	}
	if requireOTP {
		if otpCode == "" {
			return nil, ErrOTPRequired
		}
		login, err := models.SharedLoginDAO.FindEnabledLoginWithType(nil, adminID, 0, models.LoginTypeOTP)
		if err != nil {
			return nil, err
		}
		if login == nil || !login.IsOn {
			return nil, ErrBadCredentials
		}
		var params struct {
			Secret string `json:"secret"`
		}
		if json.Unmarshal(login.Params, &params) != nil || !b.verifyTOTP(adminID, params.Secret, otpCode, time.Now()) {
			return nil, ErrBadCredentials
		}
	}
	a, err := b.localAdmin(adminID)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, ErrBadCredentials
	}
	a.Username = username
	return a, nil
}

func (b *Bridge) localChangePassword(admin *Admin, current, next string) error {
	adminID, err := models.SharedAdminDAO.CheckAdminPassword(nil, admin.Username, "raw-v1:"+current)
	if err != nil {
		return err
	}
	if adminID != admin.ID {
		return ErrBadCredentials
	}
	return models.SharedAdminDAO.UpdateAdminLogin(nil, admin.ID, admin.Username, next)
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}
