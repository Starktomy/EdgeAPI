package cpbridge

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
)

var (
	secMu      sync.Mutex
	secConfig  *systemconfigs.SecurityConfig
	secFetched time.Time
)

// SecurityConfig returns the admin security settings (allowed IPs and domains, bot rules)
// that EdgeAdmin enforced, cached for a minute. It returns nil when none are stored or the
// API cannot be reached, so a read failure never locks admins out.
func (b *Bridge) SecurityConfig(ctx context.Context) *systemconfigs.SecurityConfig {
	secMu.Lock()
	defer secMu.Unlock()
	if time.Since(secFetched) < time.Minute {
		return secConfig
	}
	secFetched = time.Now()
	sys, err := b.ctx(ctx, 0)
	if err != nil {
		return secConfig
	}
	resp, err := pb.NewSysSettingServiceClient(b.conn()).ReadSysSetting(sys, &pb.ReadSysSettingRequest{Code: systemconfigs.SettingCodeAdminSecurityConfig})
	if err != nil {
		return secConfig
	}
	if len(resp.ValueJSON) == 0 {
		secConfig = nil
		return nil
	}
	cfg := &systemconfigs.SecurityConfig{}
	if json.Unmarshal(resp.ValueJSON, cfg) != nil || cfg.Init() != nil {
		return secConfig
	}
	secConfig = cfg
	return cfg
}

// ResetSecurityCache makes the next request re-read the settings (after an admin saves them).
func ResetSecurityCache() {
	secMu.Lock()
	secFetched = time.Time{}
	secMu.Unlock()
}
