package cpbridge

import (
	"context"
	"encoding/json"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/db/models"
	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
)

// SecurityConfig returns the admin security settings (allowed IPs and domains, bot rules)
// that EdgeAdmin enforced, cached for a minute on this Bridge instance. When reading fails,
// the previous valid snapshot is retained and not stamped as fresh, preventing transient
// cancellations from locking in a nil fail-open cache for 60s.
func (b *Bridge) SecurityConfig(ctx context.Context) *systemconfigs.SecurityConfig {
	b.secMu.Lock()
	if !b.secFetched.IsZero() && time.Since(b.secFetched) < time.Minute {
		cfg := b.secConfig
		b.secMu.Unlock()
		return cfg
	}
	prev := b.secConfig
	b.secMu.Unlock()

	var raw []byte
	if b.local != nil {
		val, err := models.SharedSysSettingDAO.ReadSetting(nil, systemconfigs.SettingCodeAdminSecurityConfig)
		if err != nil {
			return prev
		}
		raw = val
	} else {
		rpcCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sys, err := b.ctx(rpcCtx, 0)
		if err != nil {
			return prev
		}
		resp, err := pb.NewSysSettingServiceClient(b.conn()).ReadSysSetting(sys, &pb.ReadSysSettingRequest{Code: systemconfigs.SettingCodeAdminSecurityConfig})
		if err != nil {
			return prev
		}
		raw = resp.ValueJSON
	}

	var parsed *systemconfigs.SecurityConfig
	if len(raw) > 0 {
		cfg := &systemconfigs.SecurityConfig{}
		if json.Unmarshal(raw, cfg) != nil || cfg.Init() != nil {
			return prev
		}
		parsed = cfg
	}

	b.secMu.Lock()
	b.secConfig = parsed
	b.secFetched = time.Now()
	b.secMu.Unlock()
	return parsed
}

// ResetSecurityCache makes the next request re-read the settings (after an admin saves them).
func (b *Bridge) ResetSecurityCache() {
	b.secMu.Lock()
	b.secFetched = time.Time{}
	b.secMu.Unlock()
}
