package gateway

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/TeaOSLab/EdgeCommon/pkg/serverconfigs/sslconfigs"
)

// certInspect validates a PEM certificate (and its key, unless it is a CA) the way EdgeAdmin's
// upload did, and returns the fields CreateSSLCert needs. Nothing is stored here; the console
// saves through the permission-checked RPC bridge.
func (g *Gateway) certInspect(w http.ResponseWriter, r *http.Request) {
	if su := g.current(r); su == nil || su.AdminID <= 0 {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		IsCA    bool   `json:"is_ca"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body) != nil || body.CertPEM == "" {
		writeErr(w, http.StatusBadRequest, "请提供证书内容")
		return
	}
	cfg := &sslconfigs.SSLCertConfig{IsCA: body.IsCA, CertData: []byte(body.CertPEM), KeyData: []byte(body.KeyPEM)}
	if err := cfg.Init(context.Background()); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "证书或密钥校验错误："+err.Error())
		return
	}
	if cfg.TimeBeginAt < 0 || cfg.TimeEndAt <= 0 {
		writeErr(w, http.StatusUnprocessableEntity, "无法读取证书有效期")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"timeBeginAt": cfg.TimeBeginAt,
		"timeEndAt":   cfg.TimeEndAt,
		"dnsNames":    nonNil(cfg.DNSNames),
		"commonNames": nonNil(cfg.CommonNames),
	})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
