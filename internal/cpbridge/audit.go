package cpbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/db/models"
	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
)

var readPrefixes = []string{"Find", "List", "Count", "Check", "Exist", "Read", "Compose", "Sum", "Validate", "Download", "Search", "Lookup"}

// IsReadOnly reports whether a method only reads, by EdgeAPI's naming convention.
// FindAndInit* methods create missing configuration rows and are treated as mutations.
func IsReadOnly(method string) bool {
	if strings.HasPrefix(method, "FindAndInit") {
		return false
	}
	for _, p := range readPrefixes {
		if strings.HasPrefix(method, p) {
			return true
		}
	}
	return false
}

// auditTargets summarises the numeric "...Id" fields of a request, which identify what changed.
func auditTargets(body []byte) string {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	parts := []string{}
	for k, v := range obj {
		if !strings.HasSuffix(k, "Id") {
			continue
		}
		if n, ok := v.(float64); ok && n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", k, int64(n)))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// Audit records console mutations and denied permission probes in EdgeAPI's operation log.
func (b *Bridge) Audit(admin *Admin, service, method string, body []byte, ip string, callErr error) {
	if admin == nil {
		return
	}
	forbidden := errors.Is(callErr, ErrForbidden)
	if IsReadOnly(method) && !forbidden {
		return
	}
	level, desc := "info", "控制台 "+service+"."+method
	if len(body) <= 2<<20 {
		if t := auditTargets(body); t != "" {
			desc += " " + t
		}
	}
	switch {
	case forbidden:
		level = "warn"
		desc += " 被拒绝：没有权限"
	case callErr != nil:
		level = "warn"
		desc += " 失败：" + callErr.Error()
	}
	desc = truncateRunes(desc, 1000)
	action := "/api/v1/rpc/" + service + "/" + method

	if b.auditSem != nil {
		select {
		case b.auditSem <- struct{}{}:
		default:
			log.Printf("audit log dropped (queue full): %s", action)
			return
		}
	}
	go func() {
		if b.auditSem != nil {
			defer func() { <-b.auditSem }()
		}
		var err error
		if b.local != nil {
			err = models.SharedLogDAO.CreateLog(nil, "admin", admin.ID, level, desc, action, ip, "", nil)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var signed context.Context
			signed, err = b.ctx(ctx, admin.ID)
			if err == nil {
				_, err = pb.NewLogServiceClient(b.conn()).CreateLog(signed, &pb.CreateLogRequest{Level: level, Description: desc, Action: action, Ip: ip})
			}
		}
		if err != nil {
			log.Printf("audit log: %v", err)
		}
	}()
}
