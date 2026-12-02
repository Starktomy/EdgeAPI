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

	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
)

var readPrefixes = []string{"Find", "List", "Count", "Check", "Exist", "Read", "Compose", "Sum", "Validate", "Download", "Search", "Lookup"}

// IsReadOnly reports whether a method only reads, by EdgeAPI's naming convention.
func IsReadOnly(method string) bool {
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

// Audit records a console change in EdgeAPI's operation log as the admin who made it, as
// EdgeAdmin did for every action. It runs in the background and never fails the request.
func (b *Bridge) Audit(admin *Admin, service, method string, body []byte, ip string, callErr error) {
	if admin == nil || IsReadOnly(method) {
		return
	}
	level, desc := "info", "控制台 "+service+"."+method
	if t := auditTargets(body); t != "" {
		desc += " " + t
	}
	switch {
	case errors.Is(callErr, ErrForbidden):
		level = "warn"
		desc += " 被拒绝：没有权限"
	case callErr != nil:
		level = "warn"
		desc += " 失败：" + callErr.Error()
	}
	if len(desc) > 1000 {
		desc = desc[:1000]
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		signed, err := b.ctx(ctx, admin.ID)
		if err == nil {
			_, err = pb.NewLogServiceClient(b.conn()).CreateLog(signed, &pb.CreateLogRequest{Level: level, Description: desc, Action: "/api/v1/rpc/" + service + "/" + method, Ip: ip})
		}
		if err != nil {
			log.Printf("audit log: %v", err)
		}
	}()
}
