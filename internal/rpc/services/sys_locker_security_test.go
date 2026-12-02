package services

import (
	"context"
	"testing"

	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
)

// An unauthenticated caller must be rejected before it can take or release a lock.
func TestSecuritySysLockerRequiresAdminOrUser(t *testing.T) {
	service := &SysLockerService{}
	if _, err := service.SysLockerLock(context.Background(), &pb.SysLockerLockRequest{Key: "any", TimeoutSeconds: 60}); err == nil {
		t.Fatal("unauthenticated SysLockerLock was accepted")
	}
	if _, err := service.SysLockerUnlock(context.Background(), &pb.SysLockerUnlockRequest{Key: "any"}); err == nil {
		t.Fatal("unauthenticated SysLockerUnlock was accepted")
	}
}
