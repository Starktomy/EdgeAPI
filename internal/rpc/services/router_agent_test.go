package services

import (
	"context"
	"encoding/base64"
	"testing"

	rpcutils "github.com/TeaOSLab/EdgeAPI/internal/rpc/utils"
	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRouterAgentEnrollRejectsInvalidInput(t *testing.T) {
	svc := &RouterAgentService{}
	good1 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good2Bytes := make([]byte, 32)
	good2Bytes[0] = 1
	good2 := base64.StdEncoding.EncodeToString(good2Bytes)

	cases := []*pb.EnrollAgentRequest{
		nil,
		{Token: "tok", NodeName: "", WireguardPublicKey: good1, ManagementWireguardPublicKey: good2},
		{Token: "", NodeName: "node-a", WireguardPublicKey: good1, ManagementWireguardPublicKey: good2},
		{Token: "tok", NodeName: "node-a", Role: "edge", WireguardPublicKey: good1, ManagementWireguardPublicKey: good2},
		{Token: "tok", NodeName: "node-a", WireguardPublicKey: "bad", ManagementWireguardPublicKey: good2},
		{Token: "tok", NodeName: "node-a", WireguardPublicKey: good1, ManagementWireguardPublicKey: good1},
	}
	for i, req := range cases {
		_, err := svc.EnrollAgent(context.Background(), req)
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("case %d: code=%v err=%v, want InvalidArgument", i, status.Code(err), err)
		}
	}
}

func TestRouterAgentReportRequiresAuth(t *testing.T) {
	svc := &RouterAgentService{}
	_, err := svc.ReportRouterObservation(context.Background(), &pb.ReportRouterObservationRequest{
		ObservationJSON: []byte(`{"bird_ok":true}`),
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated report code=%v err=%v", status.Code(err), err)
	}
	_, err = svc.ReportRouterObservation(rpcutils.NewPlainContext(rpcutils.UserTypeAdmin, 1), &pb.ReportRouterObservationRequest{
		ObservationJSON: []byte(`{"bird_ok":true}`),
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("admin plain context must not call ReportRouterObservation: code=%v err=%v", status.Code(err), err)
	}
}

func TestUpdateNodeLoginNilGuard(t *testing.T) {
	svc := &NodeService{}
	_, err := svc.UpdateNodeLogin(rpcutils.NewPlainContext(rpcutils.UserTypeAdmin, 1), &pb.UpdateNodeLoginRequest{})
	if err == nil {
		t.Fatal("expected error for nil nodeLogin")
	}
}
