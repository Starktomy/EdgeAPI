package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
	"github.com/TeaOSLab/EdgeAPI/internal/db/models"
	rpcutils "github.com/TeaOSLab/EdgeAPI/internal/rpc/utils"
	"github.com/TeaOSLab/EdgeAPI/internal/utils/cryptoutils"
	"github.com/TeaOSLab/EdgeCommon/pkg/nodeconfigs"
	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const maxRouterObservationBytes = 256 << 10

var (
	bgpStoreMu sync.RWMutex
	bgpStore   *store.Store
)

// SetBGPStore configures the shared BGP store used by RouterAgentService.
func SetBGPStore(st *store.Store) {
	bgpStoreMu.Lock()
	bgpStore = st
	bgpStoreMu.Unlock()
}

func getBGPStore() *store.Store {
	bgpStoreMu.RLock()
	st := bgpStore
	bgpStoreMu.RUnlock()
	return st
}

type enrollLimiter struct {
	mu       sync.Mutex
	failures map[string]struct {
		count int
		until time.Time
	}
}

func (l *enrollLimiter) blocked(node string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.failures[node]
	return ok && time.Now().Before(e.until) && e.count >= 10
}

func (l *enrollLimiter) fail(node string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil || len(l.failures) > 4096 {
		l.failures = map[string]struct {
			count int
			until time.Time
		}{}
	}
	now := time.Now()
	e := l.failures[node]
	if !now.Before(e.until) {
		e.count = 0
		e.until = now.Add(15 * time.Minute)
	}
	e.count++
	l.failures[node] = e
}

func (l *enrollLimiter) reset(node string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, node)
}

// RouterAgentService provides unified gRPC enrollment and telemetry reporting for
// EdgeNode agents running with role=router or role=both.
type RouterAgentService struct {
	BaseService
	limiter enrollLimiter
}

// EnrollAgent consumes a one-time enrollment token and binds a router agent to EdgeAPI.
func (this *RouterAgentService) EnrollAgent(ctx context.Context, req *pb.EnrollAgentRequest) (*pb.EnrollAgentResponse, error) {
	if req == nil || req.NodeName == "" || req.Token == "" {
		return nil, status.Error(codes.InvalidArgument, "nodeName and token are required")
	}
	role := req.Role
	if role == "" {
		role = "router"
	}
	if role != "router" && role != "both" {
		return nil, status.Error(codes.InvalidArgument, "role must be router or both")
	}
	if !bgp.IsWireGuardKey(req.WireguardPublicKey) || !bgp.IsWireGuardKey(req.ManagementWireguardPublicKey) ||
		req.WireguardPublicKey == req.ManagementWireguardPublicKey {
		return nil, status.Error(codes.InvalidArgument, "invalid or duplicate WireGuard public key")
	}
	if this.limiter.blocked(req.NodeName) {
		return nil, status.Error(codes.ResourceExhausted, "too many failed enrollment attempts")
	}
	st := getBGPStore()
	if st == nil {
		return nil, status.Error(codes.Unavailable, "BGP control plane is not enabled")
	}

	// role=both reuses the co-located EdgeNode's identity, so the request must carry that
	// node's credentials; one credential then serves both planes and the CDN node is linked.
	if role == "both" {
		callerRole, existingUniqueId, numericNodeId, authErr := rpcutils.ValidateRouterOrNode(ctx)
		if authErr != nil || callerRole != rpcutils.UserTypeNode || numericNodeId <= 0 {
			return nil, status.Error(codes.Unauthenticated, "role=both must be enrolled with the existing EdgeNode credentials")
		}
		previous, err := st.EnrollAgentWithAPINode(req.Token, req.NodeName, existingUniqueId, req.WireguardPublicKey, req.ManagementWireguardPublicKey)
		if err != nil {
			this.limiter.fail(req.NodeName)
			return nil, status.Error(codes.Unauthenticated, "invalid or expired enrollment token")
		}
		this.limiter.reset(req.NodeName)
		revokeRouterToken(previous, existingUniqueId)
		if err := st.SetNodeLink(req.NodeName, numericNodeId); err != nil {
			return nil, status.Errorf(codes.Internal, "link CDN node: %v", err)
		}
		st.Audit(req.NodeName, "agent_enrolled", req.NodeName, map[string]any{"role": "both", "cdn_node_id": numericNodeId})
		return &pb.EnrollAgentResponse{
			NodeId:        existingUniqueId,
			Role:          "both",
			InventoryNode: req.NodeName,
		}, nil
	}

	nodeId, err := cryptoutils.RandomHex(32)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to generate nodeId")
	}
	secret, err := cryptoutils.RandomHex(32)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to generate secret")
	}
	previous, err := st.EnrollAgentWithAPINode(req.Token, req.NodeName, nodeId, req.WireguardPublicKey, req.ManagementWireguardPublicKey)
	if err != nil {
		this.limiter.fail(req.NodeName)
		return nil, status.Error(codes.Unauthenticated, "invalid or expired enrollment token")
	}
	this.limiter.reset(req.NodeName)
	if err := models.SharedApiTokenDAO.CreateAPIToken(nil, nodeId, secret, nodeconfigs.NodeRoleRouter); err != nil {
		return nil, status.Errorf(codes.Internal, "create API token: %v", err)
	}
	revokeRouterToken(previous, nodeId)
	st.Audit(req.NodeName, "agent_enrolled", req.NodeName, map[string]any{"role": "router", "api_node_id": nodeId})
	return &pb.EnrollAgentResponse{
		NodeId:        nodeId,
		Secret:        secret,
		Role:          "router",
		InventoryNode: req.NodeName,
	}, nil
}

// revokeRouterToken disables the router credential a re-enrollment replaced. EdgeNode
// credentials (role=both) are left alone: they still serve the CDN plane.
func revokeRouterToken(previous, current string) {
	if previous == "" || previous == current {
		return
	}
	token, err := models.SharedApiTokenDAO.FindEnabledTokenWithNode(nil, previous)
	if err != nil || token == nil || token.Role != string(nodeconfigs.NodeRoleRouter) {
		return
	}
	if _, err := models.SharedApiTokenDAO.DisableApiToken(nil, uint32(token.Id)); err != nil {
		log.Printf("bgp: revoke replaced router credential: %v", err)
	}
}

// ReportRouterObservation ingests a signed telemetry payload from an enrolled router or co-located CDN node.
func (this *RouterAgentService) ReportRouterObservation(ctx context.Context, req *pb.ReportRouterObservationRequest) (*pb.RPCSuccess, error) {
	role, uniqueId, numericNodeId, err := rpcutils.ValidateRouterOrNode(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	if req == nil || len(req.ObservationJSON) == 0 {
		return nil, status.Error(codes.InvalidArgument, "observationJSON is required")
	}
	if len(req.ObservationJSON) > maxRouterObservationBytes {
		return nil, status.Error(codes.InvalidArgument, "observationJSON too large")
	}
	st := getBGPStore()
	if st == nil {
		return nil, status.Error(codes.Unavailable, "BGP control plane is not enabled")
	}

	nodeName, err := st.AgentNodeByAPINodeID(uniqueId)
	if err != nil && numericNodeId > 0 {
		nodeName, err = st.NodeByCDNNodeID(numericNodeId)
	}
	if err != nil || nodeName == "" {
		return nil, status.Error(codes.PermissionDenied, "node is not enrolled with a router identity")
	}

	now := time.Now()
	allowCDNHealthy := role == rpcutils.UserTypeNode
	m, err := bgp.NormalizeObservation(req.ObservationJSON, now, allowCDNHealthy)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	stamped, err := json.Marshal(m)
	if err != nil {
		return nil, errors.New("encode observation failed")
	}
	if err := st.SaveObservation(nodeName, stamped); err != nil {
		return nil, status.Error(codes.Internal, "save observation failed")
	}
	if err := st.AppendSample(nodeName, now, store.SampleOf(m)); err != nil {
		log.Printf("bgp: sample for %s not recorded: %v", nodeName, err)
	}
	st.TouchAgentLastSeen(nodeName)
	return this.Success()
}
