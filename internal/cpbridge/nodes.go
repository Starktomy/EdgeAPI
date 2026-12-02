package cpbridge

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeCommon/pkg/rpc/pb"
)

// CDNNode is the health of an EdgeNode as the BGP side needs it for co-located routers.
type CDNNode struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Healthy  bool   `json:"healthy"`
	IsOn     bool   `json:"is_on"`
	Reported int64  `json:"reported_at"`
}

var (
	cdnMu    sync.Mutex
	cdnCache = map[int64]cdnEntry{}
)

type cdnEntry struct {
	node *CDNNode
	at   time.Time
}

// CDNNodes looks up nodes as the system identity, cached for 30 seconds. A node is healthy when
// it is enabled and its last status report is active and at most 60 seconds old (EdgeAdmin's
// online rule). Unknown or deleted ids are omitted.
func (b *Bridge) CDNNodes(ctx context.Context, ids []int64) map[int64]*CDNNode {
	out := map[int64]*CDNNode{}
	sys, err := b.ctx(ctx, 0)
	if err != nil {
		return out
	}
	client := pb.NewNodeServiceClient(b.conn())
	for _, id := range ids {
		cdnMu.Lock()
		e, ok := cdnCache[id]
		cdnMu.Unlock()
		if ok && time.Since(e.at) < 30*time.Second {
			if e.node != nil {
				out[id] = e.node
			}
			continue
		}
		resp, err := client.FindEnabledNode(sys, &pb.FindEnabledNodeRequest{NodeId: id})
		if err != nil {
			continue
		}
		var n *CDNNode
		if resp.Node != nil {
			var st struct {
				IsActive  bool  `json:"isActive"`
				UpdatedAt int64 `json:"updatedAt"`
			}
			_ = json.Unmarshal(resp.Node.StatusJSON, &st)
			fresh := st.UpdatedAt > 0 && time.Now().Unix()-st.UpdatedAt <= 60
			n = &CDNNode{ID: id, Name: resp.Node.Name, IsOn: resp.Node.IsOn, Healthy: resp.Node.IsOn && st.IsActive && fresh, Reported: st.UpdatedAt}
			out[id] = n
		}
		cdnMu.Lock()
		cdnCache[id] = cdnEntry{node: n, at: time.Now()}
		cdnMu.Unlock()
	}
	return out
}
