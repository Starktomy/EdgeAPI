package cpbridge

import (
	"context"
	"encoding/json"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/db/models"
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

type cdnEntry struct {
	node *CDNNode
	at   time.Time
}

// CDNNodes looks up nodes as the system identity. In local mode it queries EdgeAPI's
// NodeDAO directly; in remote mode it caches results for 30 seconds per Bridge.
func (b *Bridge) CDNNodes(ctx context.Context, ids []int64) map[int64]*CDNNode {
	out := map[int64]*CDNNode{}
	if len(ids) == 0 {
		return out
	}
	if b.local != nil {
		now := time.Now().Unix()
		for _, id := range ids {
			node, err := models.SharedNodeDAO.FindEnabledNode(nil, id)
			if err != nil || node == nil {
				continue
			}
			out[id] = buildCDNNode(id, node.Name, node.IsOn, node.Status, now)
		}
		return out
	}

	sys, err := b.ctx(ctx, 0)
	if err != nil {
		return out
	}
	client := pb.NewNodeServiceClient(b.conn())
	now := time.Now()
	for _, id := range ids {
		b.cdnMu.Lock()
		e, ok := b.cdnCache[id]
		b.cdnMu.Unlock()
		if ok && now.Sub(e.at) < 30*time.Second {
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
			n = buildCDNNode(id, resp.Node.Name, resp.Node.IsOn, resp.Node.StatusJSON, now.Unix())
			out[id] = n
		}
		b.cdnMu.Lock()
		if len(b.cdnCache) > 4096 {
			b.cdnCache = map[int64]cdnEntry{}
		}
		b.cdnCache[id] = cdnEntry{node: n, at: now}
		b.cdnMu.Unlock()
	}
	return out
}

func buildCDNNode(id int64, name string, isOn bool, statusJSON []byte, now int64) *CDNNode {
	var st struct {
		IsActive  bool  `json:"isActive"`
		UpdatedAt int64 `json:"updatedAt"`
	}
	_ = json.Unmarshal(statusJSON, &st)
	fresh := st.UpdatedAt > 0 && now-st.UpdatedAt <= 60
	return &CDNNode{
		ID:       id,
		Name:     name,
		IsOn:     isOn,
		Healthy:  isOn && st.IsActive && fresh,
		Reported: st.UpdatedAt,
	}
}
