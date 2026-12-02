// Command edge-router is the minimal router-role agent: it enrolls with a one-time token
// to obtain a node secret, then periodically reports parsed BIRD observations to the
// control plane over the authenticated agent channel. It does NOT yet apply BIRD/WireGuard
// config — that (safety-critical) half is gated until lab validation, per the program plan.
//
// Usage:
//
//	edge-router enroll --api URL --node NAME --token TOKEN [--secret-file PATH] [--wg-key PATH] [--mgmt-wg-key PATH]
//	edge-router run    --api URL --node NAME [--secret-file PATH] [--interval 15s] [--once] [--demo]
//
// run reports CPU, memory, load, interface rates, FIB size and BIRD protocol/OSPF/BFD state.
// Without birdc it reports BIRD as not verifiable; --demo substitutes a built-in sample and
// marks the report as demo data.
//
// The node secret is read from --secret-file (default ./node.secret) or EDGE_NODE_SECRET.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
)

const agentVersion = "0.2.0"

// observation is one report. The control plane stamps received_at itself on arrival, so a
// wrong clock here cannot make stale data look fresh.
type observation struct {
	AgentVersion             string                   `json:"agent_version"`
	Demo                     bool                     `json:"demo,omitempty"`
	ManagementReachable      bool                     `json:"management_reachable"`
	BirdOK                   bool                     `json:"bird_ok"`
	MemAvailableBytes        int64                    `json:"mem_available_bytes"` // 0 = unknown, which fails the memory gate
	MemTotalBytes            int64                    `json:"mem_total_bytes"`
	CPUPercent               float64                  `json:"cpu_percent"`
	Load1                    float64                  `json:"load1"`
	UptimeSeconds            float64                  `json:"uptime_seconds"`
	FIBRoutes                int64                    `json:"fib_routes"`
	BGPEstablished           int                      `json:"bgp_established"`
	BGPExpected              int                      `json:"bgp_expected"`
	RxBps                    float64                  `json:"rx_bps"`
	TxBps                    float64                  `json:"tx_bps"`
	Interfaces               map[string]ifaceRate     `json:"interfaces"`
	SourceSnapshotAgeSeconds float64                  `json:"source_snapshot_age_seconds"`
	Protocols                []bgp.ProtocolEntry      `json:"protocols"`
	OSPF                     []bgp.OSPFNeighbor       `json:"ospf"`
	BFD                      []bgp.BFDSession         `json:"bfd"`
}

type ifaceRate struct {
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: edge-router <enroll|run> [flags]")
	}
	switch os.Args[1] {
	case "enroll":
		enroll(os.Args[2:])
	case "run":
		run(os.Args[2:])
	default:
		log.Fatalf("unknown command %q (want enroll|run)", os.Args[1])
	}
}

func enroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	api := fs.String("api", env("EDGE_CP_API", "http://127.0.0.1:8096"), "control-plane base URL")
	node := fs.String("node", os.Getenv("EDGE_NODE_NAME"), "node name")
	tok := fs.String("token", os.Getenv("EDGE_ENROLL_TOKEN"), "one-time enrollment token")
	secretFile := fs.String("secret-file", "node.secret", "where to write the node secret")
	wgKey := fs.String("wg-key", "backbone.key", "backbone WireGuard private key (reused if present, else generated)")
	mgmtKey := fs.String("mgmt-wg-key", "management.key", "management WireGuard private key (reused if present, else generated)")
	_ = fs.Parse(args)
	if *node == "" || *tok == "" {
		log.Fatal("enroll requires --node and --token")
	}
	// WireGuard keys are created (or read) here; only the public halves leave the node.
	wgPub, err := wireguardKey(*wgKey)
	if err != nil {
		log.Fatalf("backbone key: %v", err)
	}
	mgmtPub, err := wireguardKey(*mgmtKey)
	if err != nil {
		log.Fatalf("management key: %v", err)
	}
	body, _ := json.Marshal(map[string]string{
		"token": *tok, "node": *node, "wireguard_public_key": wgPub, "management_wireguard_public_key": mgmtPub,
	})
	var out struct {
		NodeSecret string `json:"node_secret"`
		Detail     string `json:"detail"`
	}
	if err := postJSON(*api+"/api/v1/agent/enroll", "", "", body, &out); err != nil {
		log.Fatalf("enroll failed: %v", err)
	}
	if out.NodeSecret == "" {
		log.Fatalf("enroll rejected: %s", out.Detail)
	}
	if err := os.WriteFile(*secretFile, []byte(out.NodeSecret), 0o600); err != nil {
		log.Fatalf("write secret: %v", err)
	}
	log.Printf("enrolled node %s; secret written to %s (0600)", *node, *secretFile)
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	api := fs.String("api", env("EDGE_CP_API", "http://127.0.0.1:8096"), "control-plane base URL")
	node := fs.String("node", os.Getenv("EDGE_NODE_NAME"), "node name")
	secretFile := fs.String("secret-file", "node.secret", "node secret file")
	interval := fs.Duration("interval", 15*time.Second, "report interval")
	once := fs.Bool("once", os.Getenv("EDGE_AGENT_ONCE") == "1", "report a single observation and exit")
	demo := fs.Bool("demo", os.Getenv("EDGE_AGENT_DEMO") == "1", "report a built-in BIRD sample when birdc is unavailable (never on a real router)")
	_ = fs.Parse(args)
	secret := os.Getenv("EDGE_NODE_SECRET")
	if secret == "" {
		data, err := os.ReadFile(*secretFile)
		if err != nil {
			log.Fatalf("no node secret: set EDGE_NODE_SECRET or enroll first (%v)", err)
		}
		secret = strings.TrimSpace(string(data))
	}
	if *node == "" {
		log.Fatal("run requires --node")
	}
	c := &collector{demo: *demo}
	c.sample() // baseline for the first CPU and traffic rates
	time.Sleep(time.Second)
	report := func() {
		obs := c.collect()
		body, _ := json.Marshal(obs)
		if err := postObservation(*api, *node, secret, body); err != nil {
			log.Printf("report failed: %v", err)
			return
		}
		log.Printf("reported: bird_ok=%v bgp=%d/%d fib=%d mem=%dMiB cpu=%.1f%% rx=%.0fbps tx=%.0fbps", obs.BirdOK, obs.BGPEstablished, obs.BGPExpected, obs.FIBRoutes, obs.MemAvailableBytes/1048576, obs.CPUPercent, obs.RxBps, obs.TxBps)
	}
	report()
	if *once {
		return
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for range ticker.C {
		report()
	}
}

// collector keeps the previous CPU and interface counters so each report carries rates over
// the interval since the last one.
type collector struct {
	demo    bool
	at      time.Time
	cpuBusy uint64
	cpuAll  uint64
	ifaces  map[string][2]uint64
}

func (c *collector) sample() (busy, all uint64, ifaces map[string][2]uint64, at time.Time) {
	busy, all = cpuTimes()
	ifaces = netDev()
	at = time.Now()
	c.cpuBusy, c.cpuAll, c.ifaces, c.at = busy, all, ifaces, at
	return
}

// collect gathers an observation from the local system. Anything that cannot be read is
// reported as unknown (zero or false), never as healthy.
func (c *collector) collect() observation {
	prevBusy, prevAll, prevIfaces, prevAt := c.cpuBusy, c.cpuAll, c.ifaces, c.at
	busy, all, ifaces, at := c.sample()
	obs := observation{AgentVersion: agentVersion, ManagementReachable: true, Interfaces: map[string]ifaceRate{}}
	obs.MemAvailableBytes, obs.MemTotalBytes = memInfo()
	obs.FIBRoutes = fibRoutes()
	obs.Load1, obs.UptimeSeconds = loadAndUptime()
	if all > prevAll && busy >= prevBusy {
		obs.CPUPercent = float64(busy-prevBusy) / float64(all-prevAll) * 100
	}
	if secs := at.Sub(prevAt).Seconds(); secs > 0 {
		for name, cur := range ifaces {
			prev, ok := prevIfaces[name]
			if !ok || cur[0] < prev[0] || cur[1] < prev[1] { // new interface or counter reset
				continue
			}
			rate := ifaceRate{RxBps: float64(cur[0]-prev[0]) * 8 / secs, TxBps: float64(cur[1]-prev[1]) * 8 / secs}
			obs.Interfaces[name] = rate
			obs.RxBps += rate.RxBps
			obs.TxBps += rate.TxBps
		}
	}

	output, err := exec.Command("birdc", "-r", "show", "protocols", "all").Output()
	switch {
	case err == nil && len(output) > 0:
		obs.BirdOK = true
		obs.Protocols = bgp.ParseProtocols(string(output))
	case c.demo:
		obs.Demo, obs.BirdOK = true, true
		obs.Protocols = bgp.ParseProtocols(sampleProtocols)
	}
	if obs.BirdOK && !obs.Demo {
		if ospf, err := exec.Command("birdc", "-r", "show", "ospf", "neighbors").Output(); err == nil {
			obs.OSPF = bgp.ParseNeighbors(string(ospf))
		}
		if bfd, err := exec.Command("birdc", "-r", "show", "bfd", "sessions").Output(); err == nil {
			obs.BFD = bgp.ParseBFD(string(bfd))
		}
	}
	for _, p := range obs.Protocols {
		if p.Type == "BGP" && strings.HasPrefix(p.Name, "ibgp") {
			obs.BGPExpected++
			if p.Established {
				obs.BGPEstablished++
			}
		}
	}
	return obs
}

var meminfoRe = regexp.MustCompile(`(?m)^(MemAvailable|MemTotal):\s+(\d+) kB`)

func memInfo() (available, total int64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	for _, m := range meminfoRe.FindAllStringSubmatch(string(data), -1) {
		kb, _ := strconv.ParseInt(m[2], 10, 64)
		if m[1] == "MemAvailable" {
			available = kb * 1024
		} else {
			total = kb * 1024
		}
	}
	return available, total
}

// cpuTimes returns busy and total jiffies from the aggregate line of /proc/stat.
func cpuTimes() (busy, all uint64) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0
	}
	for i, f := range fields[1:] {
		v, _ := strconv.ParseUint(f, 10, 64)
		all += v
		if i != 3 && i != 4 { // idle, iowait
			busy += v
		}
	}
	return busy, all
}

// netDev returns cumulative rx/tx bytes per interface, loopback excluded.
func netDev() map[string][2]uint64 {
	out := map[string][2]uint64{}
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "lo" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		out[name] = [2]uint64{rx, tx}
	}
	return out
}

func loadAndUptime() (load1, uptime float64) {
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(data)); len(f) > 0 {
			load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(data)); len(f) > 0 {
			uptime, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	return load1, uptime
}

func fibRoutes() int64 {
	data, err := os.ReadFile("/proc/net/rt6_stats")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 4 {
		return 0
	}
	v, _ := strconv.ParseInt(fields[3], 16, 64)
	return v
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// wireguardKey returns the public key for the X25519 private key in path, creating the file
// (mode 0600, wg genkey format) when it does not exist yet.
func wireguardKey(path string) (string, error) {
	var priv *ecdh.PrivateKey
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		raw, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if decodeErr != nil || len(raw) != 32 {
			return "", fmt.Errorf("%s is not a WireGuard private key", path)
		}
		if priv, err = ecdh.X25519().NewPrivateKey(raw); err != nil {
			return "", err
		}
	case errors.Is(err, os.ErrNotExist):
		if priv, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			return "", err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", err
		}
		_, werr := f.WriteString(base64.StdEncoding.EncodeToString(priv.Bytes()) + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return "", werr
		}
	default:
		return "", err
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func postJSON(url, nodeName, nodeSecret string, body []byte, out any) error {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if nodeName != "" {
		req.Header.Set("X-Node-Name", nodeName)
		req.Header.Set("X-Node-Secret", nodeSecret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return nil
}

func postObservation(api, node, secret string, body []byte) error {
	return postJSON(api+"/api/v1/agent/observations", node, secret, body, nil)
}

const sampleProtocols = `BIRD 2.0.12 ready.
device1    Device     ---        up     2026-11-07 10:00:00
transit_v6 BGP        ---        up     2026-11-07 10:00:02  Established
  BGP state:          Established
    Neighbor address: 2001:db8:ff::1
    Neighbor AS:      65010
    Routes:         251000 imported, 3 exported
ibgp_core_lasvegas BGP ---       up     2026-11-07 10:00:03  Established
  BGP state:          Established
ibgp_core_dartnode BGP ---       up     2026-11-07 10:00:03  Established
  BGP state:          Established
backbone_igp OSPF     backbone6  up     2026-11-07 10:00:04
`
