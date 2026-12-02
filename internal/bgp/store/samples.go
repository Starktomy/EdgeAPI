package store

import (
	"math"
	"sync/atomic"
	"time"
)

// Observation history: one numeric sample per node per minute (the latest report in that
// minute wins), kept for SampleRetention. It feeds the per-node charts; the full latest
// observation stays in bgp_observations.

const (
	SampleRetention = 14 * 24 * time.Hour
	sampleBucket    = 60
)

// Sample is the numeric part of one observation.
type Sample struct {
	BirdOK         bool
	CPU            float64
	Load1          float64
	MemAvailable   int64
	FIB            int64
	BGPEstablished int
	BGPExpected    int
	RxBps          float64
	TxBps          float64
}

var sampleWrites atomic.Uint64

// AppendSample records a sample at time at, pruning expired history every few hundred writes.
func (s *Store) AppendSample(node string, at time.Time, smp Sample) error {
	ts := at.Unix() - at.Unix()%sampleBucket
	_, err := s.db.Exec(`INSERT INTO bgp_observation_samples
		(node,ts,bird_ok,cpu,load1,mem_available,fib,bgp_established,bgp_expected,rx_bps,tx_bps) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE bird_ok=VALUES(bird_ok),cpu=VALUES(cpu),load1=VALUES(load1),mem_available=VALUES(mem_available),
		fib=VALUES(fib),bgp_established=VALUES(bgp_established),bgp_expected=VALUES(bgp_expected),rx_bps=VALUES(rx_bps),tx_bps=VALUES(tx_bps)`,
		node, ts, smp.BirdOK, smp.CPU, smp.Load1, smp.MemAvailable, smp.FIB, smp.BGPEstablished, smp.BGPExpected, smp.RxBps, smp.TxBps)
	if err == nil && sampleWrites.Add(1)%500 == 0 {
		_, _ = s.db.Exec(`DELETE FROM bgp_observation_samples WHERE ts < ?`, time.Now().Add(-SampleRetention).Unix())
	}
	return err
}

// SeriesPoint aggregates the samples of one bucket: averages for load and traffic, the worst
// value for memory headroom and iBGP sessions, and the share of samples with BIRD verifiable.
type SeriesPoint struct {
	T              int64   `json:"t"`
	CPU            float64 `json:"cpu"`
	Load1          float64 `json:"load1"`
	MemAvailable   int64   `json:"mem_available"`
	FIB            float64 `json:"fib"`
	BGPEstablished int     `json:"bgp_established"`
	BGPExpected    int     `json:"bgp_expected"`
	RxBps          float64 `json:"rx_bps"`
	TxBps          float64 `json:"tx_bps"`
	BirdOK         float64 `json:"bird_ok"`
}

// Series returns bucketed samples of a node since from, oldest first. Buckets without samples
// are absent; the caller decides how to show the gap.
func (s *Store) Series(node string, from time.Time, step time.Duration) ([]SeriesPoint, error) {
	sec := int64(step.Seconds())
	if sec < sampleBucket {
		sec = sampleBucket
	}
	rows, err := s.db.Query(`SELECT (ts DIV ?)*? AS b, AVG(cpu), AVG(load1), MIN(mem_available), AVG(fib),
		MIN(bgp_established), MAX(bgp_expected), AVG(rx_bps), AVG(tx_bps), AVG(bird_ok)
		FROM bgp_observation_samples WHERE node=? AND ts>=? GROUP BY b ORDER BY b`, sec, sec, node, from.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SeriesPoint{}
	for rows.Next() {
		var p SeriesPoint
		if err := rows.Scan(&p.T, &p.CPU, &p.Load1, &p.MemAvailable, &p.FIB, &p.BGPEstablished, &p.BGPExpected, &p.RxBps, &p.TxBps, &p.BirdOK); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func numField(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

// SampleOf extracts a numeric Sample from a normalized observation map.
func SampleOf(m map[string]any) Sample {
	ok, _ := m["bird_ok"].(bool)
	return Sample{
		BirdOK:         ok,
		CPU:            numField(m, "cpu_percent"),
		Load1:          numField(m, "load1"),
		MemAvailable:   int64(numField(m, "mem_available_bytes")),
		FIB:            int64(numField(m, "fib_routes")),
		BGPEstablished: int(numField(m, "bgp_established")),
		BGPExpected:    int(numField(m, "bgp_expected")),
		RxBps:          numField(m, "rx_bps"),
		TxBps:          numField(m, "tx_bps"),
	}
}
