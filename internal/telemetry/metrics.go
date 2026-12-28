package telemetry

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pqc-api-gateway/internal/crypto"
)

// Sample captures performance metrics for a single handshake run.
type Sample struct {
	Mode               crypto.Mode `json:"mode"`
	Timestamp          time.Time   `json:"timestamp"`
	HandshakeLatencyMs float64     `json:"handshake_latency_ms"`
	ServerPKBytes      int         `json:"server_pk_bytes"`
	SignatureBytes     int         `json:"signature_bytes"`
	ClientReplyBytes   int         `json:"client_reply_bytes"`
	TotalBytes         int         `json:"total_handshake_bytes"`
	HeapAllocKB        uint64      `json:"heap_alloc_kb"`
}

// ModeSummary aggregates benchmark statistics per cryptographic mode.
type ModeSummary struct {
	Mode           crypto.Mode `json:"mode"`
	Samples        int         `json:"samples"`
	AvgLatencyMs   float64     `json:"avg_latency_ms"`
	MinLatencyMs   float64     `json:"min_latency_ms"`
	MaxLatencyMs   float64     `json:"max_latency_ms"`
	AvgPKBytes     int         `json:"avg_pk_bytes"`
	AvgSigBytes    int         `json:"avg_sig_bytes"`
	AvgReplyBytes  int         `json:"avg_reply_bytes"`
	AvgTotalBytes  int         `json:"avg_total_bytes"`
	AvgHeapAllocKB uint64      `json:"avg_heap_alloc_kb"`
}

// Collector stores benchmark samples safely across goroutines.
type Collector struct {
	mu      sync.RWMutex
	samples []Sample
}

// NewCollector creates an empty telemetry collector.
func NewCollector() *Collector {
	return &Collector{
		samples: make([]Sample, 0),
	}
}

// Record appends a new handshake metric sample.
func (c *Collector) Record(s Sample) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.samples = append(c.samples, s)
}

// Summarize computes per-mode aggregate statistics in standard order.
func (c *Collector) Summarize() []ModeSummary {
	c.mu.RLock()
	defer c.mu.RUnlock()

	order := []crypto.Mode{crypto.ModeClassical, crypto.ModeHybrid, crypto.ModeFullPQC}
	grouped := make(map[crypto.Mode][]Sample)
	for _, s := range c.samples {
		grouped[s.Mode] = append(grouped[s.Mode], s)
	}

	var out []ModeSummary
	for _, mode := range order {
		list := grouped[mode]
		if len(list) == 0 {
			continue
		}

		minLat := list[0].HandshakeLatencyMs
		maxLat := list[0].HandshakeLatencyMs
		var sumLat float64
		var sumPK, sumSig, sumReply, sumTotal int
		var sumHeap uint64

		for _, s := range list {
			if s.HandshakeLatencyMs < minLat {
				minLat = s.HandshakeLatencyMs
			}
			if s.HandshakeLatencyMs > maxLat {
				maxLat = s.HandshakeLatencyMs
			}
			sumLat += s.HandshakeLatencyMs
			sumPK += s.ServerPKBytes
			sumSig += s.SignatureBytes
			sumReply += s.ClientReplyBytes
			sumTotal += s.TotalBytes
			sumHeap += s.HeapAllocKB
		}

		n := len(list)
		out = append(out, ModeSummary{
			Mode:           mode,
			Samples:        n,
			AvgLatencyMs:   sumLat / float64(n),
			MinLatencyMs:   minLat,
			MaxLatencyMs:   maxLat,
			AvgPKBytes:     sumPK / n,
			AvgSigBytes:    sumSig / n,
			AvgReplyBytes:  sumReply / n,
			AvgTotalBytes:  sumTotal / n,
			AvgHeapAllocKB: sumHeap / uint64(n),
		})
	}
	return out
}

// FormatReport renders a clean CLI comparison table and ASCII size bar chart.
func (c *Collector) FormatReport() string {
	summaries := c.Summarize()
	if len(summaries) == 0 {
		return "No benchmark samples recorded."
	}

	var b strings.Builder
	b.WriteString("\n=== PQC API Gateway Benchmark Report ===\n")
	b.WriteString(fmt.Sprintf("%-11s | %7s | %9s | %9s | %8s | %8s | %10s | %9s\n",
		"MODE", "RUNS", "AVG (ms)", "MIN (ms)", "PK (B)", "SIG (B)", "REPLY (B)", "TOTAL (B)"))
	b.WriteString(strings.Repeat("-", 92) + "\n")

	maxTotal := 1
	for _, s := range summaries {
		if s.AvgTotalBytes > maxTotal {
			maxTotal = s.AvgTotalBytes
		}
		b.WriteString(fmt.Sprintf("%-11s | %7d | %9.2f | %9.2f | %8d | %8d | %10d | %9d\n",
			s.Mode, s.Samples, s.AvgLatencyMs, s.MinLatencyMs,
			s.AvgPKBytes, s.AvgSigBytes, s.AvgReplyBytes, s.AvgTotalBytes))
	}

	b.WriteString("\nHandshake Byte Overhead Comparison:\n")
	const barWidth = 36
	for _, s := range summaries {
		filled := (s.AvgTotalBytes * barWidth) / maxTotal
		if filled < 1 && s.AvgTotalBytes > 0 {
			filled = 1
		}
		bar := strings.Repeat("#", filled) + strings.Repeat(".", barWidth-filled)
		b.WriteString(fmt.Sprintf("  %-10s [%s] %d B\n", s.Mode, bar, s.AvgTotalBytes))
	}
	return b.String()
}

// ExportJSON writes both raw samples and mode summaries to a JSON file.
func (c *Collector) ExportJSON(path string) error {
	c.mu.RLock()
	samplesCopy := append([]Sample(nil), c.samples...)
	c.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	payload := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"summaries":    c.Summarize(),
		"samples":      samplesCopy,
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

// ExportCSV writes all raw samples to a CSV file for Excel/Python plotting.
func (c *Collector) ExportCSV(path string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	header := []string{
		"timestamp", "mode", "handshake_latency_ms",
		"server_pk_bytes", "signature_bytes", "client_reply_bytes",
		"total_handshake_bytes", "heap_alloc_kb",
	}
	if err := w.Write(header); err != nil {
		return err
	}

	for _, s := range c.samples {
		row := []string{
			s.Timestamp.UTC().Format(time.RFC3339Nano),
			string(s.Mode),
			fmt.Sprintf("%.3f", s.HandshakeLatencyMs),
			fmt.Sprintf("%d", s.ServerPKBytes),
			fmt.Sprintf("%d", s.SignatureBytes),
			fmt.Sprintf("%d", s.ClientReplyBytes),
			fmt.Sprintf("%d", s.TotalBytes),
			fmt.Sprintf("%d", s.HeapAllocKB),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	return nil
}