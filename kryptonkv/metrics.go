package kryptonkv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics collector global storage
var metricsCollector *SimpleMetricsCollector = nil
var collectorMu sync.RWMutex

// MetricsCollector interface for pluggable metrics implementation
type MetricsCollector interface {
	// Database operations
	RecordOperation(ctx context.Context, op string, dbName string, duration time.Duration, success bool)
	RecordDatabaseCreated(dbName string)
	RecordDatabaseDeleted(dbName string)

	// Key operations
	RecordKeyRotation(sourceFile string, targetFile string, itemCount int)
	RecordEncryptionError(reason string)

	// System metrics
	RecordMemoryUsage(bytesUsed uint64)
	RecordGCStats(gcCount uint32, pauseTime time.Duration)

	// Latency tracking
	RecordLatency(ctx context.Context, operation string, duration time.Duration)

	// Close the collector and flush remaining metrics
	Close() error
}

// NoOpMetricsCollector is a no-op implementation for when metrics are disabled
type NoOpMetricsCollector struct{}

func (n *NoOpMetricsCollector) RecordOperation(ctx context.Context, op string, dbName string, duration time.Duration, success bool) {
	// No-op
}

func (n *NoOpMetricsCollector) RecordDatabaseCreated(dbName string)                            {}
func (n *NoOpMetricsCollector) RecordDatabaseDeleted(dbName string)                            {}
func (n *NoOpMetricsCollector) RecordKeyRotation(sourceFile, targetFile string, itemCount int) {}
func (n *NoOpMetricsCollector) RecordEncryptionError(reason string)                            {}
func (n *NoOpMetricsCollector) RecordMemoryUsage(bytesUsed uint64)                             {}
func (n *NoOpMetricsCollector) RecordGCStats(gcCount uint32, pauseTime time.Duration)          {}
func (n *NoOpMetricsCollector) RecordLatency(ctx context.Context, operation string, duration time.Duration) {
}
func (n *NoOpMetricsCollector) Close() error { return nil }

// latencyRingSize bounds how many recent latency samples are kept for
// percentile calculation. Older samples are overwritten in place, so
// percentiles reflect the most recent window rather than the entire
// process lifetime (the mean, tracked separately via a running sum/count,
// does cover the entire lifetime).
const latencyRingSize = 1024

// latencyStats tracks an exact running mean (via atomic sum/count) plus a
// bounded recent-sample window used to estimate p50/p95/p99. It avoids an
// external histogram dependency at the cost of percentiles being windowed
// rather than exact-over-all-time.
type latencyStats struct {
	count atomic.Uint64
	sum   atomic.Uint64 // nanoseconds
	last  atomic.Int64  // nanoseconds of the most recently recorded sample

	mu      sync.Mutex
	samples [latencyRingSize]int64
	next    int
	filled  bool
}

func (l *latencyStats) record(d time.Duration) {
	ns := d.Nanoseconds()
	l.count.Add(1)
	l.sum.Add(uint64(ns))
	l.last.Store(ns)

	l.mu.Lock()
	l.samples[l.next] = ns
	l.next++
	if l.next == latencyRingSize {
		l.next = 0
		l.filled = true
	}
	l.mu.Unlock()
}

func (l *latencyStats) mean() time.Duration {
	c := l.count.Load()
	if c == 0 {
		return 0
	}
	return time.Duration(l.sum.Load() / c)
}

// percentiles returns the p50, p95, and p99 latency over the current sample
// window using nearest-rank interpolation.
func (l *latencyStats) percentiles() (p50, p95, p99 time.Duration) {
	l.mu.Lock()
	n := l.next
	if l.filled {
		n = latencyRingSize
	}
	if n == 0 {
		l.mu.Unlock()
		return 0, 0, 0
	}
	snapshot := make([]int64, n)
	copy(snapshot, l.samples[:n])
	l.mu.Unlock()

	sort.Slice(snapshot, func(i, j int) bool { return snapshot[i] < snapshot[j] })
	rank := func(p float64) time.Duration {
		idx := int(p * float64(len(snapshot)-1))
		return time.Duration(snapshot[idx])
	}
	return rank(0.50), rank(0.95), rank(0.99)
}

// SimpleMetricsCollector provides basic in-memory metrics tracking with counters and timers
type SimpleMetricsCollector struct {
	// Operation counters (atomic for thread safety)
	opsCreated atomic.Uint64
	opsRead    atomic.Uint64
	opsWrite   atomic.Uint64
	opsDelete  atomic.Uint64
	opsError   atomic.Uint64

	// Database lifecycle
	dbCount atomic.Int64

	// Latency tracking: exact mean plus windowed p50/p95/p99.
	latency latencyStats

	// Startup time for uptime calculation
	startTime time.Time
}

// NewSimpleMetricsCollector returns a SimpleMetricsCollector with its uptime
// clock started at the current time.
func NewSimpleMetricsCollector() *SimpleMetricsCollector {
	return &SimpleMetricsCollector{
		startTime: time.Now(),
	}
}

// Every method of SimpleMetricsCollector does nothing on a nil receiver: the package's
// collector is nil until Startup makes one, and a call before it (CreateDatabase on a
// store that was never started) dereferenced it (review round 8, L2).

func (m *SimpleMetricsCollector) RecordOperation(ctx context.Context, op string, dbName string, duration time.Duration, success bool) {
	if m == nil {
		return
	}
	m.latency.record(duration)

	switch op {
	case "create":
		m.opsCreated.Add(1)
	case "read":
		m.opsRead.Add(1)
	case "write", "insert":
		m.opsWrite.Add(1)
	case "delete":
		m.opsDelete.Add(1)
	}
	// A failed read, write or delete is an error as well as an attempt: only the
	// operations that have no counter of their own used to be counted as errors, so the
	// figure left out the failures that matter most (review round 8, L3).
	if !success {
		m.opsError.Add(1)
	}
}

func (m *SimpleMetricsCollector) RecordDatabaseCreated(dbName string) {
	if m == nil {
		return
	}
	m.dbCount.Add(1)
}

func (m *SimpleMetricsCollector) RecordDatabaseDeleted(dbName string) {
	if m == nil {
		return
	}
	m.dbCount.Add(-1)
}

func (m *SimpleMetricsCollector) RecordKeyRotation(sourceFile, targetFile string, itemCount int) {
	// Track rotation events in production with external metrics system
}

func (m *SimpleMetricsCollector) RecordEncryptionError(reason string) {
	if m == nil {
		return
	}
	m.opsError.Add(1)
}

func (m *SimpleMetricsCollector) RecordMemoryUsage(bytesUsed uint64)                    {}
func (m *SimpleMetricsCollector) RecordGCStats(gcCount uint32, pauseTime time.Duration) {}
func (m *SimpleMetricsCollector) RecordLatency(ctx context.Context, operation string, duration time.Duration) {
	if m == nil {
		return
	}
	m.latency.record(duration)
}

func (m *SimpleMetricsCollector) Close() error { return nil }

// Metrics provides read-only access to current metrics state
type Metrics struct {
	TotalOperations uint64        `json:"total_operations"`
	Created         uint64        `json:"created"`
	Reads           uint64        `json:"reads"`
	Writes          uint64        `json:"writes"`
	Deletes         uint64        `json:"deletes"`
	Errors          uint64        `json:"errors"`
	DatabasesActive int64         `json:"databases_active"`
	MeanLatency     time.Duration `json:"mean_latency"`
	P50Latency      time.Duration `json:"p50_latency"`
	P95Latency      time.Duration `json:"p95_latency"`
	P99Latency      time.Duration `json:"p99_latency"`
	Uptime          time.Duration `json:"uptime"`
}

// GetMetrics returns current metrics snapshot
func (m *SimpleMetricsCollector) GetMetrics() Metrics {
	if m == nil {
		return Metrics{}
	}
	p50, p95, p99 := m.latency.percentiles()
	return Metrics{
		TotalOperations: m.opsCreated.Load() + m.opsRead.Load() +
			m.opsWrite.Load() + m.opsDelete.Load(),
		Created:         m.opsCreated.Load(),
		Reads:           m.opsRead.Load(),
		Writes:          m.opsWrite.Load(),
		Deletes:         m.opsDelete.Load(),
		Errors:          m.opsError.Load(),
		DatabasesActive: m.dbCount.Load(),
		MeanLatency:     m.latency.mean(),
		P50Latency:      p50,
		P95Latency:      p95,
		P99Latency:      p99,
		Uptime:          time.Since(m.startTime),
	}
}

// GetMetricsCollector returns the global metrics collector instance
func GetMetricsCollector() MetricsCollector {
	collectorMu.RLock()
	defer collectorMu.RUnlock()
	if metricsCollector == nil {
		// Not `return metricsCollector`: that would wrap a nil *SimpleMetricsCollector
		// in a non-nil interface, which every caller's `!= nil` check then passes.
		return nil
	}
	return metricsCollector
}

// activeMetrics is the package's collector, read under the lock that SetMetricsCollector
// and Startup write it under. It is nil before Startup, and every method of the
// collector accepts that.
func activeMetrics() *SimpleMetricsCollector {
	collectorMu.RLock()
	defer collectorMu.RUnlock()
	return metricsCollector
}

// SetMetricsCollector sets the global metrics collector instance
func SetMetricsCollector(collector *SimpleMetricsCollector) {
	collectorMu.Lock()
	defer collectorMu.Unlock()
	metricsCollector = collector
}

// errShutdownBusy is wrapped by Shutdown's error when database connections were
// still in use when its time ran out and were left open rather than closed
// under their users.
var errShutdownBusy = errors.New("database connections still in use at shutdown")

// started reports whether Startup has run far enough to have a meta database.
func started() bool {
	return loadMetaIdent().path != ""
}

// Shutdown closes all resources in the correct order with timeout support.
//
// It waits for operations already running to finish: the connection pool is
// closed only once nothing holds a reference to any database. If timeout
// elapses first, connections still in use are left open — closing them would
// fail or corrupt the operations using them — and the error says how many.
// Idle ones are closed either way. Safe to call without Startup (it then has
// nothing to flush or close) and more than once.
func Shutdown(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var busy atomic.Int64
	shutdownWG.Add(1)
	go func() {
		defer shutdownWG.Done()

		log.Println("Initiating graceful shutdown...")

		// Step 1: Stop accepting new connections
		atomic.StoreInt32(&shutdownFlag, 1)
		log.Println("[1/4] Shutdown flag set - no new operations accepted")

		// Step 2: Flush in-flight metrics
		m := GetMetricsCollector()
		if m != nil {
			if closer, ok := m.(io.Closer); ok {
				err := closer.Close()
				if err != nil {
					log.Printf("Warning closing metrics collector: %v\n", err)
				}
			}
		}
		log.Println("[2/4] Metrics flushed")

		// Step 3: Write final state while the pool is still open. This must happen
		// BEFORE closing the pool — otherwise writeShutdownEvent reopens the meta DB on a
		// pool whose context is already cancelled, leaking a connection that never
		// gets closed before exit (M2). With no Startup there is no meta DB to write to.
		if started() {
			writeShutdownEvent(ctx)
			log.Println("[3/4] Final state written")
		} else {
			log.Println("[3/4] Storage was never started - no final state to write")
		}

		// Step 4: Close the pool last, once nothing is using it.
		globalStateMu.RLock()
		pool := connectionPool
		globalStateMu.RUnlock()

		if pool != nil {
			if n := pool.CloseWhenIdle(ctx); n > 0 {
				busy.Store(int64(n))
				log.Printf("[4/4] %d database connection(s) still in use - left open, idle ones closed", n)
			} else {
				log.Println("[4/4] Connection pool closed - all resources released")
			}
		}
	}()

	// Wait for shutdown to complete or timeout
	done := make(chan struct{})
	go func() {
		shutdownWG.Wait()
		close(done)
	}()

	select {
	case <-done:
		if n := busy.Load(); n > 0 {
			return fmt.Errorf("%w: %d left open after %v", errShutdownBusy, n, timeout)
		}
		log.Println("Graceful shutdown completed successfully")
		return nil
	case <-ctx.Done():
		log.Printf("Shutdown timeout after %v\n", timeout)
		return ctx.Err()
	}
}

// writeShutdownEvent logs the shutdown event for audit trail
func writeShutdownEvent(ctx context.Context) {
	globalStateMu.RLock()
	defer globalStateMu.RUnlock()

	if metaStorage.rotatingKey.Load() {
		log.Println("Cannot write shutdown event during key rotation")
		return
	}

	now := time.Now().UnixMilli()
	event := Event{
		Type:    EventTypeConfigChange,
		Comment: "System shutdown",
		TStamp:  now,
	}

	metaPath, metaKey := metaPathAndKey()
	pool := GetConnectionPool()
	db, err := pool.Get(metaPath, metaKey)
	if err != nil {
		log.Printf("Warning: could not open meta database for shutdown event: %v\n", err)
		return
	}
	defer pool.Release(metaPath)

	key := eventKey(now)
	value, _ := json.Marshal(event)
	err = setDbEntry([]byte(key), value, db)
	if err != nil {
		log.Printf("Warning: could not write shutdown event: %v\n", err)
	}

	if sc, ok := GetMetricsCollector().(*SimpleMetricsCollector); ok && sc != nil {
		if lastOpDur := sc.latency.last.Load(); lastOpDur > 0 {
			sc.RecordLatency(ctx, "shutdown_final_op", time.Duration(lastOpDur))
		}
	}
}

// IsShuttingDown returns true if the system is currently shutting down
func IsShuttingDown() bool {
	return atomic.LoadInt32(&shutdownFlag) == 1
}
