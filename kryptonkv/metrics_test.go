package kryptonkv

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestLatencyStatsMeanAndPercentiles(t *testing.T) {
	var l latencyStats
	// 1ms..100ms in 1ms steps
	for i := 1; i <= 100; i++ {
		l.record(time.Duration(i) * time.Millisecond)
	}

	assert.Equal(t, 50500*time.Microsecond, l.mean()) // (1+...+100)/100 = 50.5ms

	p50, p95, p99 := l.percentiles()
	assert.Equal(t, 50*time.Millisecond, p50)
	assert.Equal(t, 95*time.Millisecond, p95)
	assert.Equal(t, 99*time.Millisecond, p99)
}

func TestLatencyStatsEmpty(t *testing.T) {
	var l latencyStats
	assert.Equal(t, time.Duration(0), l.mean())
	p50, p95, p99 := l.percentiles()
	assert.Equal(t, time.Duration(0), p50)
	assert.Equal(t, time.Duration(0), p95)
	assert.Equal(t, time.Duration(0), p99)
}

func TestLatencyStatsRingWraparoundKeepsWindowedPercentiles(t *testing.T) {
	var l latencyStats
	// Fill the ring, then push it past capacity with a distinct high value so we
	// can confirm older samples fall out of the percentile window.
	for range latencyRingSize {
		l.record(time.Millisecond)
	}
	for range latencyRingSize {
		l.record(time.Second)
	}

	// Mean covers the entire lifetime, so it reflects both windows.
	wantMean := time.Duration((int64(latencyRingSize)*time.Millisecond.Nanoseconds() +
		int64(latencyRingSize)*time.Second.Nanoseconds()) / (2 * int64(latencyRingSize)))
	assert.Equal(t, wantMean, l.mean())

	// Percentiles only see the most recent window, all 1s samples.
	p50, p95, p99 := l.percentiles()
	assert.Equal(t, time.Second, p50)
	assert.Equal(t, time.Second, p95)
	assert.Equal(t, time.Second, p99)
}

func TestLatencyStatsConcurrentRecord(t *testing.T) {
	var l latencyStats
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			l.record(time.Duration(n+1) * time.Millisecond)
		}(i)
	}
	wg.Wait()

	assert.Equal(t, uint64(200), l.count.Load())
	assert.True(t, l.mean() > 0)
}

func TestSimpleMetricsCollectorReportsDistribution(t *testing.T) {
	m := NewSimpleMetricsCollector()
	ctx := context.Background()
	for i := 1; i <= 100; i++ {
		m.RecordOperation(ctx, "read", "testdb", time.Duration(i)*time.Millisecond, true)
	}

	metrics := m.GetMetrics()
	assert.Equal(t, uint64(100), metrics.Reads)
	assert.Equal(t, 50500*time.Microsecond, metrics.MeanLatency)
	assert.Equal(t, 50*time.Millisecond, metrics.P50Latency)
	assert.Equal(t, 95*time.Millisecond, metrics.P95Latency)
	assert.Equal(t, 99*time.Millisecond, metrics.P99Latency)
}

// The package's collector is nil until Startup makes one. ShowMetrics asserted the type
// of a nil interface, and every Record call dereferenced the nil collector.
func TestMetricsBeforeStartupDoNothingInsteadOfPanicking(t *testing.T) {
	collectorMu.Lock()
	prev := metricsCollector
	metricsCollector = nil
	collectorMu.Unlock()
	t.Cleanup(func() { SetMetricsCollector(prev) })

	var m *SimpleMetricsCollector
	assert.NotPanics(t, func() {
		m.RecordOperation(context.Background(), "read", "db", time.Millisecond, false)
		m.RecordDatabaseCreated("db")
		m.RecordDatabaseDeleted("db")
		m.RecordEncryptionError("x")
		m.RecordLatency(context.Background(), "x", time.Millisecond)
		assert.Equal(t, Metrics{}, m.GetMetrics())
		metricsCollector.RecordOperation(context.Background(), "write", "db", time.Millisecond, true)
		ShowMetrics()
	})
}

// A failed read, write or delete used to be an attempt and nothing else: only the
// operations without a counter of their own were counted as errors.
func TestAFailedReadWriteOrDeleteCountsAsAnError(t *testing.T) {
	m := NewSimpleMetricsCollector()
	ctx := context.Background()
	for _, op := range []string{"read", "write", "delete"} {
		m.RecordOperation(ctx, op, "db", time.Millisecond, true)
		m.RecordOperation(ctx, op, "db", time.Millisecond, false)
	}
	got := m.GetMetrics()
	assert.EqualValues(t, 3, got.Errors, "one failure of each")
	assert.EqualValues(t, 6, got.TotalOperations, "and every attempt is still counted as one")
	assert.EqualValues(t, 2, got.Reads)

	m.RecordOperation(ctx, "open", "db", time.Millisecond, false)
	m.RecordOperation(ctx, "open", "db", time.Millisecond, true)
	assert.EqualValues(t, 4, m.GetMetrics().Errors, "operations without a counter of their own are counted as before")
}

// DatabasesActive counted what this process had created. There is no way to delete a
// database that would take it back down, so it starts from the catalogue.
func TestDatabasesActiveStartsFromTheCatalog(t *testing.T) {
	defer setup()()
	assert.NoError(t, CreateDatabase("counted-1", false))
	assert.NoError(t, CreateDatabase("counted-2", false))

	restartStore(t)

	got := currentMetrics(t)
	assert.EqualValues(t, 2, got.DatabasesActive, "the two that were there before this start")
}
