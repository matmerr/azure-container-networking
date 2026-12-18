package nftables

import (
	"context"
	"runtime/pprof"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

type publicationMetricsKey struct{}

const (
	modeFull  = "full"
	modeDelta = "delta"
	modeNoop  = "noop"
)

func publicationContext(ctx context.Context, mode string) (context.Context, *dataplane.PublicationMetrics) {
	metrics := &dataplane.PublicationMetrics{Backend: "nftables", Mode: mode}
	return context.WithValue(ctx, publicationMetricsKey{}, metrics), metrics
}

func measureStage(ctx context.Context, stage string, operation func(context.Context) error) error {
	started := time.Now()
	var err error
	pprof.Do(ctx, pprof.Labels("nft.stage", stage), func(ctx context.Context) { err = operation(ctx) })
	if metrics, ok := ctx.Value(publicationMetricsKey{}).(*dataplane.PublicationMetrics); ok {
		recordStage(metrics, stage, time.Since(started))
	}
	return err
}

func recordStage(metrics *dataplane.PublicationMetrics, stage string, elapsed time.Duration) {
	switch stage {
	case "build":
		metrics.Build += elapsed
	case "seal":
		metrics.Seal += elapsed
	case "readback":
		metrics.Readback += elapsed
	case "verify":
		metrics.Verify += elapsed
	case "diff":
		metrics.Diff += elapsed
	case "encode":
		metrics.Encode += elapsed
	case "commit":
		metrics.Commit += elapsed
	}
}

func (b *backend) PublicationMetrics() dataplane.PublicationMetrics {
	if metrics := b.metrics.Load(); metrics != nil {
		return *metrics
	}
	return dataplane.PublicationMetrics{}
}
