package grpcserver

import (
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
)

// kryptonKVServiceName must match the ServiceName registered by
// krytonkvv1.KryptonKV_ServiceDesc ("<package>.<service>").
const kryptonKVServiceName = "kryptonkv.v1.KryptonKV"

// NewHealthServer returns a health server reporting SERVING for both the
// overall server ("") and the KryptonKV service, and answering for no other
// name (see grpcguard.HealthServer).
func NewHealthServer() *grpcguard.HealthServer {
	return grpcguard.NewHealthServer(kryptonKVServiceName)
}

// SetNotServing marks the server as NOT_SERVING so health-check clients stop
// routing new traffic while in-flight RPCs continue to drain via
// grpc.Server.GracefulStop.
func SetNotServing(h *grpcguard.HealthServer) {
	h.SetNotServing()
}
