package main

import (
	"context"
	"log"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// sentinelServiceName must match the ServiceName registered by
// kryptonkvsentinelv1.Sentinel_ServiceDesc ("<package>.<service>") — mirrors
// internal/grpcserver's kryptonKVServiceName constant exactly, one level up.
const sentinelServiceName = "kryptonkvsentinel.v1.Sentinel"

// NewHealthServer returns a health server reporting SERVING for both the
// overall server ("") and the Sentinel service — mirrors
// internal/grpcserver.NewHealthServer, just a different service name. Each
// grpc.Server gets its own independent instance, so this sentinel's health
// reporting is entirely separate from any kryptonkv-server process it happens to
// be monitoring.
func NewHealthServer() *grpcguard.HealthServer {
	return grpcguard.NewHealthServer(sentinelServiceName)
}

// SetNotServing marks the server as NOT_SERVING so health-check clients
// stop routing new traffic while in-flight RPCs continue to drain via
// grpc.Server.GracefulStop.
func SetNotServing(h *grpcguard.HealthServer) {
	h.SetNotServing()
}

// sentinelServer adapts *sentinel to the generated SentinelServer
// interface — thin protobuf marshaling only; all real logic lives on
// *sentinel itself (monitor.go/election.go/failover.go), the same
// "adapter struct delegates to the real domain type" shape
// internal/grpcserver.Server uses for the kryptonkv library. RequestVote and
// Announce delegate to election.go's handleVoteRequest/applyAnnounce.
type sentinelServer struct {
	kryptonkvsentinelv1.UnimplementedSentinelServer
	s *sentinel
}

// checkMonitorName rejects a request addressed to a different monitored
// set. A sentinel monitors exactly one, so anything else is a misdirected or
// hostile call; s.name is set once at startup and never changes, so reading
// it without the lock is safe.
func (g *sentinelServer) checkMonitorName(name string) error {
	if name != g.s.name {
		return status.Error(codes.NotFound, "unknown monitor name")
	}
	return nil
}

// voterIDMetadataKey is the response header in which IsMasterDownByAddr carries
// the answering sentinel's own id, the same one RequestVote returns in VoterId.
// It is a header and not a response field so that the wire format of the
// messages stays what it was and sentinels of different versions keep working
// together; one that does not send it is counted by address.
const voterIDMetadataKey = "x-kryptonkv-sentinel-voter-id"

// voterOf is the id of the sentinel that answered, from the header it set, or "addr:<peerAddr>" for
// one that sent none (or a bad one). Two addresses that reach one sentinel, a virtual IP or a name that
// resolved differently at start-up and later, are then one voter and not two.
func voterOf(header metadata.MD, peerAddr string) string {
	if ids := header.Get(voterIDMetadataKey); len(ids) == 1 && ids[0] != "" && len(ids[0]) <= maxCandidateIDLen {
		return ids[0]
	}
	return "addr:" + peerAddr
}

// setVoterHeader puts this sentinel's id in the response header, if it can be one.
func (g *sentinelServer) setVoterHeader(ctx context.Context) {
	if printableASCII(g.s.selfID) { // a header value must be, and the id is the operator's --listen
		_ = grpc.SetHeader(ctx, metadata.Pairs(voterIDMetadataKey, g.s.selfID))
	}
}

func (g *sentinelServer) IsMasterDownByAddr(ctx context.Context, req *kryptonkvsentinelv1.IsMasterDownByAddrRequest) (*kryptonkvsentinelv1.IsMasterDownByAddrResponse, error) {
	if err := g.checkMonitorName(req.GetMonitorName()); err != nil {
		return nil, err
	}
	g.setVoterHeader(ctx)
	// The asker's spelling of the primary, in this sentinel's own: nodes are keyed by
	// exact string, and a fleet that spells one differently (a name here, its IP there)
	// never agreed that it was down, so ODOWN was never reached and nothing was logged.
	addr := req.GetAddr()
	if validateNodeAddr(addr) == nil {
		if local, ok := g.s.localNodeAddr(addr); ok {
			addr = local
		}
	}
	return &kryptonkvsentinelv1.IsMasterDownByAddrResponse{Down: g.s.IsDown(addr)}, nil
}

func (g *sentinelServer) RequestVote(ctx context.Context, req *kryptonkvsentinelv1.RequestVoteRequest) (*kryptonkvsentinelv1.RequestVoteResponse, error) {
	if err := g.checkMonitorName(req.GetMonitorName()); err != nil {
		return nil, err
	}
	if err := g.s.validateVoteRequest(req.GetEpoch(), req.GetCandidateId()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Granted whoever asks, as ever; but a request from an address that is none of the peers' does not
	// hold this sentinel's cooldown (R13-L5).
	source := grpcguard.PeerHost(ctx)
	holds := g.s.sourceIsAPeer(source)
	if !holds {
		g.s.noteUnboundVoteRequest(source, req.GetCandidateId())
	}
	granted := g.s.handleVoteRequestFrom(req.GetEpoch(), req.GetCandidateId(), holds)
	g.s.mu.Lock()
	epoch := g.s.configEpoch
	g.s.mu.Unlock()
	return &kryptonkvsentinelv1.RequestVoteResponse{Granted: granted, VoterId: g.s.selfID, ConfigEpoch: epoch}, nil
}

func (g *sentinelServer) Announce(_ context.Context, req *kryptonkvsentinelv1.AnnounceRequest) (*kryptonkvsentinelv1.AnnounceResponse, error) {
	if err := g.checkMonitorName(req.GetMonitorName()); err != nil {
		return nil, err
	}
	primary := req.GetNewPrimaryAddr()
	// The cheap checks first: an epoch that is not plausible is refused before any name is looked up (R13-N7).
	if err := g.s.checkEpochPlausible(req.GetEpoch()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := validateNodeAddr(primary); err == nil {
		// The sender's spelling of the node, in this sentinel's own.
		if local, ok := g.s.localNodeAddr(primary); ok {
			primary = local
		}
	}
	if err := g.s.validateAnnounce(req.GetEpoch(), primary); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := g.s.checkAnnounceCandidate(req.GetEpoch(), req.GetCandidateId()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if g.s.announceIsRepeat(req.GetEpoch(), primary) {
		return &kryptonkvsentinelv1.AnnounceResponse{}, nil // already adopted: nothing to check, nothing to apply
	}
	// What follows opens connections to a monitored node: not as often as a caller likes (R15-7).
	if !g.s.allowAnnounceDial() {
		return nil, status.Error(codes.ResourceExhausted, "too many Announces that need the announced node checked; retry later")
	}
	if err := g.s.checkPrimaryRole(primary); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := g.s.checkSittingPrimaryGone(primary, req.GetEpoch()); err != nil {
		log.Printf("sentinel(%s): refusing Announce of %s for epoch %d: %v", g.s.name, primary, req.GetEpoch(), err)
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	g.s.applyAnnounce(req.GetEpoch(), primary)
	return &kryptonkvsentinelv1.AnnounceResponse{}, nil
}

func (g *sentinelServer) GetState(ctx context.Context, req *kryptonkvsentinelv1.GetStateRequest) (*kryptonkvsentinelv1.GetStateResponse, error) {
	if err := g.checkMonitorName(req.GetMonitorName()); err != nil {
		return nil, err
	}
	g.setVoterHeader(ctx) // so a peer that reaches this sentinel by two addresses counts it once
	adopted, config, primary, replicas := g.s.snapshotState()
	resp := &kryptonkvsentinelv1.GetStateResponse{
		AdoptedEpoch: adopted,
		ConfigEpoch:  config,
		PrimaryAddr:  primary,
		ReplicaAddrs: replicas,
	}
	if p := g.s.snapshotPending(); p != nil {
		resp.PendingEpoch, resp.PendingOldPrimary, resp.PendingCandidate = p.Epoch, p.OldPrimary, p.Candidate
	}
	return resp, nil
}

func (g *sentinelServer) GetMasterAddr(_ context.Context, req *kryptonkvsentinelv1.GetMasterAddrRequest) (*kryptonkvsentinelv1.GetMasterAddrResponse, error) {
	if err := g.checkMonitorName(req.GetMonitorName()); err != nil {
		return nil, err
	}
	return &kryptonkvsentinelv1.GetMasterAddrResponse{Addr: g.s.MasterAddr()}, nil
}

func (g *sentinelServer) GetReplicas(_ context.Context, req *kryptonkvsentinelv1.GetReplicasRequest) (*kryptonkvsentinelv1.GetReplicasResponse, error) {
	if err := g.checkMonitorName(req.GetMonitorName()); err != nil {
		return nil, err
	}
	return &kryptonkvsentinelv1.GetReplicasResponse{Addrs: g.s.Replicas()}, nil
}

// printableASCII reports whether s is non-empty and made only of the printable
// ASCII characters gRPC allows in a header value.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}
