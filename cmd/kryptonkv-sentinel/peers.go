package main

import (
	"errors"
	"sync"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"google.golang.org/grpc"
)

// peerConns hands out one long-lived gRPC connection per peer address.
// grpc.NewClient is lazy and reconnects by itself, so a connection made once
// stays usable across the peer's restarts; making a fresh one for every
// RequestVote/Announce/IsMasterDownByAddr call, as dialPeer used to, leaked a
// connection (and its goroutines and file descriptor) on each tick the primary
// was down.
type peerConns struct {
	opts []grpc.DialOption

	mu     sync.Mutex
	conns  map[string]*grpc.ClientConn
	closed bool
}

func newPeerConns(opts ...grpc.DialOption) *peerConns {
	return &peerConns{opts: opts, conns: make(map[string]*grpc.ClientConn)}
}

// client returns a Sentinel client for addr, creating its connection on first
// use.
func (p *peerConns) client(addr string) (kryptonkvsentinelv1.SentinelClient, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errors.New("peer connections are closed")
	}
	conn, ok := p.conns[addr]
	if !ok {
		var err error
		conn, err = grpc.NewClient(addr, p.opts...)
		if err != nil {
			return nil, err
		}
		p.conns[addr] = conn
	}
	return kryptonkvsentinelv1.NewSentinelClient(conn), nil
}

// Close closes every connection and refuses further ones.
func (p *peerConns) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for addr, conn := range p.conns {
		_ = conn.Close()
		delete(p.conns, addr)
	}
}
