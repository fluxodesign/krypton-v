package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// peerPasswordMetadataKey carries the shared --peer-password on every
// inter-sentinel call.
const peerPasswordMetadataKey = "x-kryptonkv-sentinel-password"

// clientPasswordMetadataKey carries --client-password on the client-facing
// discovery calls. It is a different secret, in a different header, from the
// peer password on purpose: an application that may ask where the primary is
// must not thereby be able to cast votes or announce a failover.
const clientPasswordMetadataKey = "x-kryptonkv-sentinel-client-password"

// clientAuthRequired reports whether fullMethod is one of the discovery calls
// an application makes to find the current primary and replicas. They reveal
// the fleet's topology, so they can be gated by --client-password.
func clientAuthRequired(fullMethod string) bool {
	switch fullMethod {
	case kryptonkvsentinelv1.Sentinel_GetMasterAddr_FullMethodName,
		kryptonkvsentinelv1.Sentinel_GetReplicas_FullMethodName:
		return true
	}
	return false
}

// peerAuthRequired reports whether fullMethod changes or reveals election
// state and so needs the peer password: the four RPCs only other sentinels
// make. The client-facing discovery calls have their own credential (see
// clientAuthRequired) and the health service is a liveness probe, which stays
// open so a load balancer or orchestrator can use it.
func peerAuthRequired(fullMethod string) bool {
	switch fullMethod {
	case kryptonkvsentinelv1.Sentinel_IsMasterDownByAddr_FullMethodName,
		kryptonkvsentinelv1.Sentinel_RequestVote_FullMethodName,
		kryptonkvsentinelv1.Sentinel_Announce_FullMethodName,
		kryptonkvsentinelv1.Sentinel_GetState_FullMethodName:
		return true
	}
	return false
}

// peerGated is whether the tap asks fullMethod for the peer password: the four peer RPCs by name, and also any
// other method of the sentinel service that is not a discovery call. The gate was a deny-list, so an RPC added
// to sentinel.proto was open to anyone who could reach the listener until someone added it to
// peerAuthRequired; now it is closed until someone decides it should be open. Methods
// of other services, the health service among them, and unknown ones, are never gated here.
func peerGated(fullMethod string) bool {
	if peerAuthRequired(fullMethod) {
		return true
	}
	return strings.HasPrefix(fullMethod, "/"+kryptonkvsentinelv1.Sentinel_ServiceDesc.ServiceName+"/") && !clientAuthRequired(fullMethod)
}

// authOption installs authTap, the check of the sentinel's listener.
func authOption(peerPassword, clientPassword string, throttle *grpcguard.AuthThrottle) grpc.ServerOption {
	return grpc.InTapHandle(authTap(peerPassword, clientPassword, throttle))
}

// authTap rejects a peer-only RPC that doesn't present peerPassword and a discovery
// RPC that doesn't present clientPassword. Each check is a no-op when its password is
// empty (the peer one is only reachable on a loopback listener, see main's startup
// check). Neither password opens the other's RPCs, and the health service is never
// gated.
//
// The check is a tap handle, not an interceptor, as the cache store's gRPC listener's
// is. grpc-go reads and unmarshals the whole
// request before any interceptor runs, so a call with the wrong password, or one that was
// throttled, still cost the decoding of its body, up to the receive limit, before it was
// told so. The tap handle runs on the request headers, before the body is read: a refused
// call costs no more than its headers. grpc-go runs it on the connection's reader
// goroutine, so it must stay cheap, and it is: two SHA-256 sums and mutex-guarded map
// lookups, none of which block.
//
// Wrong passwords are counted against the caller's address (throttle may be nil: no
// limiting). This is the one listener deliberately reachable beyond loopback, and a wrong
// --peer-password or --client-password was answered as fast as it could be sent. Once an
// address has failed too often, its calls to a gated RPC are refused with
// ResourceExhausted without looking at the password, so a guess cannot go faster than the
// throttle allows.
//
// There are no usernames here, so the identity an attempt is counted under is the
// password it sent, along with which credential it was for, "peer" or "client", as
// the cache store's gRPC listener does when it has one password. A client that keeps
// sending a stale one is blocked alone, and the right password, being a different
// identity, is not blocked by anyone else's failures. The identity used to be just
// the credential, which made one record of (address, credential) for everyone at
// that address: six wrong guesses from behind the same NAT, Docker port publish or
// proxy blocked an established peer's votes and announcements, and with them the
// quorum, for as long as the guesses kept coming. The two
// credentials were already counted apart so that a valid call with the client
// password could not clear the record of guesses at the peer password,
// and still are. A success clears only its own identity's record. What
// bounds guessing from one address is the per-address and global counts, which no
// success clears and which count every identity's failures, so distinct wrong
// guesses are throttled together. A call whose credential was checked and passed also
// marks its connection as authenticated, so that --grpc-auth-timeout can close one that
// only ever probes health, or only makes calls that need no credential.
func authTap(peerPassword, clientPassword string, throttle *grpcguard.AuthThrottle) tap.ServerInHandle {
	check := func(ctx context.Context, key, want, what string) error {
		md, _ := metadata.FromIncomingContext(ctx)
		vals := md.Get(key)
		var presented string
		if len(vals) == 1 {
			presented = vals[0]
		}
		// The identity is the presented password and which credential it is for, so
		// someone else's wrong guesses count against the guesses' own records and not
		// this credential's. A connection that has already
		// authenticated with it, and a client certificate it has worked for, are let past
		// a block; an address is not (see grpcguard.AuthThrottle).
		att := throttle.WithCredential(throttle.PasswordAttempt(grpcguard.ClientIdentity(ctx), what+"\x00"+presented), presented)
		att = grpcguard.BindConn(ctx, att)
		if wait := throttle.Blocked(att); wait > 0 {
			return status.Errorf(codes.ResourceExhausted,
				"too many failed authentication attempts; retry in %d s", int(wait.Seconds())+1)
		}
		if len(vals) != 1 || !passwordsEqual(vals[0], want) {
			throttle.Fail(att)
			grpcguard.ForgetConn(ctx, att.Proof)
			return status.Error(codes.Unauthenticated, "missing or invalid sentinel "+what+" password")
		}
		throttle.Succeed(att)
		grpcguard.TrustConn(ctx, att.Proof)
		return nil
	}
	// With no password at all (loopback only; see main's startup check) there is nothing
	// to authenticate, so every call counts as accepted, as it always did.
	open := peerPassword == "" && clientPassword == ""
	return func(ctx context.Context, info *tap.Info) (context.Context, error) {
		// Whether a credential was checked and passed for this call. MarkAuthenticated
		// is for those: it was called for every call that got through, so a client of a
		// listener that has a peer password but no client password called GetMasterAddr
		// once, with nothing, and then pinged health to keep its connection forever.
		authenticated := open
		switch {
		case peerPassword != "" && peerGated(info.FullMethodName):
			if err := check(ctx, peerPasswordMetadataKey, peerPassword, "peer"); err != nil {
				return ctx, err
			}
			authenticated = true
		case clientPassword != "" && clientAuthRequired(info.FullMethodName):
			if err := check(ctx, clientPasswordMetadataKey, clientPassword, "client"); err != nil {
				return ctx, err
			}
			authenticated = true
		}
		if authenticated && !strings.HasPrefix(info.FullMethodName, grpcguard.HealthServicePrefix) {
			grpcguard.MarkAuthenticated(ctx)
		}
		return ctx, nil
	}
}

// discoveryOnlyWarning is what to say, on a loopback --listen, about a peer password with
// no client password: GetMasterAddr and GetReplicas then need no credential, and a call
// that needs none does not count as authenticated, so an application that connects only to
// ask where the primary is has its connection closed after --grpc-auth-timeout, whatever
// call is in flight. A listener that is not loopback has its own,
// stronger warning in main. "" when there is nothing to say.
func discoveryOnlyWarning(listenAddr, peerPassword, clientPassword string, authTimeout time.Duration) string {
	if !isLoopbackListenAddr(listenAddr) || peerPassword == "" || clientPassword != "" || authTimeout <= 0 {
		return ""
	}
	return fmt.Sprintf("WARNING: --peer-password is set and --client-password is not, so GetMasterAddr and GetReplicas need no credential, and a connection that only makes those calls is closed after --grpc-auth-timeout (%s), even with a call in flight. Set --client-password and send it from applications, or set --grpc-auth-timeout=0", authTimeout)
}

// passwordsEqual compares in constant time: hashing first makes both inputs
// the same length, so ConstantTimeCompare doesn't leak the secret's length.
func passwordsEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// peerPasswordCreds attaches the peer password to every outbound call. secure
// is true when the dial uses TLS, in which case gRPC will refuse to send the
// password over anything else; when this sentinel has no TLS configured the
// peers are dialled in plaintext and refusing to send would just disable auth.
type peerPasswordCreds struct {
	password string
	secure   bool
}

func (c peerPasswordCreds) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{peerPasswordMetadataKey: c.password}, nil
}

func (c peerPasswordCreds) RequireTransportSecurity() bool { return c.secure }
