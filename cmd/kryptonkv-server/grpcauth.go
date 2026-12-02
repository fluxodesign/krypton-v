package main

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// grpcPasswordMetadataKey is the gRPC-side equivalent of RESP's AUTH
// argument: a client sends the shared --requirepass value, or (ACL mode)
// an ACL user's password, under this metadata key on every call.
const grpcPasswordMetadataKey = "x-kryptonkv-password"

// grpcUsernameMetadataKey is sent alongside grpcPasswordMetadataKey in ACL
// mode only — plain --requirepass has no notion of a username, so a client
// not using --acl-file never sets this key.
const grpcUsernameMetadataKey = "x-kryptonkv-username"

// grpcAuthOption gates every RPC but the health service (grpcguard.HealthServicePrefix:
// liveness/readiness probes shouldn't need credentials to ask "are you up", and
// the health service leaks no data) behind requirePass
// or acl, mirroring how handleConnection gates the cache store's RESP
// commands behind AUTH. A no-op when neither is configured, matching the
// cache store's own opt-in default.
//
// The check is a tap handle, not an interceptor.
// grpc-go reads and unmarshals the whole request before any interceptor
// runs, so an unauthenticated client could make the server allocate and
// decode a maximum-size message — a 16 MB BatchInsert of tiny entries cost
// over 500 MiB — before being told Unauthenticated, and a throttled peer was
// still decoded first. The tap handle runs on the request headers, before
// the body is read: a refused call costs no more than its headers.
//
// grpc-go runs the tap handle on the connection's reader goroutine, so it
// must stay cheap: the check is two SHA-256 sums and a mutex-guarded map
// lookup, and nothing in it blocks.
func grpcAuthOption(requirePass string, acl *aclConfig, throttle *grpcguard.AuthThrottle) grpc.ServerOption {
	return grpc.InTapHandle(grpcAuthTap(requirePass, acl, throttle))
}

// grpcAuthTap is the tap handle grpcAuthOption installs. The context it is
// given already carries the call's metadata and peer, which is all
// checkGRPCAuthThrottled reads.
func grpcAuthTap(requirePass string, acl *aclConfig, throttle *grpcguard.AuthThrottle) tap.ServerInHandle {
	return func(ctx context.Context, info *tap.Info) (context.Context, error) {
		err := checkGRPCAuthThrottled(ctx, requirePass, acl, info.FullMethodName, throttle)
		if err == nil && !strings.HasPrefix(info.FullMethodName, grpcguard.HealthServicePrefix) {
			// An accepted call: the connection is not one that only probes health
			// (see grpcguard.ConnLimits.AuthWithin).
			grpcguard.MarkAuthenticated(ctx)
		}
		return ctx, err
	}
}

// checkGRPCAuthThrottled is checkGRPCAuth with failed attempts counted against
// the calling peer's address and the username it claims (throttle may be nil: no
// limiting; see authThrottle for the scopes). An attempt that has failed too
// often is refused with ResourceExhausted before its credentials are even looked
// at, so guessing cannot go faster than the throttle allows.
func checkGRPCAuthThrottled(ctx context.Context, requirePass string, acl *aclConfig, fullMethod string, throttle *grpcguard.AuthThrottle) error {
	if requirePass == "" && acl == nil {
		return nil
	}
	if strings.HasPrefix(fullMethod, grpcguard.HealthServicePrefix) {
		return nil
	}
	att := grpcAttempt(ctx, acl, throttle)
	if wait := throttle.Blocked(att); wait > 0 {
		grpcAuthLog.printf("throttled", "grpc auth: refusing %q from %s%s: too many failed attempts (retry in %d s)",
			fullMethod, grpcguard.PeerHost(ctx), claimedUser(ctx, acl), int(wait.Seconds())+1)
		return status.Errorf(codes.ResourceExhausted,
			"too many failed authentication attempts; retry in %d s", int(wait.Seconds())+1)
	}
	err := checkCredentials(ctx, requirePass, acl, fullMethod)
	switch status.Code(err) {
	case codes.Unauthenticated:
		grpcAuthLog.printf("failed", "grpc auth: failed authentication for %q from %s%s",
			fullMethod, grpcguard.PeerHost(ctx), claimedUser(ctx, acl))
		throttle.Fail(att)
		grpcguard.ForgetConn(ctx, att.Proof) // a credential that has stopped working is no longer this connection's
	case codes.OK:
		throttle.Succeed(att)
		grpcguard.TrustConn(ctx, att.Proof) // its later calls with the same credential are let past a block
	}
	return err
}

// grpcAttempt is how the throttle counts a call. In
// ACL mode it is the claimed username, whether or not it exists, so that a name
// that does not exist is throttled exactly like one that does. With a single
// --requirepass password there is no username, so it is the password presented:
// a client that keeps sending a stale one is blocked alone, and the right
// password, being a different identity, is not blocked by anyone else's failures.
//
// Who it counts it against is the client's verified certificate when its connection has one
// and its address when not (grpcguard.ClientIdentity); and a call on a connection that has
// already authenticated with this credential is let past a block (see grpcguard.AuthThrottle).
func grpcAttempt(ctx context.Context, acl *aclConfig, throttle *grpcguard.AuthThrottle) grpcguard.Attempt {
	host := grpcguard.ClientIdentity(ctx)
	md, _ := metadata.FromIncomingContext(ctx)
	password := onlyValue(md.Get(grpcPasswordMetadataKey))
	var att grpcguard.Attempt
	if acl != nil {
		att = throttle.WithCredential(throttle.AccountAttempt(host, onlyValue(md.Get(grpcUsernameMetadataKey))), password)
	} else {
		att = throttle.WithCredential(throttle.PasswordAttempt(host, password), password)
	}
	return grpcguard.BindConn(ctx, att)
}

// onlyValue is the one value of a metadata key, "" if it has none or several
// (which checkCredentials refuses alike).
func onlyValue(vals []string) string {
	if len(vals) == 1 {
		return vals[0]
	}
	return ""
}

// checkCredentials is the credential check itself, without any throttling.
func checkCredentials(ctx context.Context, requirePass string, acl *aclConfig, fullMethod string) error {
	if requirePass == "" && acl == nil {
		return nil
	}
	if strings.HasPrefix(fullMethod, grpcguard.HealthServicePrefix) {
		return nil
	}

	md, _ := metadata.FromIncomingContext(ctx)

	if acl == nil {
		vals := md.Get(grpcPasswordMetadataKey)
		if len(vals) != 1 || !passwordsEqual(vals[0], requirePass) {
			return status.Errorf(codes.Unauthenticated,
				"missing or invalid password; set the %q metadata key", grpcPasswordMetadataKey)
		}
		return nil
	}

	userVals, passVals := md.Get(grpcUsernameMetadataKey), md.Get(grpcPasswordMetadataKey)
	if len(userVals) != 1 || len(passVals) != 1 {
		return status.Errorf(codes.Unauthenticated,
			"missing %q/%q metadata", grpcUsernameMetadataKey, grpcPasswordMetadataKey)
	}
	user, ok := acl.authenticate(userVals[0], passVals[0])
	if !ok {
		return status.Error(codes.Unauthenticated, "invalid username or password")
	}
	// A replica account is for SYNC, which is not a gRPC method: it may call none.
	if user.Role == roleReplica {
		return status.Errorf(codes.PermissionDenied, "user %q has no permission to call %s", user.Username, fullMethod)
	}
	if user.Role == roleReadonly && grpcMethodRequiresFullRole(fullMethod) {
		return status.Errorf(codes.PermissionDenied, "user %q has no permission to call %s", user.Username, fullMethod)
	}
	return nil
}

// Failed and refused attempts used to leave nothing in the log (the audit events
// carry no principal, and reads are not audited), so guessing at a password was
// invisible to the operator. They are logged now, with the peer's address and, in
// ACL mode, the username it claimed. The same loop that
// guesses can also fill the log, so each kind of line is let through up to
// grpcAuthLogBurst times in every grpcAuthLogWindow and the rest are counted, the
// count being logged when the next window opens. The kinds are a fixed pair, so the
// limiter cannot grow with what peers send.
const (
	grpcAuthLogWindow = 10 * time.Second
	grpcAuthLogBurst  = 5
	// maxLoggedUsername bounds how much of a claimed username a log line carries.
	maxLoggedUsername = 64
)

type authLogLimiter struct {
	mu     sync.Mutex
	window time.Duration
	burst  int
	now    func() time.Time
	out    func(format string, args ...any)
	kinds  map[string]*authLogKind
}

type authLogKind struct {
	windowStart time.Time
	count       int
	suppressed  int
}

var grpcAuthLog = &authLogLimiter{
	window: grpcAuthLogWindow, burst: grpcAuthLogBurst,
	now: time.Now, out: log.Printf, kinds: make(map[string]*authLogKind),
}

// printf logs the line unless kind has used up its burst in this window.
func (l *authLogLimiter) printf(kind, format string, args ...any) {
	l.mu.Lock()
	k := l.kinds[kind]
	if k == nil {
		k = &authLogKind{}
		l.kinds[kind] = k
	}
	now := l.now()
	summary := ""
	if now.Sub(k.windowStart) >= l.window {
		if k.suppressed > 0 {
			summary = fmt.Sprintf("grpc auth: %d more %q lines in the last %s were not logged", k.suppressed, kind, l.window)
		}
		k.windowStart, k.count, k.suppressed = now, 0, 0
	}
	allowed := k.count < l.burst
	if allowed {
		k.count++
	} else {
		k.suppressed++
	}
	out := l.out
	l.mu.Unlock()

	if summary != "" {
		out("%s", summary)
	}
	if allowed {
		out(format, args...)
	}
}

// claimedUser is the username the call presented, as a log fragment (` as "name"`)
// in ACL mode and "" otherwise, where there is none. It is quoted, so a name with
// a newline cannot forge a log line, and cut to maxLoggedUsername runes.
func claimedUser(ctx context.Context, acl *aclConfig) string {
	if acl == nil {
		return ""
	}
	md, _ := metadata.FromIncomingContext(ctx)
	name := onlyValue(md.Get(grpcUsernameMetadataKey))
	if r := []rune(name); len(r) > maxLoggedUsername {
		name = string(r[:maxLoggedUsername]) + "..."
	}
	return " as " + strconv.Quote(name)
}
