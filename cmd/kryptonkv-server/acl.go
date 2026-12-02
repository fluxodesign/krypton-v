package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
)

// aclRole is the permission level attached to an ACL user. Three roles only —
// not real Redis ACL's command categories/key patterns/selectors — see
// docs/BOOKLET.md §3.7 for why this is deliberately small.
//
// replica is for the account another server's --masterauth-username names: it may
// authenticate and SYNC, and nothing else, so that credential (which crosses the
// network, in plain text without --replica-tls) can neither write nor read
// through a command, and a readonly user need not be allowed to SYNC for the
// sake of replicas: it is not, unless --sync-readonly-users (review round 7, R7-5).
type aclRole string

const (
	roleFull     aclRole = "full"
	roleReadonly aclRole = "readonly"
	roleReplica  aclRole = "replica"
	// roleAdmin is roleFull, and the only role that may change the limits the operator set with flags
	// (CONFIG SET maxmemory, maxmemory-policy; see configSetsALimit). Without it a user that may write could
	// lift --maxmemory with one command, so the limit bound nobody it was meant for (review round 13, R13-L7).
	// Outside ACL mode there is one credential and it is allowed, as before.
	roleAdmin aclRole = "admin"
)

// validACLRole reports whether r is a role --acl-file may name.
func validACLRole(r aclRole) bool {
	return r == roleFull || r == roleReadonly || r == roleReplica || r == roleAdmin
}

// configSetsALimit reports whether the command is a CONFIG SET of one of the limits the server is started
// with: the memory budget and what happens at it.
func configSetsALimit(op string, args []string) bool {
	if op != "CONFIG" || len(args) < 2 || asciiUpper(args[0]) != "SET" {
		return false
	}
	switch asciiLower(args[1]) {
	case "maxmemory", "maxmemory-policy":
		return true
	}
	return false
}

// limitsRefused reports whether this connection may not run op with args because it would change a limit
// and the connection is not an admin. Only in ACL mode: with one credential there is nobody to keep it from.
func (s *connState) limitsRefused(op string, args []string) bool {
	return s.aclMode && s.role != roleAdmin && configSetsALimit(op, args)
}

// maxACLUsernameLen is the longest username --acl-file may have.
const maxACLUsernameLen = 128

// aclUser is one entry from --acl-file.
type aclUser struct {
	Username string  `json:"username"`
	Password string  `json:"password"`
	Role     aclRole `json:"role"`
}

// aclConfig is the static, file-loaded user list --acl-file produces.
// Shared by the RESP (handleAuth/handleHello) and gRPC (checkGRPCAuth)
// paths so there's exactly one authentication/authorization model.
type aclConfig struct {
	mu    sync.RWMutex // guards users, which ACL LOAD replaces
	users map[string]aclUser
	path  string // the file users came from, which ACL LOAD reads again ("" if none)
	gen   atomic.Int64
}

// generation is how many times the user list has been replaced: a connection that authenticated under an
// older one has to be looked at again (see connState.checkACL).
func (a *aclConfig) generation() int64 { return a.gen.Load() }

// lookup is the user named username, as the list is now.
func (a *aclConfig) lookup(username string) (aclUser, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	u, ok := a.users[username]
	return u, ok
}

// userFingerprint is what a connection remembers of the user it authenticated as: of the name, password and
// role together, so that a change to any of them is seen without the connection having to keep the password.
func userFingerprint(u aclUser) [32]byte {
	return sha256.Sum256([]byte(u.Username + "\x00" + u.Password + "\x00" + string(u.Role)))
}

// reload reads the file again and, if it is a valid one, replaces the user list with it. A file that is not
// valid leaves the list as it is: the error is the caller's to read. It reports how many users were removed
// and how many changed (password or role), which are the ones whose connections are closed at their next
// command (review round 13, R13-N6: there was no reload, and a connection that had authenticated lived on
// whatever was done to its user).
func (a *aclConfig) reload() (removed, changed, added int, err error) {
	if a.path == "" {
		return 0, 0, 0, errors.New("the ACL was not loaded from a file")
	}
	next, err := loadACLFile(a.path)
	if err != nil {
		return 0, 0, 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for name, old := range a.users {
		switch now, ok := next.users[name]; {
		case !ok:
			removed++
		case userFingerprint(now) != userFingerprint(old):
			changed++
		}
	}
	for name := range next.users {
		if _, ok := a.users[name]; !ok {
			added++
		}
	}
	a.users = next.users
	a.gen.Add(1)
	return removed, changed, added, nil
}

// loadACLFile parses path as a JSON array of aclUser and validates it,
// failing loud (matching tls.go's build()) on anything that would
// otherwise silently produce a broken or surprising ACL: an empty
// username/password, an unrecognized role, or a duplicate username.
func loadACLFile(path string) (*aclConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading --acl-file %s: %w", path, err)
	}
	var raw []aclUser
	// A field the file names that a user does not have is refused, not ignored: {"role": "full",
	// "readonly": true} did nothing about the second, silently, and the operator took the user for a
	// readonly one (review round 13, R13-N6).
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parsing --acl-file %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parsing --acl-file %s: unexpected data after the list of users", path)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("--acl-file %s defines no users", path)
	}

	users := make(map[string]aclUser, len(raw))
	for i, u := range raw {
		if u.Username == "" {
			return nil, fmt.Errorf("--acl-file %s: entry %d has an empty username", path, i)
		}
		// ACL LIST prints a line for each user and the log names them: a name with a newline, or a control
		// character, forged lines in both (R13-N6). A name is printable, without spaces, and not long.
		if len(u.Username) > maxACLUsernameLen || strings.IndexFunc(u.Username, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
			return nil, fmt.Errorf("--acl-file %s: entry %d has a username that is longer than %d bytes or has a space or a control character in it: %.40q", path, i, maxACLUsernameLen, u.Username)
		}
		if u.Password == "" {
			return nil, fmt.Errorf("--acl-file %s: user %q has an empty password", path, u.Username)
		}
		if !validACLRole(u.Role) {
			return nil, fmt.Errorf("--acl-file %s: user %q has invalid role %q: must be %q, %q, %q or %q", path, u.Username, u.Role, roleAdmin, roleFull, roleReadonly, roleReplica)
		}
		if _, dup := users[u.Username]; dup {
			return nil, fmt.Errorf("--acl-file %s: duplicate username %q", path, u.Username)
		}
		users[u.Username] = u
	}
	return &aclConfig{users: users, path: path}, nil
}

// unknownUserPassword is what a login for a username that does not exist is
// compared against, so that it costs the same as one for a user that does.
const unknownUserPassword = "\x00no-such-user\x00"

// authenticate reports the user matching username/password, and whether one
// was found. Comparison is via passwordsEqual (constant-time), same trust
// model --requirepass already has. A username that does not exist is compared
// against a dummy password, so the time taken does not tell a caller which
// usernames exist (before, it returned without comparing anything, measurably
// sooner than a wrong password for a real user).
func (a *aclConfig) authenticate(username, password string) (aclUser, bool) {
	u, _, ok := a.authenticateGen(username, password)
	return u, ok
}

// authenticateGen is authenticate that also says which generation of the list the answer is from, read
// together with the user, so that a reload between the two cannot make a connection take the new one's
// number with the old one's user.
func (a *aclConfig) authenticateGen(username, password string) (aclUser, int64, bool) {
	a.mu.RLock()
	u, ok := a.users[username]
	gen := a.gen.Load()
	a.mu.RUnlock()
	if !ok {
		_ = passwordsEqual(password, unknownUserPassword)
		return aclUser{}, gen, false
	}
	if !passwordsEqual(password, u.Password) {
		return aclUser{}, gen, false
	}
	return u, gen, true
}

// listDescriptions renders one line per configured user, sorted by
// username for stable output. No passwords — ACL LIST is for checking role
// assignments, not auditing credentials.
func (a *aclConfig) listDescriptions() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	names := make([]string, 0, len(a.users))
	for name := range a.users {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for i, name := range names {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("user ")
		b.WriteString(name)
		b.WriteString(" role:")
		b.WriteString(string(a.users[name].Role))
	}
	return b.String()
}

// commandRequiresFullRole reports whether op may only run under roleFull.
// Reuses writeOps (datastore.go) — already a complete, audited list of
// every command that mutates the store — as the base case, plus the short
// list of admin commands that bypass commandRegistry/writeOps entirely:
// CONFIG and DEBUG go through commandRegistry but aren't in writeOps (they
// don't dirty the store the way a SET does), and SAVE/BGSAVE/SHUTDOWN/
// REPLICAOF are intercepted in handleConnection/stateProcessor before
// writeOps is ever consulted. REPLICAOF changes replication topology
// (including handing this process's write role to another node's
// discretion) — at least as sensitive as any of the others here.
func commandRequiresFullRole(op string) bool {
	switch op {
	case "CONFIG", "DEBUG", "SAVE", "BGSAVE", "SHUTDOWN", "REPLICAOF":
		return true
	}
	return writeOps[op]
}

// grpcMethodRequiresFullRole mirrors commandRequiresFullRole for the gRPC
// surface, but as an allow-list: only the methods named in
// grpcMethodAllowedForReadonly are open to a readonly user, and everything else —
// including an RPC added to the service later and not classified here — needs the
// full role. It was a deny-list of the six mutating RPCs, so a new one was open to
// readonly users until someone remembered to add it.
func grpcMethodRequiresFullRole(fullMethod string) bool {
	return !grpcMethodAllowedForReadonly(fullMethod)
}

// grpcMethodAllowedForReadonly lists the RPCs a readonly user may call: reading
// entries, listing database names, reading metrics, and Ping. ListConfigurations
// is not among them: it returns the server's absolute store, meta-store and
// meta-file paths, which a caller that may only read data has no need to know.
func grpcMethodAllowedForReadonly(fullMethod string) bool {
	switch fullMethod {
	case kryptonkvv1.KryptonKV_GetEntry_FullMethodName,
		kryptonkvv1.KryptonKV_GetAll_FullMethodName,
		kryptonkvv1.KryptonKV_ListDatabases_FullMethodName,
		kryptonkvv1.KryptonKV_GetMetrics_FullMethodName,
		kryptonkvv1.KryptonKV_Ping_FullMethodName:
		return true
	}
	return false
}
