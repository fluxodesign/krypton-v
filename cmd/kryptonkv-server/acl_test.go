package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeACLFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acl.json")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func TestLoadACLFileValid(t *testing.T) {
	path := writeACLFile(t, `[
		{"username":"app","password":"app-secret","role":"full"},
		{"username":"monitor","password":"monitor-secret","role":"readonly"}
	]`)

	acl, err := loadACLFile(path)
	require.NoError(t, err)

	app, ok := acl.authenticate("app", "app-secret")
	require.True(t, ok)
	assert.Equal(t, roleFull, app.Role)

	monitor, ok := acl.authenticate("monitor", "monitor-secret")
	require.True(t, ok)
	assert.Equal(t, roleReadonly, monitor.Role)
}

func TestLoadACLFileMissingFile(t *testing.T) {
	_, err := loadACLFile(filepath.Join(t.TempDir(), "absent.json"))
	assert.Error(t, err)
}

func TestLoadACLFileMalformedJSON(t *testing.T) {
	path := writeACLFile(t, `[{"username":`)
	_, err := loadACLFile(path)
	assert.Error(t, err)
}

func TestLoadACLFileEmptyArray(t *testing.T) {
	path := writeACLFile(t, `[]`)
	_, err := loadACLFile(path)
	assert.Error(t, err)
}

func TestLoadACLFileRejectsEmptyUsername(t *testing.T) {
	path := writeACLFile(t, `[{"username":"","password":"x","role":"full"}]`)
	_, err := loadACLFile(path)
	assert.Error(t, err)
}

func TestLoadACLFileRejectsEmptyPassword(t *testing.T) {
	path := writeACLFile(t, `[{"username":"app","password":"","role":"full"}]`)
	_, err := loadACLFile(path)
	assert.Error(t, err)
}

func TestLoadACLFileAcceptsTheReplicaRole(t *testing.T) {
	path := writeACLFile(t, `[
		{"username":"app","password":"app-secret","role":"full"},
		{"username":"repl","password":"repl-secret","role":"replica"}
	]`)
	acl, err := loadACLFile(path)
	require.NoError(t, err)

	repl, ok := acl.authenticate("repl", "repl-secret")
	require.True(t, ok)
	assert.Equal(t, roleReplica, repl.Role)
	assert.Contains(t, acl.listDescriptions(), "user repl role:replica")
}

func TestLoadACLFileRejectsInvalidRole(t *testing.T) {
	path := writeACLFile(t, `[{"username":"app","password":"x","role":"root"}]`)
	_, err := loadACLFile(path)
	assert.Error(t, err)
}

func TestLoadACLFileRejectsDuplicateUsername(t *testing.T) {
	path := writeACLFile(t, `[
		{"username":"app","password":"one","role":"full"},
		{"username":"app","password":"two","role":"readonly"}
	]`)
	_, err := loadACLFile(path)
	assert.Error(t, err)
}

func TestACLConfigAuthenticateWrongPassword(t *testing.T) {
	acl := &aclConfig{users: map[string]aclUser{
		"app": {Username: "app", Password: "secret", Role: roleFull},
	}}
	_, ok := acl.authenticate("app", "wrong")
	assert.False(t, ok)
}

func TestACLConfigAuthenticateUnknownUser(t *testing.T) {
	acl := &aclConfig{users: map[string]aclUser{
		"app": {Username: "app", Password: "secret", Role: roleFull},
	}}
	_, ok := acl.authenticate("nobody", "secret")
	assert.False(t, ok)
}

func TestACLConfigListDescriptionsSortedNoPasswords(t *testing.T) {
	acl := &aclConfig{users: map[string]aclUser{
		"zeta":  {Username: "zeta", Password: "zeta-secret", Role: roleReadonly},
		"alpha": {Username: "alpha", Password: "alpha-secret", Role: roleFull},
	}}
	assert.Equal(t, "user alpha role:full\nuser zeta role:readonly", acl.listDescriptions())
}

// TestCommandRequiresFullRoleCoversWriteOps proves the RESP-side role gate
// is at least as strict as writeOps (datastore.go): every command that
// dirties the store must require roleFull, or a readonly ACL user could
// mutate data through a command this test didn't know to check.
func TestCommandRequiresFullRoleCoversWriteOps(t *testing.T) {
	for op := range writeOps {
		t.Run(op, func(t *testing.T) {
			assert.True(t, commandRequiresFullRole(op), "%s dirties the store (writeOps) but is not gated behind roleFull", op)
		})
	}
}

func TestCommandRequiresFullRoleAdminCommands(t *testing.T) {
	for _, op := range []string{"CONFIG", "DEBUG", "SAVE", "BGSAVE", "SHUTDOWN"} {
		t.Run(op, func(t *testing.T) {
			assert.True(t, commandRequiresFullRole(op))
		})
	}
}

func TestCommandRequiresFullRoleAllowsReadCommands(t *testing.T) {
	for _, op := range []string{"GET", "MGET", "HGET", "HGETALL", "SMEMBERS", "ZRANGE",
		"LRANGE", "SCAN", "KEYS", "TTL", "EXISTS", "DBSIZE", "INFO", "PING", "CLIENT", "ACL", "MULTI", "EXEC", "DISCARD", "WATCH"} {
		t.Run(op, func(t *testing.T) {
			assert.False(t, commandRequiresFullRole(op))
		})
	}
}

// TestGRPCMethodRequiresFullRoleCoversEveryMethod enumerates every RPC
// kryptonkv.v1.KryptonKV actually registers (not a hand-copied list) and
// requires each one to have an explicit expected classification below — a
// new RPC added to the .proto without updating expectedWriteMethod here
// fails this test instead of silently defaulting to "allowed" or "blocked".
func TestGRPCMethodRequiresFullRoleCoversEveryMethod(t *testing.T) {
	expectedWriteMethod := map[string]bool{
		"CreateDatabase":       true,
		"InsertEntry":          true,
		"UpdateEntry":          true,
		"RemoveEntry":          true,
		"BatchInsert":          true,
		"GetEntry":             false,
		"GetAll":               false,
		"ListDatabases":        false,
		"ListConfigurations":   true, // returns absolute server paths
		"UpdateConfigurations": true,
		"GetMetrics":           false,
		"Ping":                 false,
	}

	var allMethods []string
	for _, m := range kryptonkvv1.KryptonKV_ServiceDesc.Methods {
		allMethods = append(allMethods, m.MethodName)
	}
	for _, s := range kryptonkvv1.KryptonKV_ServiceDesc.Streams {
		allMethods = append(allMethods, s.StreamName)
	}
	require.NotEmpty(t, allMethods)

	seen := make(map[string]bool, len(allMethods))
	for _, name := range allMethods {
		seen[name] = true
		want, known := expectedWriteMethod[name]
		if !known {
			t.Errorf("RPC %q has no expected classification in this test — classify it in expectedWriteMethod and in grpcMethodRequiresFullRole", name)
			continue
		}
		fullMethod := "/" + kryptonkvv1.KryptonKV_ServiceDesc.ServiceName + "/" + name
		assert.Equal(t, want, grpcMethodRequiresFullRole(fullMethod), "RPC %s", name)
	}
	for name := range expectedWriteMethod {
		assert.True(t, seen[name], "expectedWriteMethod references %q, which no longer exists on KryptonKV_ServiceDesc — update this test", name)
	}
}

// --- the ACL file is read strictly (review round 13, R13-N6) ---

func TestLoadACLFileRefusesAFieldNoUserHasAndDataAfterTheList(t *testing.T) {
	// {"role":"full","readonly":true} did nothing about the second, silently.
	_, err := loadACLFile(writeACLFile(t, `[{"username":"app","password":"x","role":"full","readonly":true}]`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "readonly", "it names the field")

	_, err = loadACLFile(writeACLFile(t, `[{"username":"app","password":"x","role":"full"}] [{"username":"b"}]`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "after the list")

	_, err = loadACLFile(writeACLFile(t, `[{"username":"app","password":"x","role":"full"}]`))
	assert.NoError(t, err)
}

// ACL LIST prints a line for each user and the log names them: a name with a newline forged lines in both.
func TestLoadACLFileRefusesAUsernameThatCouldForgeALogOrListLine(t *testing.T) {
	for name, user := range map[string]string{
		"newline":      "a\\nuser root role:admin",
		"space":        "a b",
		"tab":          "a\\tb",
		"NUL":          "a\\u0000b",
		"escape":       "a\\u001b[2Jb",
		"unicode line": "a\\u2028b",
		"too long":     strings.Repeat("u", maxACLUsernameLen+1),
	} {
		_, err := loadACLFile(writeACLFile(t, `[{"username":"`+user+`","password":"x","role":"full"}]`))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "username", name)
	}
	for _, user := range []string{"app", "svc-1", "svc_2", "a.b@example.com", "Ünïcode", strings.Repeat("u", maxACLUsernameLen)} {
		_, err := loadACLFile(writeACLFile(t, `[{"username":"`+user+`","password":"x","role":"full"}]`))
		assert.NoError(t, err, user)
	}
}
