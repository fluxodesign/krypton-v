package main

import (
	"fmt"
	"net"
	"strconv"
	"unicode"
)

const (
	// maxEpochJump bounds how far ahead of this sentinel's own configEpoch an
	// incoming Announce/RequestVote may claim to be in one message, and is also
	// the most epoch credit a sentinel keeps (see sentinel.epochCredit), so the
	// total it can be moved on others' word is bounded over time too. Failed
	// elections retry at most once per backoff and each bumps the epoch by one,
	// and a restarted sentinel re-learns the fleet's epoch from its state file
	// and its peers, so the window has to be roomy — but finite: without it a
	// single message carrying an epoch near MaxInt64 would make every later,
	// legitimate Announce look stale.
	maxEpochJump = 1024

	// maxCandidateIDLen bounds RequestVote's candidate_id, which is stored in
	// votedFor for the life of the process.
	maxCandidateIDLen = 256
)

// validateNodeAddr checks that addr is a plain host:port: a non-empty host
// free of whitespace and control characters, and a numeric port in 1-65535.
// Addresses are later interpolated into log lines and RESP commands, so
// anything beyond that is refused at the door rather than escaped at each use.
func validateNodeAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("empty host in %q", addr)
	}
	if err := rejectControlOrSpace(host); err != nil {
		return fmt.Errorf("host in %q: %w", addr, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port in %q must be a number between 1 and 65535", addr)
	}
	return nil
}

func rejectControlOrSpace(s string) error {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("contains whitespace or a control character")
		}
	}
	return nil
}

// validateEpoch rejects an epoch that is negative or implausibly far ahead of
// current, the sentinel's own configEpoch.
func validateEpoch(epoch, current int64) error {
	if epoch < 0 {
		return fmt.Errorf("epoch %d is negative", epoch)
	}
	// epoch >= 0 and current >= 0, so the subtraction cannot overflow.
	if epoch > current && epoch-current > maxEpochJump {
		return fmt.Errorf("epoch %d is more than %d ahead of this sentinel's epoch %d", epoch, maxEpochJump, current)
	}
	return nil
}

// isLoopbackListenAddr mirrors cmd/kryptonkv-server/tls.go's function of the
// same name — duplicated rather than shared, per this repo's precedent for
// small cross-binary helpers. Anything it can't prove is loopback (an empty
// host, a wildcard, an unresolved hostname) counts as not loopback, so the
// startup safety check errs toward refusing.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateReplicaPriority rejects --replica-priority entries that are not nodes
// this sentinel monitors. An entry is a promotion target: the sentinel sends it
// the monitor password and REPLICAOF NO ONE, so a typo or a foreign address
// would hand a credential, and a primary's role, to a node nobody configured.
func validateReplicaPriority(priority []string, monitored map[string]struct{}) error {
	for _, addr := range priority {
		if _, ok := monitored[addr]; !ok {
			return fmt.Errorf("--replica-priority names %q, which is not --monitor-addr or one of --monitor-replicas", addr)
		}
	}
	return nil
}

// validateDistinctPasswords rejects a --client-password equal to --peer-password.
// The client one is handed to applications to ask where the primary is, and is
// meant never to let its holder vote or announce a failover; if it were also the
// peer password it would do exactly that.
func validateDistinctPasswords(peerPassword, clientPassword string) error {
	if peerPassword != "" && clientPassword != "" && passwordsEqual(peerPassword, clientPassword) {
		return fmt.Errorf("--client-password must differ from --peer-password: applications hold the client password, and with the peer password they could cast votes and announce failovers")
	}
	return nil
}

// plaintextCredentialProblems lists the credentials this configuration would send
// over a connection that is neither encrypted nor to the local machine, which
// exposes the secret to anyone on the path and does not verify who receives it.
// The nodes and peers are as configured; a loopback
// address is exempt, and so is anything dialled over TLS. --refuse-plaintext-credentials
// turns this list into a startup refusal; without it, it is only warned about.
func plaintextCredentialProblems(monitorPassword string, monitorTLS bool, monitorNodes []string, peerPassword string, peerTLS bool, listen string, peers []string) []string {
	var problems []string
	if monitorPassword != "" && !monitorTLS {
		for _, node := range monitorNodes {
			if !isLoopbackListenAddr(node) {
				problems = append(problems, fmt.Sprintf("--monitor-password would be sent to %s in plain text (use --monitor-tls)", node))
				break
			}
		}
	}
	if peerPassword != "" && !peerTLS {
		where := ""
		if !isLoopbackListenAddr(listen) {
			where = "--listen " + listen + " is not loopback"
		}
		for _, p := range peers {
			if !isLoopbackListenAddr(p) {
				where = "peer " + p + " is not loopback"
				break
			}
		}
		if where != "" {
			problems = append(problems, "--peer-password would travel between sentinels in plain text, as "+where+" (use --tls-cert-file and --tls-key-file)")
		}
	}
	return problems
}
