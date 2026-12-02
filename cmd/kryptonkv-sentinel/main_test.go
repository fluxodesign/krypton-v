package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitAddrListEmptyReturnsNil(t *testing.T) {
	got, err := splitAddrList("", "--monitor-replicas")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestSplitAddrListValid(t *testing.T) {
	got, err := splitAddrList("10.0.0.1:6379,10.0.0.2:6379", "--monitor-replicas")
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.1:6379", "10.0.0.2:6379"}, got)
}

func TestSplitAddrListTrimsWhitespaceAndSkipsEmptyEntries(t *testing.T) {
	got, err := splitAddrList(" 10.0.0.1:6379 , , 10.0.0.2:6379", "--sentinel-peers")
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.1:6379", "10.0.0.2:6379"}, got)
}

func TestSplitAddrListRejectsMalformedEntry(t *testing.T) {
	_, err := splitAddrList("10.0.0.1:6379,not-a-host-port", "--monitor-replicas")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--monitor-replicas")
	assert.Contains(t, err.Error(), "not-a-host-port")
}

func TestValidateQuorumFloorRejectsNonMajority(t *testing.T) {
	err := validateQuorumFloor(2, 4) // fleet of 5, quorum 2 is not a majority
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a strict majority")
}

func TestValidateQuorumFloorAcceptsStrictMajority(t *testing.T) {
	err := validateQuorumFloor(3, 4) // fleet of 5, quorum 3 is a majority
	require.NoError(t, err)
}

func TestValidateQuorumFloorSingleSentinelNeedsQuorumOne(t *testing.T) {
	require.NoError(t, validateQuorumFloor(1, 0))
}

func TestValidateQuorumFloorTwoSentinelsRequiresQuorumTwo(t *testing.T) {
	require.Error(t, validateQuorumFloor(1, 1), "quorum 1 of a 2-sentinel fleet allows split-brain")
	require.NoError(t, validateQuorumFloor(2, 1))
}
