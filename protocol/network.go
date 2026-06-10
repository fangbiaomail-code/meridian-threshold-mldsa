// Package protocol implements Meridian threshold signing protocol with
// TCP networking and WAN simulation using coordinator-based pattern.
package protocol

import (
	"encoding/gob"
	"net"
	"sync"
	"time"
)

// MsgType for protocol messages.
type MsgType int

const (
	MsgCommitment MsgType = iota
	MsgPartialSig
)

// Message exchanged between parties.
type Message struct {
	Type MsgType
	From int
	Data []byte
}

// NetworkParty with TCP networking.
type NetworkParty struct {
	ID        int
	Address   string
	listener  net.Listener
	party     *Party
	WANDelay  time.Duration
	BytesSent int64
	BytesRecv int64
	mu        sync.Mutex
}

// NewNetworkParty creates a networking-capable party.
func NewNetworkParty(id int, address string, party *Party) *NetworkParty {
	return &NetworkParty{
		ID:      id,
		Address: address,
		party:   party,
	}
}

// Start listening for inbound connections.
func (np *NetworkParty) Start() error {
	var err error
	np.listener, err = net.Listen("tcp", np.Address)
	return err
}

// Stop closes the listener.
func (np *NetworkParty) Stop() {
	if np.listener != nil {
		np.listener.Close()
	}
}

// SendTo dials a peer, sends one message, and closes.
func (np *NetworkParty) SendTo(addr string, msg Message) error {
	if np.WANDelay > 0 {
		time.Sleep(np.WANDelay)
	}
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	enc := gob.NewEncoder(conn)
	if err := enc.Encode(msg); err != nil {
		return err
	}
	np.mu.Lock()
	np.BytesSent += int64(len(msg.Data)) + 12
	np.mu.Unlock()
	return nil
}

// ReceiveOne accepts one connection and reads one message.
func (np *NetworkParty) ReceiveOne() (Message, error) {
	conn, err := np.listener.Accept()
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	dec := gob.NewDecoder(conn)
	var msg Message
	if err := dec.Decode(&msg); err != nil {
		return Message{}, err
	}
	if np.WANDelay > 0 {
		time.Sleep(np.WANDelay)
	}
	np.mu.Lock()
	np.BytesRecv += int64(len(msg.Data)) + 12
	np.mu.Unlock()
	return msg, nil
}

// NetworkCoordinator manages the multi-party signing session.
type NetworkCoordinator struct {
	Parties   []*NetworkParty
	Threshold int
	WANDelay  time.Duration
}

// RunRound runs a single broadcast round: all parties send to coordinator,
// coordinator collects. Returns collected messages.
func (nc *NetworkCoordinator) RunRound(msgType MsgType, data map[int][]byte) (map[int]Message, error) {
	n := len(nc.Parties)
	coordAddr := nc.Parties[0].Address
	received := make(map[int]Message)

	// All parties send to coordinator (party 0)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := Message{Type: msgType, From: id, Data: data[id]}
			if id == 0 {
				// Coordinator sends to itself
				received[0] = msg
				return
			}
			nc.Parties[id].SendTo(coordAddr, msg)
		}(i)
	}

	// Coordinator receives from all other parties
	go func() {
		for len(received) < n {
			msg, err := nc.Parties[0].ReceiveOne()
			if err == nil && msg.Type == msgType {
				received[msg.From] = msg
			}
		}
	}()

	wg.Wait()
	return received, nil
}

// RunSigning executes a full signing session over TCP.
func (nc *NetworkCoordinator) RunSigning(round1Data map[int][]byte) (time.Duration, int64, error) {
	// Start coordinator listener
	if err := nc.Parties[0].Start(); err != nil {
		return 0, 0, err
	}
	defer nc.Parties[0].Stop()
	time.Sleep(50 * time.Millisecond)

	start := time.Now()

	// Round 1: commitments
	_, err := nc.RunRound(MsgCommitment, round1Data)
	if err != nil {
		return 0, 0, err
	}

	if nc.WANDelay > 0 {
		time.Sleep(nc.WANDelay)
	}

	// Round 2: partial signatures
	_, err = nc.RunRound(MsgPartialSig, round1Data)
	if err != nil {
		return 0, 0, err
	}

	elapsed := time.Since(start)

	// Total bytes across all parties
	var totalBytes int64
	for _, p := range nc.Parties {
		p.mu.Lock()
		totalBytes += p.BytesSent + p.BytesRecv
		p.mu.Unlock()
	}

	return elapsed, totalBytes, nil
}
