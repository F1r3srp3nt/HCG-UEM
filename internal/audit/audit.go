// Package audit is the HCG UEM Audit Vault: an append-only, hash-chained
// record of every security-relevant event.
//
// Each record carries the SHA-256 of the previous record, so any edit,
// deletion or reordering of history is detected by Verify. The file
// backend opens the log O_APPEND and fsyncs each record. Hash chaining
// detects tampering; it does not prevent an attacker with file-system
// access from truncating the tail, which is why exports (Snapshot) should
// be copied to separate storage (see docs/AUDIT-AND-RECOVERY.md).
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

// Record is one audit event.
type Record struct {
	Schema   string            `json:"schema"`
	Seq      int64             `json:"seq"`
	At       time.Time         `json:"at"`
	Actor    c.Actor           `json:"actor"`
	Action   string            `json:"action"`
	Target   string            `json:"target,omitempty"`
	Outcome  string            `json:"outcome"` // success | denied | failed
	Reason   string            `json:"reason,omitempty"`
	Evidence c.Evidence        `json:"evidence,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
	Prev     string            `json:"prev"`
	Hash     string            `json:"hash"`
}

// GenesisHash is the Prev of the first record.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

func (r Record) computeHash() string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Log is an append-only hash-chained audit log.
type Log struct {
	mu      sync.Mutex
	records []Record
	file    *os.File
	now     func() time.Time
}

// NewMemory returns an in-memory log (tests and ephemeral development).
func NewMemory() *Log { return &Log{now: time.Now} }

// OpenFile opens (or creates) a JSONL audit log, verifying the existing chain.
func OpenFile(path string) (*Log, error) {
	l := &Log{now: time.Now}
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				f.Close()
				return nil, fmt.Errorf("audit log %s is corrupt at record %d: %w", path, len(l.records)+1, err)
			}
			l.records = append(l.records, r)
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
		if err := Verify(l.records); err != nil {
			return nil, fmt.Errorf("audit log %s failed verification: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l.file = f
	return l, nil
}

// SetClock overrides the clock (tests).
func (l *Log) SetClock(now func() time.Time) { l.now = now }

// Append adds a record, filling Seq, At, Prev and Hash.
func (l *Log) Append(r Record) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Schema = c.AuditSchema
	r.Seq = int64(len(l.records)) + 1
	r.At = l.now().UTC()
	r.Prev = GenesisHash
	if n := len(l.records); n > 0 {
		r.Prev = l.records[n-1].Hash
	}
	if r.Outcome == "" {
		r.Outcome = "success"
	}
	r.Hash = r.computeHash()
	if l.file != nil {
		b, _ := json.Marshal(r)
		if _, err := l.file.Write(append(b, '\n')); err != nil {
			return Record{}, fmt.Errorf("audit write failed: %w", err)
		}
		if err := l.file.Sync(); err != nil {
			return Record{}, fmt.Errorf("audit sync failed: %w", err)
		}
	}
	l.records = append(l.records, r)
	return r, nil
}

// Records returns a copy of records matching filter (nil = all), newest last.
func (l *Log) Records(filter func(Record) bool) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Record, 0, len(l.records))
	for _, r := range l.records {
		if filter == nil || filter(r) {
			out = append(out, r)
		}
	}
	return out
}

// Head returns the latest sequence number and hash.
func (l *Log) Head() (int64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.records) == 0 {
		return 0, GenesisHash
	}
	r := l.records[len(l.records)-1]
	return r.Seq, r.Hash
}

// VerifyAll verifies the whole chain held by the log.
func (l *Log) VerifyAll() error { return Verify(l.Records(nil)) }

// Close closes the backing file.
func (l *Log) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

// Verify checks sequence numbers, links and hashes of a record slice.
func Verify(rs []Record) error {
	prev := GenesisHash
	for i, r := range rs {
		if r.Seq != int64(i)+1 {
			return fmt.Errorf("record %d has sequence %d", i+1, r.Seq)
		}
		if r.Prev != prev {
			return fmt.Errorf("record %d does not link to its predecessor", r.Seq)
		}
		if r.computeHash() != r.Hash {
			return fmt.Errorf("record %d has been altered", r.Seq)
		}
		prev = r.Hash
	}
	return nil
}
