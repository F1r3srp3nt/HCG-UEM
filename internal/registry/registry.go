// Package registry is the HCG UEM Device Registry persistence layer.
//
// 0.1.0-dev persists one JSON document written atomically (temp file,
// fsync, rename, 0600), the same approach as HCG Server's internal/jsonstore.
// The Store interface is the seam for a future PostgreSQL backend (see
// docs/ARCHITECTURE.md); nothing else in HCG UEM depends on the file format.
//
// Short-lived security material — device challenges and authorization
// contexts — is deliberately NOT persisted: after a restart they are gone,
// which fails safe (clients simply authenticate again).
package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/posture"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

// StateSchema versions the persisted document.
const StateSchema = "hcg.uem.state/1"

// EnrollmentCodeRecord is a stored enrollment code. Only the hash of the
// secret is kept.
type EnrollmentCodeRecord struct {
	ID          string                  `json:"id"`
	SecretHash  string                  `json:"secretHash"`
	Request     c.EnrollmentCodeRequest `json:"request"`
	CreatedBy   string                  `json:"createdBy"`
	CreatedAt   time.Time               `json:"createdAt"`
	ExpiresAt   time.Time               `json:"expiresAt"`
	UsedAt      *time.Time              `json:"usedAt,omitempty"`
	UsedBy      string                  `json:"usedByDevice,omitempty"`
	RevokedAt   *time.Time              `json:"revokedAt,omitempty"`
	RevokedBy   string                  `json:"revokedBy,omitempty"`
	BadAttempts int                     `json:"badAttempts"`
}

// EnrollmentRecord tracks one enrollment request.
type EnrollmentRecord struct {
	ID          string             `json:"id"`
	DeviceID    string             `json:"deviceId"`
	Method      c.EnrollmentMethod `json:"method"`
	CodeID      string             `json:"codeId,omitempty"`
	RequestedBy string             `json:"requestedBy,omitempty"` // HCG Connect subject
	ApprovalID  string             `json:"approvalId,omitempty"`
	CreatedAt   time.Time          `json:"createdAt"`
	ExpiresAt   time.Time          `json:"expiresAt"`
}

// State is the persisted registry.
type State struct {
	Schema       string                             `json:"schema"`
	Revision     int64                              `json:"revision"` // global security revision
	Devices      map[string]*c.Device               `json:"devices"`
	Codes        map[string]*EnrollmentCodeRecord   `json:"enrollmentCodes"`
	Enrollments  map[string]*EnrollmentRecord       `json:"enrollments"`
	Approvals    map[string]*c.Approval             `json:"approvals"`
	Restrictions map[string]*c.EmergencyRestriction `json:"restrictions"`
	Catalog      trust.Catalog                      `json:"trustCatalog"`
	Policies     policy.Set                         `json:"policies"`
	Compliance   posture.CompliancePolicy           `json:"compliance"`
	Fingerprints map[string]string                  `json:"fingerprints"` // key fingerprint → device ID (all credentials ever, so keys are never reused)
}

// NewState returns an empty state with the given defaults.
func NewState(cat trust.Catalog, pol policy.Set, comp posture.CompliancePolicy) *State {
	return &State{Schema: StateSchema, Revision: 1, Devices: map[string]*c.Device{}, Codes: map[string]*EnrollmentCodeRecord{},
		Enrollments: map[string]*EnrollmentRecord{}, Approvals: map[string]*c.Approval{},
		Restrictions: map[string]*c.EmergencyRestriction{}, Catalog: cat, Policies: pol, Compliance: comp,
		Fingerprints: map[string]string{}}
}

// Store loads and saves the state.
type Store interface {
	Load() (*State, error)
	Save(*State) error
}

// ErrNoState is returned by Load when nothing has been saved yet.
var ErrNoState = errors.New("no saved state")

// MemStore keeps a JSON copy in memory (tests).
type MemStore struct {
	mu   sync.Mutex
	data []byte
}

// Load implements Store.
func (m *MemStore) Load() (*State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.data == nil {
		return nil, ErrNoState
	}
	var s State
	return &s, json.Unmarshal(m.data, &s)
}

// Save implements Store.
func (m *MemStore) Save(s *State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.data = b
	m.mu.Unlock()
	return nil
}

// FileStore persists to a JSON file.
type FileStore struct{ Path string }

// Load implements Store.
func (f FileStore) Load() (*State, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("registry state %s is corrupt: %w", f.Path, err)
	}
	if s.Schema != StateSchema {
		return nil, fmt.Errorf("registry state %s has schema %q, expected %s", f.Path, s.Schema, StateSchema)
	}
	return &s, nil
}

// Save implements Store (atomic replace).
func (f FileStore) Save(s *State) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}
