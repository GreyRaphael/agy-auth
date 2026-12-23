package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	stateVersion = 1
	secretBytes  = 32
)

// PasswordValidationError is returned when a new password violates policy.
type PasswordValidationError struct {
	Missing []string
}

func (e *PasswordValidationError) Error() string {
	return FormatPasswordError(e.Missing)
}

// PersistedState is stored atomically in <binary_dir>/state.json with mode 0600.
type PersistedState struct {
	Version            int    `json:"version"`
	PasswordHash       string `json:"password_hash"`
	MustChangePassword bool   `json:"must_change_password"`
	SessionSecret      string `json:"session_secret"`
	UpdatedAt          string `json:"updated_at"`
}

// Store manages the single-password hash, default-password state, and session signing secret.
type Store struct {
	path  string
	mu    sync.RWMutex
	state PersistedState
}

// Open loads state.json from path, or initializes it with DefaultPassword (Admin1984)
// and must_change_password=true when the file does not exist yet.
// The second return value is true when a fresh default state file was created.
func Open(path string) (*Store, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("read state file %s: %w", path, err)
		}
		st, err := newDefaultState()
		if err != nil {
			return nil, false, err
		}
		if err := writeAtomicJSON(path, st); err != nil {
			return nil, false, err
		}
		return &Store{path: path, state: st}, true, nil
	}

	st, err := parseState(raw, path)
	if err != nil {
		return nil, false, err
	}
	return &Store{path: path, state: st}, false, nil
}

func newDefaultState() (PersistedState, error) {
	hash, err := HashPassword(DefaultPassword)
	if err != nil {
		return PersistedState{}, err
	}
	secret, err := GenerateRandomToken(secretBytes)
	if err != nil {
		return PersistedState{}, err
	}
	return PersistedState{
		Version:            stateVersion,
		PasswordHash:       hash,
		MustChangePassword: true,
		SessionSecret:      secret,
		UpdatedAt:          time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func parseState(raw []byte, path string) (PersistedState, error) {
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("parse state file %s: %w", path, err)
	}
	if st.Version != stateVersion {
		return st, fmt.Errorf("unsupported state version %d in %s", st.Version, path)
	}
	if st.PasswordHash == "" {
		return st, fmt.Errorf("empty password_hash in %s", path)
	}
	if st.SessionSecret == "" {
		return st, fmt.Errorf("empty session_secret in %s", path)
	}
	return st, nil
}

func writeAtomicJSON(path string, st PersistedState) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	suffix, err := GenerateRandomToken(6)
	if err != nil {
		return err
	}
	tmpPath := fmt.Sprintf("%s.%d.%s.tmp", path, os.Getpid(), suffix)
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("write temp state file: %w", err)
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit state file %s: %w", path, err)
	}
	return nil
}

// Path returns the backing state.json file path.
func (s *Store) Path() string {
	return s.path
}

// MustChangePassword reports whether the server is still using the initial default password.
func (s *Store) MustChangePassword() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.MustChangePassword
}

// UpdatedAt returns the RFC3339 timestamp of the latest state mutation.
func (s *Store) UpdatedAt() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.UpdatedAt
}

// VerifyPassword checks candidate against the persisted scrypt hash.
func (s *Store) VerifyPassword(candidate string) bool {
	s.mu.RLock()
	hash := s.state.PasswordHash
	s.mu.RUnlock()
	return VerifyPassword(candidate, hash)
}

// SignSession creates a signed session cookie valid for ttl starting at now.
func (s *Store) SignSession(ttl time.Duration, now time.Time) string {
	s.mu.RLock()
	secret := s.state.SessionSecret
	s.mu.RUnlock()
	return SignSessionToken(secret, ttl, now)
}

// VerifySession checks a session cookie token against the active signing secret.
func (s *Store) VerifySession(token string, now time.Time) bool {
	s.mu.RLock()
	secret := s.state.SessionSecret
	s.mu.RUnlock()
	return VerifySessionToken(token, secret, now)
}

// ChangePassword validates newPassword, updates the hash, clears must_change_password,
// and rotates the session secret so all previous remote cookies are invalidated immediately.
func (s *Store) ChangePassword(newPassword string) error {
	if missing := ValidatePassword(newPassword, true); len(missing) > 0 {
		return &PasswordValidationError{Missing: missing}
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	secret, err := GenerateRandomToken(secretBytes)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	next := PersistedState{
		Version:            stateVersion,
		PasswordHash:       hash,
		MustChangePassword: false,
		SessionSecret:      secret,
		UpdatedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeAtomicJSON(s.path, next); err != nil {
		return err
	}
	s.state = next
	return nil
}

// RevokeSessions rotates the session signing secret without changing the password.
func (s *Store) RevokeSessions() error {
	secret, err := GenerateRandomToken(secretBytes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.state
	next.SessionSecret = secret
	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := writeAtomicJSON(s.path, next); err != nil {
		return err
	}
	s.state = next
	return nil
}

// ResetToDefault restores the default password (Admin1984), re-enables forced password change,
// and revokes every active session.
func (s *Store) ResetToDefault() error {
	next, err := newDefaultState()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeAtomicJSON(s.path, next); err != nil {
		return err
	}
	s.state = next
	return nil
}
