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
// An empty PasswordHash means remote access is disabled (fail-closed).
type PersistedState struct {
	Version       int    `json:"version"`
	PasswordHash  string `json:"password_hash"`
	SessionSecret string `json:"session_secret"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

// Store manages the single remote password hash and session signing secret.
type Store struct {
	path      string
	mu        sync.RWMutex
	persisted bool
	state     PersistedState
}

// Open loads state.json from path, or initializes an unconfigured (fail-closed)
// in-memory state when the file does not exist yet.
func Open(path string) (*Store, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read state file %s: %w", path, err)
		}
		secret, err := GenerateRandomToken(secretBytes)
		if err != nil {
			return nil, err
		}
		return &Store{
			path: path,
			state: PersistedState{
				Version:       stateVersion,
				SessionSecret: secret,
			},
		}, nil
	}

	st, err := parseState(raw, path)
	if err != nil {
		return nil, err
	}
	return &Store{path: path, persisted: true, state: st}, nil
}

func parseState(raw []byte, path string) (PersistedState, error) {
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("parse state file %s: %w", path, err)
	}
	if st.Version != stateVersion {
		return st, fmt.Errorf("unsupported state version %d in %s", st.Version, path)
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

// HasPassword reports whether a remote access password is configured.
func (s *Store) HasPassword() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.PasswordHash != ""
}

// VerifyPassword checks candidate in constant time; returns false when unconfigured.
func (s *Store) VerifyPassword(candidate string) bool {
	s.mu.RLock()
	hash := s.state.PasswordHash
	s.mu.RUnlock()
	if hash == "" {
		_ = VerifyPassword(candidate, dummyHash)
		return false
	}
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
// Always returns false when no password is configured.
func (s *Store) VerifySession(token string, now time.Time) bool {
	s.mu.RLock()
	hasPass := s.state.PasswordHash != ""
	secret := s.state.SessionSecret
	s.mu.RUnlock()
	if !hasPass {
		return false
	}
	return VerifySessionToken(token, secret, now)
}

// SetPassword validates, hashes, and persists a new remote password while
// rotating the session secret so all previous remote cookies stop working immediately.
func (s *Store) SetPassword(newPassword string) error {
	if missing := ValidatePassword(newPassword); len(missing) > 0 {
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
		Version:       stateVersion,
		PasswordHash:  hash,
		SessionSecret: secret,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeAtomicJSON(s.path, next); err != nil {
		return err
	}
	s.state = next
	s.persisted = true
	return nil
}

// ClearPassword removes the remote password (disabling remote access) and revokes all sessions.
func (s *Store) ClearPassword() error {
	secret, err := GenerateRandomToken(secretBytes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := PersistedState{
		Version:       stateVersion,
		PasswordHash:  "",
		SessionSecret: secret,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if s.persisted {
		if err := writeAtomicJSON(s.path, next); err != nil {
			return err
		}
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
	if s.persisted || s.state.PasswordHash != "" {
		if err := writeAtomicJSON(s.path, next); err != nil {
			return err
		}
		s.persisted = true
	}
	s.state = next
	return nil
}
