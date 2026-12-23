package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("SecretPass2026")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "scrypt$16384$8$1$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	if !VerifyPassword("SecretPass2026", hash) {
		t.Fatal("expected matching password to verify")
	}
	if VerifyPassword("WrongPass2026", hash) {
		t.Fatal("expected wrong password to fail")
	}
	if VerifyPassword("SecretPass2026", "malformed$hash") {
		t.Fatal("expected malformed hash to fail")
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	if missing := ValidatePassword("StrongPass99", true); len(missing) != 0 {
		t.Fatalf("expected valid password, got missing: %v", missing)
	}
	if missing := ValidatePassword(DefaultPassword, true); len(missing) != 1 || missing[0] != "default_password" {
		t.Fatalf("expected default password rejection, got: %v", missing)
	}
	if missing := ValidatePassword("short1", true); len(missing) != 2 {
		t.Fatalf("expected min_length and uppercase missing, got: %v", missing)
	}
	if msg := FormatPasswordError([]string{"min_length", "default_password"}); !strings.Contains(msg, DefaultPassword) {
		t.Fatalf("unexpected formatted message: %s", msg)
	}
}

func TestSessionTokenLifecycle(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tok := SignSessionToken("super-secret", time.Hour, now)

	if !VerifySessionToken(tok, "super-secret", now.Add(30*time.Minute)) {
		t.Fatal("expected token to be valid before expiry")
	}
	if VerifySessionToken(tok, "super-secret", now.Add(time.Hour)) {
		t.Fatal("expected token to be expired at boundary")
	}
	if VerifySessionToken(tok, "other-secret", now.Add(time.Minute)) {
		t.Fatal("expected wrong secret to fail")
	}
	if VerifySessionToken(tok+"x", "super-secret", now.Add(time.Minute)) {
		t.Fatal("expected tampered token to fail")
	}
}

func TestStoreDefaultInitChangeAndRevoke(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")

	store, created, err := Open(statePath)
	if err != nil {
		t.Fatalf("Open initial failed: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first run")
	}
	if !store.MustChangePassword() {
		t.Fatal("expected MustChangePassword=true initially")
	}
	if !store.VerifyPassword(DefaultPassword) {
		t.Fatal("expected default password Admin1984 to verify")
	}

	now := time.Now()
	oldTok := store.SignSession(time.Hour, now)
	if !store.VerifySession(oldTok, now) {
		t.Fatal("expected fresh session to verify")
	}

	// Reject keeping Admin1984 as new password.
	var valErr *PasswordValidationError
	if err := store.ChangePassword(DefaultPassword); !errors.As(err, &valErr) {
		t.Fatalf("expected PasswordValidationError for default password, got %v", err)
	}

	// Change to strong password.
	if err := store.ChangePassword("NewStrongPass2026"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if store.MustChangePassword() {
		t.Fatal("expected MustChangePassword=false after password change")
	}
	if store.VerifySession(oldTok, now) {
		t.Fatal("expected old session to be revoked after password change")
	}
	if !store.VerifyPassword("NewStrongPass2026") || store.VerifyPassword(DefaultPassword) {
		t.Fatal("password state mismatch after change")
	}

	// Reload from disk and verify durability.
	reloaded, created2, err := Open(statePath)
	if err != nil {
		t.Fatalf("Open reload failed: %v", err)
	}
	if created2 || reloaded.MustChangePassword() || !reloaded.VerifyPassword("NewStrongPass2026") {
		t.Fatal("reloaded state did not match persisted values")
	}

	// RevokeSessions rotates secret without altering password.
	tok2 := reloaded.SignSession(time.Hour, now)
	if err := reloaded.RevokeSessions(); err != nil {
		t.Fatalf("RevokeSessions failed: %v", err)
	}
	if reloaded.VerifySession(tok2, now) {
		t.Fatal("expected session invalidated after RevokeSessions")
	}
	if !reloaded.VerifyPassword("NewStrongPass2026") {
		t.Fatal("expected password unchanged after RevokeSessions")
	}

	// ResetToDefault restores Admin1984 and MustChangePassword=true.
	if err := reloaded.ResetToDefault(); err != nil {
		t.Fatalf("ResetToDefault failed: %v", err)
	}
	if !reloaded.MustChangePassword() || !reloaded.VerifyPassword(DefaultPassword) {
		t.Fatal("ResetToDefault did not restore default password")
	}
}

func TestStoreCorruptFileFailsLoudly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{bad-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(path); err == nil {
		t.Fatal("expected error for corrupt state.json")
	}
}

func TestRateLimiterWindowAndReset(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rl := NewRateLimiter(3, 60*time.Second)
	rl.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if ok, _ := rl.Check("1.2.3.4"); !ok {
			t.Fatalf("expected attempt %d to be allowed", i)
		}
		rl.RecordFailure("1.2.3.4")
	}

	ok, retryAfter := rl.Check("1.2.3.4")
	if ok || retryAfter != 60 {
		t.Fatalf("expected lockout for 60s, got ok=%v retry=%d", ok, retryAfter)
	}
	if okOther, _ := rl.Check("5.6.7.8"); !okOther {
		t.Fatal("expected other client key unaffected")
	}

	now = now.Add(61 * time.Second)
	if ok, _ := rl.Check("1.2.3.4"); !ok {
		t.Fatal("expected lockout to expire after window")
	}

	rl.RecordFailure("1.2.3.4")
	rl.Reset("1.2.3.4")
	rl.RecordFailure("1.2.3.4")
	rl.RecordFailure("1.2.3.4")
	if ok, _ := rl.Check("1.2.3.4"); !ok {
		t.Fatal("expected Reset to clear previous failures")
	}
}
