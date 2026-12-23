package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/scrypt"
)

const (
	DefaultPassword   = "Admin1984"
	MinPasswordLength = 8
	MaxPasswordLength = 128

	scryptN      = 16384
	scryptR      = 8
	scryptP      = 1
	scryptKeyLen = 32
	saltBytes    = 16
	hashPrefix   = "scrypt"
)

// ValidatePassword checks password length, character classes, and (optionally)
// forbids keeping the built-in default password. Password is never trimmed.
func ValidatePassword(password string, rejectDefault bool) []string {
	var missing []string
	if len(password) < MinPasswordLength {
		missing = append(missing, "min_length")
	}
	if len(password) > MaxPasswordLength {
		missing = append(missing, "max_length")
	}
	var hasUpper, hasLower, hasDigit bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if !hasUpper {
		missing = append(missing, "uppercase")
	}
	if !hasLower {
		missing = append(missing, "lowercase")
	}
	if !hasDigit {
		missing = append(missing, "digit")
	}
	if rejectDefault && password == DefaultPassword {
		missing = append(missing, "default_password")
	}
	return missing
}

// FormatPasswordError turns rule identifiers returned by ValidatePassword into a readable Chinese message.
func FormatPasswordError(missing []string) string {
	var parts []string
	for _, rule := range missing {
		switch rule {
		case "min_length":
			parts = append(parts, fmt.Sprintf("长度至少 %d 位", MinPasswordLength))
		case "max_length":
			parts = append(parts, fmt.Sprintf("长度不能超过 %d 位", MaxPasswordLength))
		case "uppercase":
			parts = append(parts, "包含大写字母")
		case "lowercase":
			parts = append(parts, "包含小写字母")
		case "digit":
			parts = append(parts, "包含数字")
		case "default_password":
			parts = append(parts, "不能继续使用默认密码 "+DefaultPassword)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "新密码不符合要求：" + strings.Join(parts, "、") + "。"
}

// GenerateRandomToken returns a URL-safe base64 string backed by n cryptographically random bytes.
func GenerateRandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashPassword derives a salted scrypt hash serialized as scrypt$N$r$p$salt$key.
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	key, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return "", fmt.Errorf("derive scrypt key: %w", err)
	}
	return fmt.Sprintf("%s$%d$%d$%d$%s$%s",
		hashPrefix, scryptN, scryptR, scryptP,
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword compares password against a serialized scrypt hash in constant time.
func VerifyPassword(password, storedHash string) bool {
	parts := strings.Split(storedHash, "$")
	if len(parts) != 6 || parts[0] != hashPrefix {
		return false
	}
	n, err1 := strconv.Atoi(parts[1])
	r, err2 := strconv.Atoi(parts[2])
	p, err3 := strconv.Atoi(parts[3])
	if err1 != nil || err2 != nil || err3 != nil || n <= 1 || r < 1 || p < 1 {
		return false
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawURLEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual, err := scrypt.Key([]byte(password), salt, n, r, p, len(expected))
	if err != nil || len(actual) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

type sessionPayload struct {
	Exp int64 `json:"exp"`
}

func computeHMAC(secret, body string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return mac.Sum(nil)
}

// SignSessionToken mints a stateless HMAC-SHA256 signed cookie token.
func SignSessionToken(secret string, ttl time.Duration, now time.Time) string {
	raw, _ := json.Marshal(sessionPayload{Exp: now.Add(ttl).Unix()})
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(computeHMAC(secret, encoded))
	return encoded + "." + sig
}

// VerifySessionToken validates signature and expiration against secret and now.
func VerifySessionToken(token, secret string, now time.Time) bool {
	if token == "" || secret == "" {
		return false
	}
	dot := strings.IndexByte(token, '.')
	if dot <= 0 || dot != strings.LastIndexByte(token, '.') {
		return false
	}
	encoded := token[:dot]
	sigPart := token[dot+1:]
	if sigPart == "" {
		return false
	}
	provided, err := base64.RawURLEncoding.DecodeString(sigPart)
	if err != nil {
		return false
	}
	expected := computeHMAC(secret, encoded)
	if len(provided) != len(expected) || subtle.ConstantTimeCompare(provided, expected) != 1 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	var payload sessionPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return false
	}
	return payload.Exp > now.Unix()
}
