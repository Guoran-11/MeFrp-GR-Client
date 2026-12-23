// Package store persists local state: encrypted access token, traffic samples.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type trafficPoint struct {
	Total float64 `json:"total"`          // MB, last sampled remaining traffic of the day
	Used  float64 `json:"used,omitempty"` // MB, traffic consumed during the day (estimated from samples)
}

// SeriesPoint is one day in the traffic history chart.
type SeriesPoint struct {
	Date  string  `json:"date"`
	Up    float64 `json:"up"`
	Down  float64 `json:"down"`
	Used  float64 `json:"used"`  // MB consumed that day
	Total float64 `json:"total"` // MB remaining at the end of the day
}

// Store is a small JSON-backed store guarded by a mutex.
type Store struct {
	dir         string
	key         []byte
	mu          sync.Mutex
	traffic     map[string]trafficPoint
	trafficFile string
	tokenFile   string
	keyFile     string
}

// New opens (or creates) the store in dir.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:         dir,
		traffic:     map[string]trafficPoint{},
		trafficFile: filepath.Join(dir, "traffic.json"),
		tokenFile:   filepath.Join(dir, "session.dat"),
		keyFile:     filepath.Join(dir, "key.bin"),
	}
	key, err := loadOrCreateKey(s.keyFile)
	if err != nil {
		return nil, err
	}
	s.key = key
	s.loadTraffic()
	return s, nil
}

// Dir returns the data directory.
func (s *Store) Dir() string { return s.dir }

func loadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(b) == 32 {
		return b, nil
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *Store) encrypt(plain []byte) (string, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (s *Store) decrypt(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, data := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, data, nil)
}

// SaveToken stores the access token encrypted at rest.
func (s *Store) SaveToken(token string) error {
	enc, err := s.encrypt([]byte(token))
	if err != nil {
		return err
	}
	return os.WriteFile(s.tokenFile, []byte(enc), 0o600)
}

// LoadToken returns the saved token, or "" when none/invalid.
func (s *Store) LoadToken() string {
	raw, err := os.ReadFile(s.tokenFile)
	if err != nil {
		return ""
	}
	plain, err := s.decrypt(string(raw))
	if err != nil {
		return ""
	}
	return string(plain)
}

// ClearToken removes the saved token.
func (s *Store) ClearToken() {
	_ = os.Remove(s.tokenFile)
}

func (s *Store) loadTraffic() {
	raw, err := os.ReadFile(s.trafficFile)
	if err != nil {
		return
	}
	_ = json.Unmarshal(raw, &s.traffic)
}

func (s *Store) saveTrafficLocked() {
	raw, err := json.MarshalIndent(s.traffic, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(s.trafficFile, raw, 0o600)
}

// RecordTrafficTotal stores the latest sampled account traffic (MB) for date
// and trims entries older than ~400 days. The v5 API exposes no per-user
// history, so the app samples /auth/user/info periodically and keeps the last
// value of each day locally.
func (s *Store) RecordTrafficTotal(date string, totalMB float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.traffic[date]
	used := prev.Used
	// A lower remaining balance means traffic was consumed; a higher one is a
	// sign-in / top-up, which must not be counted as usage.
	if prev.Total > 0 && totalMB < prev.Total {
		used += prev.Total - totalMB
	}
	s.traffic[date] = trafficPoint{Total: totalMB, Used: round2(used)}
	if len(s.traffic) > 400 {
		cutoff := time.Now().AddDate(0, 0, -400).Format("2006-01-02")
		for k := range s.traffic {
			if k < cutoff {
				delete(s.traffic, k)
			}
		}
	}
	s.saveTrafficLocked()
}

// TrafficSeries returns the last `days` days ending today, oldest first.
func (s *Store) TrafficSeries(days int) []SeriesPoint {
	if days < 1 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SeriesPoint, 0, days)
	now := time.Now()
	prevTotal := 0.0
	for i := days - 1; i >= 0; i-- {
		d := now.AddDate(0, 0, -i)
		key := d.Format("2006-01-02")
		p := s.traffic[key]
		used := p.Used
		// Older records only stored the remaining balance: estimate the day's
		// usage from the drop relative to the previous sampled day.
		if used == 0 && p.Total > 0 && prevTotal > 0 && p.Total < prevTotal {
			used = prevTotal - p.Total
		}
		out = append(out, SeriesPoint{
			Date:  d.Format("1/2"),
			Total: round2(p.Total),
			Used:  round2(used),
		})
		if p.Total > 0 {
			prevTotal = p.Total
		}
	}
	return out
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
