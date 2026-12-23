package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTokenEncryptedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const token = "super-secret-access-token-1234567890"
	if err := s.SaveToken(token); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}

	// The raw file must not contain the plaintext token.
	raw, err := os.ReadFile(filepath.Join(dir, "session.dat"))
	if err != nil {
		t.Fatalf("read session.dat: %v", err)
	}
	if strings.Contains(string(raw), token) {
		t.Fatal("token stored in plaintext")
	}
	if len(raw) < 20 {
		t.Fatalf("ciphertext suspiciously short: %d", len(raw))
	}

	// A fresh store with the same data dir can decrypt it.
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("New(2): %v", err)
	}
	if got := s2.LoadToken(); got != token {
		t.Fatalf("LoadToken = %q, want %q", got, token)
	}

	s2.ClearToken()
	if got := s2.LoadToken(); got != "" {
		t.Fatalf("after ClearToken LoadToken = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "session.dat")); !os.IsNotExist(err) {
		t.Fatalf("session.dat should be removed, err=%v", err)
	}
}

func TestTokenTamperedFailsClosed(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	if err := s.SaveToken("abc"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "session.dat")
	raw, _ := os.ReadFile(path)
	raw[len(raw)-2] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s2, _ := New(dir)
	if got := s2.LoadToken(); got != "" {
		t.Fatalf("tampered token should fail closed, got %q", got)
	}
}

func TestTrafficSeries(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	today := time.Now().Format("2006-01-02")
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	s.RecordTrafficTotal(yesterday, 30.75)
	s.RecordTrafficTotal(today, 3.33)
	s.RecordTrafficTotal(today, 3.33) // last sample of the day wins

	series := s.TrafficSeries(7)
	if len(series) != 7 {
		t.Fatalf("len = %d, want 7", len(series))
	}
	last := series[len(series)-1]
	if last.Date != time.Now().Format("1/2") {
		t.Errorf("last date = %q", last.Date)
	}
	if last.Total != 3.33 || last.Up != 0 || last.Down != 0 {
		t.Errorf("last point = %+v", last)
	}
	// Usage is derived from the drop relative to the previous sampled day.
	if last.Used != 27.42 {
		t.Errorf("last used = %v, want 27.42", last.Used)
	}
	prev := series[len(series)-2]
	if prev.Total != 30.75 {
		t.Errorf("prev point = %+v", prev)
	}
	if series[0].Total != 0 {
		t.Errorf("oldest point should be zero: %+v", series[0])
	}

	// Persisted across reopen.
	s2, _ := New(dir)
	series2 := s2.TrafficSeries(1)
	if len(series2) != 1 || series2[0].Total != 3.33 {
		t.Errorf("reloaded series = %+v", series2)
	}

	// Clamping.
	if got := len(s.TrafficSeries(0)); got != 7 {
		t.Errorf("days=0 -> %d, want 7", got)
	}
	if got := len(s.TrafficSeries(500)); got != 90 {
		t.Errorf("days=500 -> %d, want 90", got)
	}
}

func TestTrafficUsedTracking(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	today := time.Now().Format("2006-01-02")
	s.RecordTrafficTotal(today, 100)
	s.RecordTrafficTotal(today, 80)  // consumed 20 MB
	s.RecordTrafficTotal(today, 120) // sign-in top-up must not count as usage
	s.RecordTrafficTotal(today, 110) // consumed another 10 MB

	series := s.TrafficSeries(1)
	if len(series) != 1 {
		t.Fatalf("series = %+v", series)
	}
	if series[0].Total != 110 || series[0].Used != 30 {
		t.Fatalf("point = %+v, want total=110 used=30", series[0])
	}

	// Persisted across reopen.
	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	again := s2.TrafficSeries(1)
	if again[0].Used != 30 {
		t.Errorf("reloaded used = %v, want 30", again[0].Used)
	}
}
