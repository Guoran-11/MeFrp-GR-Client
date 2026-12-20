package mefrp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoSuccessAndHeaders(t *testing.T) {
	var gotAuth, gotUA, gotBody, gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.Header.Get("User-Agent")
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"data":{"ok":true},"message":"成功"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "secret-token", "TestClient/1.0 (contact@example.com)")
	resp, err := c.Do(context.Background(), http.MethodPost, "/auth/proxy/list", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Code != 200 || resp.Message != "成功" {
		t.Fatalf("unexpected envelope: %+v", resp)
	}
	m := DataMap(resp)
	if m["ok"] != true {
		t.Fatalf("unexpected data: %v", m)
	}
	if gotAuth != "Bearer secret-token" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotUA != "TestClient/1.0 (contact@example.com)" {
		t.Errorf("User-Agent = %q", gotUA)
	}
	if gotMethod != http.MethodPost || gotPath != "/auth/proxy/list" {
		t.Errorf("request = %s %s", gotMethod, gotPath)
	}
	if gotBody != "{}" {
		t.Errorf("empty POST body should be {}, got %q", gotBody)
	}
}

func TestDoWAFHTML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Blocked by WAF</body></html>"))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	_, err := c.Do(context.Background(), http.MethodGet, "/auth/user/info", nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsWAF(err) {
		t.Fatalf("expected KindWAF, got %v", err)
	}
	var me *Error
	if !errors.As(err, &me) || me.Kind != KindWAF {
		t.Fatalf("unexpected error type: %#v", err)
	}
	if !strings.Contains(err.Error(), "WAF") {
		t.Errorf("message should mention WAF: %v", err)
	}
}

func TestDoHTTP401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"Unauthorized"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	_, err := c.Do(context.Background(), http.MethodGet, "/auth/user/info", nil)
	if err == nil || !IsUnauthorized(err) {
		t.Fatalf("expected unauthorized, got %v", err)
	}
}

func TestDoEnvelope401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":401,"message":"token 已失效"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	_, err := c.Do(context.Background(), http.MethodGet, "/auth/user/info", nil)
	if err == nil || !IsUnauthorized(err) {
		t.Fatalf("expected unauthorized, got %v", err)
	}
	if !strings.Contains(err.Error(), "token 已失效") {
		t.Errorf("message lost: %v", err)
	}
}

func TestDoRateLimitRetriesOnce(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":429,"message":"too fast"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":200,"data":{"ok":1},"message":"ok"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	c.HTTP.Timeout = 5 * time.Second
	resp, err := c.Do(context.Background(), http.MethodPost, "/auth/proxy/create", map[string]any{"x": 1})
	if err != nil {
		t.Fatalf("expected retry success, got %v", err)
	}
	if resp.Code != 200 {
		t.Fatalf("unexpected code %d", resp.Code)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Errorf("hits = %d, want 2", got)
	}
}

func TestDoRateLimitExhausted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"code":429,"message":"too fast"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	_, err := c.Do(context.Background(), http.MethodPost, "/auth/proxy/create", map[string]any{})
	var me *Error
	if !errors.As(err, &me) || me.Kind != KindRateLimit {
		t.Fatalf("expected rate limit error, got %v", err)
	}
}

func TestDoAPICodeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":403,"message":"没有权限"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	_, err := c.Do(context.Background(), http.MethodGet, "/auth/user/info", nil)
	var me *Error
	if !errors.As(err, &me) || me.Kind != KindAPI || me.Code != 403 {
		t.Fatalf("expected API error code 403, got %v", err)
	}
	if me.Message != "没有权限" {
		t.Errorf("message = %q", me.Message)
	}
}

func TestDoInvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json at all"))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok", "ua")
	_, err := c.Do(context.Background(), http.MethodGet, "/auth/user/info", nil)
	var me *Error
	if !errors.As(err, &me) || me.Kind != KindAPI {
		t.Fatalf("expected API parse error, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDoNetworkRetriesGET(t *testing.T) {
	var calls int32
	c := New("http://upstream.invalid", "tok", "ua")
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return nil, errors.New("connection reset")
		}
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"code":200,"data":{},"message":"ok"}`)),
			Request:    r,
		}, nil
	})}
	resp, err := c.Do(context.Background(), http.MethodGet, "/auth/user/info", nil)
	if err != nil {
		t.Fatalf("expected retry success, got %v", err)
	}
	if resp.Code != 200 || atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("code=%d calls=%d", resp.Code, calls)
	}
}

func TestDoNetworkPOSTNoRetry(t *testing.T) {
	var calls int32
	c := New("http://upstream.invalid", "tok", "ua")
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("connection reset")
	})}
	_, err := c.Do(context.Background(), http.MethodPost, "/auth/proxy/create", map[string]any{})
	var me *Error
	if !errors.As(err, &me) || me.Kind != KindNetwork {
		t.Fatalf("expected network error, got %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("POST must not be retried, calls=%d", got)
	}
}
