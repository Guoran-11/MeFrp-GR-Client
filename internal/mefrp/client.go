// Package mefrp is a thin ME Frp 5.0 Open API client.
//
// It replaces the mixed MEFrpLib/raw-requests layer of V1 and centralises
// User-Agent, Bearer auth, WAF/HTML detection, 401/429 handling and retries.
package mefrp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Kind classifies upstream failures so callers can react uniformly.
type Kind int

const (
	KindNetwork Kind = iota
	KindWAF
	KindUnauthorized
	KindRateLimit
	KindAPI
)

// Error is a typed upstream error.
type Error struct {
	Kind    Kind
	Status  int
	Code    int
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return "upstream error"
}

func (e *Error) Unwrap() error { return e.Cause }

// IsUnauthorized reports whether err is an authentication failure.
func IsUnauthorized(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == KindUnauthorized
}

// IsWAF reports whether the response looked like an HTML WAF challenge page.
func IsWAF(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == KindWAF
}

// Response is the standard ME Frp API envelope.
type Response struct {
	Code    int             `json:"code"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
}

// Client talks to https://api.mefrp.com/api.
type Client struct {
	BaseURL   string
	Token     string
	UserAgent string
	HTTP      *http.Client
	// Headers carries optional extra request headers (e.g. Origin/Referer for
	// the passkey endpoints that require a trusted browser origin).
	Headers http.Header
}

// New creates a client with sane timeouts.
func New(baseURL, token, userAgent string) *Client {
	if baseURL == "" {
		baseURL = "https://api.mefrp.com/api"
	}
	return &Client{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		Token:     token,
		UserAgent: userAgent,
		HTTP:      &http.Client{Timeout: 20 * time.Second},
	}
}

// Do performs an API request and decodes the envelope.
func (c *Client) Do(ctx context.Context, method, path string, body any) (*Response, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, &Error{Kind: KindAPI, Message: "请求序列化失败: " + err.Error(), Cause: err}
		}
		payload = b
	} else if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
		payload = []byte("{}")
	}

	var lastErr error
	maxAttempts := 1
	if method == http.MethodGet {
		maxAttempts = 2
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 800 * time.Millisecond):
			}
		}
		resp, err := c.doOnce(ctx, method, path, payload)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		var e *Error
		if errors.As(err, &e) {
			// Rate limit: retry with backoff (max 2 extra attempts handled below).
			if e.Kind == KindRateLimit && attempt == 0 {
				maxAttempts = 2
				continue
			}
			if e.Kind == KindNetwork && method == http.MethodGet {
				continue
			}
			return nil, err
		}
		return nil, err
	}
	return nil, lastErr
}

func (c *Client) doOnce(ctx context.Context, method, path string, payload []byte) (*Response, error) {
	url := c.BaseURL + path
	var rdr io.Reader
	if payload != nil {
		rdr = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, &Error{Kind: KindNetwork, Message: "构造请求失败: " + err.Error(), Cause: err}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vs := range c.Headers {
		if strings.EqualFold(k, "Authorization") {
			continue
		}
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	httpResp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &Error{Kind: KindNetwork, Message: "网络请求失败: " + err.Error(), Cause: err}
	}
	defer httpResp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, 16<<20))
	if err != nil {
		return nil, &Error{Kind: KindNetwork, Status: httpResp.StatusCode, Message: "读取响应失败: " + err.Error(), Cause: err}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		return nil, &Error{
			Kind:    KindWAF,
			Status:  httpResp.StatusCode,
			Message: "请求被 ME Frp 的 CDN/WAF 拦截（返回了网页而非 JSON），请稍后重试或检查网络环境",
		}
	}
	if httpResp.StatusCode == http.StatusUnauthorized {
		// Some public endpoints (e.g. /public/accessAuth/redeem) answer HTTP 401
		// with a specific business message; keep it when the body is JSON.
		msg := "登录已过期，请重新登录"
		var env Response
		if json.Unmarshal(trimmed, &env) == nil && strings.TrimSpace(env.Message) != "" {
			msg = env.Message
		}
		return nil, &Error{Kind: KindUnauthorized, Status: 401, Code: 401, Message: msg}
	}
	if httpResp.StatusCode == http.StatusTooManyRequests {
		return nil, &Error{Kind: KindRateLimit, Status: 429, Message: "请求过于频繁，请稍后再试"}
	}

	var env Response
	if err := json.Unmarshal(trimmed, &env); err != nil {
		msg := fmt.Sprintf("上游响应解析失败 (HTTP %d)", httpResp.StatusCode)
		snippet := string(trimmed)
		if len(snippet) > 120 {
			snippet = snippet[:120]
		}
		if snippet != "" {
			msg += ": " + snippet
		}
		return nil, &Error{Kind: KindAPI, Status: httpResp.StatusCode, Message: msg, Cause: err}
	}
	switch env.Code {
	case 200:
		return &env, nil
	case 401:
		return nil, &Error{Kind: KindUnauthorized, Status: httpResp.StatusCode, Code: 401, Message: orDefault(env.Message, "登录已过期，请重新登录")}
	case 429:
		return nil, &Error{Kind: KindRateLimit, Status: httpResp.StatusCode, Code: 429, Message: orDefault(env.Message, "请求过于频繁，请稍后再试")}
	default:
		return nil, &Error{Kind: KindAPI, Status: httpResp.StatusCode, Code: env.Code, Message: orDefault(env.Message, fmt.Sprintf("上游返回错误 (code=%d)", env.Code))}
	}
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// Decode unmarshals resp.Data into out.
func Decode(resp *Response, out any) error {
	if resp == nil || len(resp.Data) == 0 || string(resp.Data) == "null" {
		return nil
	}
	return json.Unmarshal(resp.Data, out)
}

// DataMap decodes resp.Data as a JSON object.
func DataMap(resp *Response) map[string]any {
	m := map[string]any{}
	if resp == nil {
		return m
	}
	_ = json.Unmarshal(resp.Data, &m)
	return m
}
