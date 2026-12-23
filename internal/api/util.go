package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func asError[T error](err error, target *T) bool {
	return errors.As(err, target)
}

func decodeAny(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	return v
}

// extractList normalises the various list shapes returned by ME Frp 5.0
// (arrays, or objects keyed by id) into a slice of objects.
func extractList(raw json.RawMessage, key string) []map[string]any {
	root := decodeAny(raw)
	if root == nil {
		return nil
	}
	if key != "" {
		if m, ok := root.(map[string]any); ok {
			v, ok := m[key]
			if !ok || v == nil {
				return nil // e.g. {"proxies":[],"nodes":[]} must not become one item
			}
			root = v
		}
	}
	switch v := root.(type) {
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case map[string]any:
		// Either a single object or a map keyed by id/runId.
		out := make([]map[string]any, 0, len(v))
		allObjects := len(v) > 0
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				allObjects = false
				break
			}
			out = append(out, m)
		}
		if allObjects {
			return out
		}
		return []map[string]any{v}
	default:
		return nil
	}
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case float32:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	case bool:
		if n {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f
	default:
		return 0
	}
}

func toString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case nil:
		return ""
	case float64:
		if s == float64(int64(s)) {
			return strconv.FormatInt(int64(s), 10)
		}
		return strconv.FormatFloat(s, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(s)
	default:
		return fmt.Sprint(s)
	}
}

func toBool(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case float64:
		return b != 0
	case int:
		return b != 0
	case string:
		l := strings.ToLower(strings.TrimSpace(b))
		return l == "true" || l == "1" || l == "yes"
	default:
		return false
	}
}

func pickString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s := toString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func pickInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if i := toInt(v); i != 0 {
				return i
			}
		}
	}
	return 0
}

func pickBool(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return toBool(v)
		}
	}
	return false
}

// pickMap returns a string-keyed object for the first matching key, or an
// empty object when missing / not an object (ME Frp expects {} not null).
func pickMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if mm, ok := v.(map[string]any); ok {
				return mm
			}
		}
	}
	return map[string]any{}
}

// bodyStringField turns an incoming JSON value into the string form expected
// by the upstream API. Arrays (e.g. locations as ["/a","/b"]) are serialised
// as JSON strings, mirroring the official web client.
func bodyStringField(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
		return ""
	default:
		return toString(v)
	}
}

func bodyMap(r *http.Request) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return m, nil
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("请求体不是合法 JSON: %w", err)
	}
	return m, nil
}
