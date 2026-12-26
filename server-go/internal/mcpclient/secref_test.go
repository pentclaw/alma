package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/yetone/alma/server-go/internal/jsonx"
)

func TestExpandSecretRefs(t *testing.T) {
	secrets := map[string]string{"GH_TOKEN": "tok-value-not-for-logs", "OTHER": "other-value"}

	got, err := expandSecretRefs("Bearer ${GH_TOKEN}", "headers", "Authorization", secrets)
	if err != nil {
		t.Fatal(err)
	}
	if got != "Bearer tok-value-not-for-logs" {
		t.Fatalf("expanded = %q", got)
	}

	got, err = expandSecretRefs("plain", "env", "K", secrets)
	if err != nil || got != "plain" {
		t.Fatalf("literal: %q %v", got, err)
	}

	got, err = expandSecretRefs("$GH_TOKEN", "env", "K", secrets)
	if err != nil || got != "$GH_TOKEN" {
		t.Fatalf("$NAME without braces should stay: %q %v", got, err)
	}

	_, err = expandSecretRefs("${MISSING}", "env", "API_KEY", secrets)
	if err == nil || !strings.Contains(err.Error(), "${MISSING}") {
		t.Fatalf("missing ref: %v", err)
	}
	if strings.Contains(err.Error(), "tok-value-not-for-logs") {
		t.Fatalf("error leaked a secret value: %v", err)
	}

	_, err = expandSecretRefs("${not-valid}", "headers", "Authorization", secrets)
	if err == nil || !strings.Contains(err.Error(), "not a valid secret name") {
		t.Fatalf("invalid name: %v", err)
	}
}

func TestExpandSecretMapDoesNotCopyUnreferenced(t *testing.T) {
	in := jsonx.NewObject()
	in.Set("API_KEY", "${GH_TOKEN}")
	in.Set("PLAIN", "literal")
	out, err := expandSecretMap(in, "env", map[string]string{"GH_TOKEN": "abc123", "UNUSED": "should-not-appear"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Val("API_KEY") != "abc123" || out.Val("PLAIN") != "literal" {
		t.Fatalf("expanded map = %s", jsonx.MarshalString(out))
	}
	if out.Has("UNUSED") {
		t.Fatal("unreferenced secret was copied into env")
	}
	if in.Val("API_KEY") != "${GH_TOKEN}" {
		t.Fatal("expand mutated the original config")
	}
}

func TestStdioEnvResolvesSecretRefs(t *testing.T) {
	dump := filepath.Join(t.TempDir(), "env.txt")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeJSON, _ := json.Marshal(exe)
	dumpJSON, _ := json.Marshal(dump)
	cfg := `{"mcpServers":{"probe":{"command":` + string(exeJSON) + `,"env":{"MCP_TEST_SERVER":"envdump","MCP_TEST_DUMP":` + string(dumpJSON) + `,"MCP_PROBE":"${PROBE_TOKEN}"}}}}`
	m, _, _ := newTestManager(t, cfg)
	m.SecretEnv = func() (map[string]string, error) {
		return map[string]string{"PROBE_TOKEN": "stdio-secret-value", "UNRELATED_SECRET": "must-not-leak"}, nil
	}
	m.Initialize(context.Background())

	got := jsonx.MarshalString(m.View().Status())
	if !strings.Contains(got, `{"name":"probe","initialized":true`) {
		t.Fatalf("stdio server did not start: %s", got)
	}
	body, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) < 1 || lines[0] != "stdio-secret-value" {
		t.Fatalf("stdio env MCP_PROBE = %q, want the resolved secret", body)
	}
	if len(lines) > 1 && lines[1] != "" {
		t.Fatalf("unreferenced env:on secret reached the MCP subprocess: %q", lines[1])
	}
}

func TestStdioEnvUnresolvedSecretFailsLoudly(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeJSON, _ := json.Marshal(exe)
	cfg := `{"mcpServers":{"probe":{"command":` + string(exeJSON) + `,"env":{"MCP_TEST_SERVER":"ok","MCP_PROBE":"${MISSING_TOKEN}"}}}}`
	m, _, _ := newTestManager(t, cfg)
	m.SecretEnv = func() (map[string]string, error) {
		return map[string]string{"OTHER": "value-must-not-appear"}, nil
	}
	m.Initialize(context.Background())

	var probe ServerState
	for _, s := range m.View().Servers {
		if s.Name == "probe" {
			probe = s
		}
	}
	if probe.Initialized || probe.LastError == nil {
		t.Fatalf("unresolved placeholder started the server: %+v", probe)
	}
	if !strings.Contains(*probe.LastError, "${MISSING_TOKEN}") {
		t.Fatalf("lastError = %q", *probe.LastError)
	}
	if strings.Contains(*probe.LastError, "value-must-not-appear") {
		t.Fatalf("lastError leaked a secret value: %q", *probe.LastError)
	}
}

func TestRemoteHeadersResolveSecretRefs(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		if gotAuth == "" {
			gotAuth = r.Header.Get("Authorization")
		}
		mu.Unlock()
		var msg struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&msg)
		if msg.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var result any = map[string]any{}
		switch msg.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "remote", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{}}
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}))
	defer srv.Close()

	m, _, _ := newTestManager(t, `{"mcpServers":{"remote":{"url":"`+srv.URL+`","headers":{"Authorization":"Bearer ${API_TOKEN}"}}}}`)
	m.SecretEnv = func() (map[string]string, error) {
		return map[string]string{"API_TOKEN": "header-secret-value"}, nil
	}
	m.Initialize(context.Background())

	got := jsonx.MarshalString(m.View().Status())
	if !strings.Contains(got, `{"name":"remote","initialized":true`) {
		t.Fatalf("remote server did not start: %s", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer header-secret-value" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
}

func TestRemoteHeadersUnresolvedSecretFailsLoudly(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	m, _, _ := newTestManager(t, `{"mcpServers":{"remote":{"url":"`+srv.URL+`","headers":{"Authorization":"Bearer ${MISSING_TOKEN}"}}}}`)
	m.SecretEnv = func() (map[string]string, error) {
		return map[string]string{}, nil
	}
	m.Initialize(context.Background())

	var remote ServerState
	for _, s := range m.View().Servers {
		if s.Name == "remote" {
			remote = s
		}
	}
	if remote.Initialized || remote.LastError == nil {
		t.Fatalf("unresolved header started the server: %+v", remote)
	}
	if !strings.Contains(*remote.LastError, "${MISSING_TOKEN}") {
		t.Fatalf("lastError = %q", *remote.LastError)
	}
	if strings.Contains(*remote.LastError, "Bearer ${MISSING_TOKEN}") {
		t.Fatalf("placeholder was forwarded: %q", *remote.LastError)
	}
	if hit {
		t.Fatal("remote server was contacted with an unresolved placeholder")
	}
}

func TestSecretReadErrorFailsWhenPlaceholderPresent(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeJSON, _ := json.Marshal(exe)
	cfg := `{"mcpServers":{"probe":{"command":` + string(exeJSON) + `,"env":{"MCP_TEST_SERVER":"ok","MCP_PROBE":"${PROBE_TOKEN}"}}}}`
	m, _, _ := newTestManager(t, cfg)
	m.SecretEnv = func() (map[string]string, error) {
		return nil, errors.New("decrypt failed: super-secret-value")
	}
	m.Initialize(context.Background())

	var probe ServerState
	for _, s := range m.View().Servers {
		if s.Name == "probe" {
			probe = s
		}
	}
	if probe.Initialized || probe.LastError == nil {
		t.Fatalf("secret read error started the server: %+v", probe)
	}
	if !strings.Contains(*probe.LastError, "could not read secrets") {
		t.Fatalf("lastError = %q", *probe.LastError)
	}
	if strings.Contains(*probe.LastError, "super-secret-value") {
		t.Fatalf("lastError leaked a secret value: %q", *probe.LastError)
	}
}
