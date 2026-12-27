package mcpclient

import (
	"errors"
	"fmt"

	"github.com/yetone/alma/server-go/internal/jsonx"
	"github.com/yetone/alma/server-go/internal/lazyre"
)

// MCP env and headers may name a Settings → Secrets entry as ${NAME}.
// Only secrets marked env:on are resolved, and only when referenced: MCP
// servers do not inherit the agent shell's injected secrets. $NAME without
// braces is left as written. Marketplace install already uses ${KEY}.
var (
	secretRefRe  = lazyre.New(`\$\{([^}]*)\}`)
	secretNameRe = lazyre.New(`^[A-Z][A-Z0-9_]{0,63}$`)
)

// errSecretsUnread is returned when a placeholder is present and the
// secrets store could not be read. The cause is omitted so a decrypt
// failure cannot leak a value.
var errSecretsUnread = errors.New("could not read secrets")

func hasSecretRef(s string) bool {
	return secretRefRe.FindStringIndex(s) != nil
}

func mapHasSecretRef(obj *jsonx.Object) bool {
	if obj == nil {
		return false
	}
	for _, k := range obj.Keys() {
		v := obj.Val(k)
		if v == nil {
			continue
		}
		if hasSecretRef(jsonx.ToString(v)) {
			return true
		}
	}
	return false
}

// expandSecretRefs replaces every ${NAME} in s with secrets[NAME]. A
// missing or invalid name fails; the error names the placeholder, never
// a secret value.
func expandSecretRefs(s, field, key string, secrets map[string]string) (string, error) {
	if !hasSecretRef(s) {
		return s, nil
	}
	var fail error
	out := secretRefRe.ReplaceAllStringFunc(s, func(m string) string {
		if fail != nil {
			return m
		}
		name := m[2 : len(m)-1]
		if !secretNameRe.MatchString(name) {
			fail = fmt.Errorf("%s %s: ${%s} is not a valid secret name", field, key, name)
			return m
		}
		v, ok := secrets[name]
		if !ok {
			fail = fmt.Errorf("%s %s: ${%s} is not a secret with env injection on", field, key, name)
			return m
		}
		return v
	})
	if fail != nil {
		return "", fail
	}
	return out, nil
}

// expandSecretMap copies obj with ${NAME} expanded in each value.
func expandSecretMap(obj *jsonx.Object, field string, secrets map[string]string) (*jsonx.Object, error) {
	if obj == nil {
		return nil, nil
	}
	out := jsonx.NewObject()
	for _, k := range obj.Keys() {
		v := obj.Val(k)
		if v == nil {
			continue
		}
		exp, err := expandSecretRefs(jsonx.ToString(v), field, k, secrets)
		if err != nil {
			return nil, err
		}
		out.Set(k, exp)
	}
	return out, nil
}

// secretMap is the env:on secrets used to expand mcp.json placeholders.
// A read error is returned only when env or headers actually contain a
// ${NAME} reference, so a server with no placeholders still starts.
func (m *Manager) secretMap(need bool) (map[string]string, error) {
	if m.SecretEnv == nil {
		return map[string]string{}, nil
	}
	got, err := m.SecretEnv()
	if err != nil {
		if need {
			return nil, errSecretsUnread
		}
		return map[string]string{}, nil
	}
	if got == nil {
		return map[string]string{}, nil
	}
	return got, nil
}
