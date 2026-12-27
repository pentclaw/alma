package server

import (
	"errors"

	"github.com/yetone/alma/server-go/internal/secrets"
)

// acpSecrets is secretsService's values for the ACP host (G340): what Go
// opens; none when Go does not read the table as Node does, or when
// ALMA_NODE_SECRET_VALUES=1 leaves the secrets to Node.
func (s *Server) acpSecrets() []secrets.Value {
	if !secrets.ValuesInGo() {
		return nil
	}
	db := s.DB()
	if db == nil {
		return nil
	}
	got, why := secrets.Values(db, secrets.Key(s.nodeGetenvOS()("ALMA_SAFE_STORAGE_KEY")))
	if why != "" {
		return nil
	}
	return got
}

// mcpSecretEnv is the env:on secrets MCP env and headers expand ${NAME}
// against. A read failure is returned without the cause, so a decrypt
// error cannot leak a value into the MCP row.
func (s *Server) mcpSecretEnv() (map[string]string, error) {
	if !secrets.ValuesInGo() {
		return nil, errors.New("secrets unavailable")
	}
	db := s.DB()
	if db == nil {
		return nil, errors.New("secrets unavailable")
	}
	got, why := secrets.Values(db, secrets.Key(s.nodeGetenvOS()("ALMA_SAFE_STORAGE_KEY")))
	if why != "" {
		return nil, errors.New("secrets unavailable")
	}
	return secrets.EnvValues(got), nil
}
