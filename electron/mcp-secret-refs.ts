/**
 * MCP env and headers may name a Settings → Secrets entry as ${NAME}.
 * Only secrets marked env:on are resolved, and only when referenced: MCP
 * servers do not inherit the agent shell's injected secrets. $NAME without
 * braces is left as written. Marketplace install already uses ${KEY}.
 */

const SECRET_REF_RE = /\$\{([^}]*)\}/g;
const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

export function hasMCPSecretRef(value: string): boolean {
    SECRET_REF_RE.lastIndex = 0;
    return SECRET_REF_RE.test(value);
}

export function mapHasMCPSecretRef(map: Record<string, string> | undefined): boolean {
    if (!map) return false;
    return Object.values(map).some(v => typeof v === 'string' && hasMCPSecretRef(v));
}

/**
 * Replaces every ${NAME} in value with secrets[NAME]. A missing or invalid
 * name throws; the error names the placeholder, never a secret value.
 */
export function expandMCPSecretRefs(value: string, field: string, key: string, secrets: Record<string, string>): string {
    if (!hasMCPSecretRef(value)) return value;
    SECRET_REF_RE.lastIndex = 0;
    return value.replace(SECRET_REF_RE, (_m, name: string) => {
        if (!SECRET_NAME_RE.test(name)) {
            throw new Error(`${field} ${key}: \${${name}} is not a valid secret name`);
        }
        if (!Object.prototype.hasOwnProperty.call(secrets, name)) {
            throw new Error(`${field} ${key}: \${${name}} is not a secret with env injection on`);
        }
        return secrets[name];
    });
}

export function expandMCPSecretMap(
    map: Record<string, string> | undefined,
    field: string,
    secrets: Record<string, string>
): Record<string, string> | undefined {
    if (!map) return map;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(map)) {
        if (v == null) continue;
        out[k] = expandMCPSecretRefs(String(v), field, k, secrets);
    }
    return out;
}
