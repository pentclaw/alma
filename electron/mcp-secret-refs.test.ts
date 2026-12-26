import { describe, expect, test } from 'vitest';
import { expandMCPSecretMap, expandMCPSecretRefs, mapHasMCPSecretRef } from './mcp-secret-refs';

describe('MCP secret references', () => {
    const secrets = { GH_TOKEN: 'tok-value-not-for-logs', OTHER: 'other-value' };

    test('expands ${NAME} in env and header values', () => {
        expect(expandMCPSecretRefs('Bearer ${GH_TOKEN}', 'headers', 'Authorization', secrets)).toBe('Bearer tok-value-not-for-logs');
        expect(expandMCPSecretMap({ API_KEY: '${GH_TOKEN}', PLAIN: 'literal' }, 'env', secrets)).toEqual({
            API_KEY: 'tok-value-not-for-logs',
            PLAIN: 'literal',
        });
    });

    test('leaves $NAME without braces and plain literals unchanged', () => {
        expect(expandMCPSecretRefs('$GH_TOKEN', 'env', 'K', secrets)).toBe('$GH_TOKEN');
        expect(expandMCPSecretRefs('plain', 'env', 'K', secrets)).toBe('plain');
        expect(mapHasMCPSecretRef({ K: '$GH_TOKEN' })).toBe(false);
        expect(mapHasMCPSecretRef({ K: '${GH_TOKEN}' })).toBe(true);
    });

    test('does not copy unreferenced secrets into the map', () => {
        const out = expandMCPSecretMap({ API_KEY: '${GH_TOKEN}' }, 'env', {
            GH_TOKEN: 'abc123',
            UNUSED: 'should-not-appear',
        });
        expect(out).toEqual({ API_KEY: 'abc123' });
        expect(out).not.toHaveProperty('UNUSED');
    });

    test('fails loudly on a missing or invalid name without leaking a value', () => {
        expect(() => expandMCPSecretRefs('${MISSING}', 'env', 'API_KEY', secrets)).toThrow('${MISSING}');
        try {
            expandMCPSecretRefs('${MISSING}', 'env', 'API_KEY', secrets);
        } catch (e) {
            expect(String(e)).not.toContain('tok-value-not-for-logs');
        }
        expect(() => expandMCPSecretRefs('${not-valid}', 'headers', 'Authorization', secrets)).toThrow('not a valid secret name');
    });
});
