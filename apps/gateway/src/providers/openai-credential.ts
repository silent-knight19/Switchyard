import type pg from 'pg';
import type { EnvelopeVault } from '../vault/envelope.js';
import { withTenant } from '../db/tenant.js';

export class ProviderCredentialUnavailable extends Error {
  constructor() {
    super('Provider credential unavailable');
    this.name = 'ProviderCredentialUnavailable';
  }
}

export function createProviderCredentialLoader(
  pool: pg.Pool,
  vault: EnvelopeVault,
  provider: string,
) {
  return async (orgId: string): Promise<Buffer> => {
    try {
      const row = await withTenant(pool, orgId, async (client) => {
        const { rows } = await client.query<{
          id: string;
          kek_version: number;
          wrapped_dek: Buffer;
          dek_iv: Buffer;
          dek_auth_tag: Buffer;
          ciphertext: Buffer;
          iv: Buffer;
          auth_tag: Buffer;
        }>(
          `SELECT p.id, o.kek_version, o.wrapped_dek, o.dek_iv, o.dek_auth_tag,
                  p.ciphertext, p.iv, p.auth_tag
             FROM public.provider_keys p JOIN public.organizations o ON o.id = p.org_id
            WHERE p.org_id = $1 AND p.provider = $2 AND p.is_active
            ORDER BY p.created_at DESC, p.id DESC LIMIT 1`,
          [orgId, provider],
        );
        return rows[0];
      });
      if (!row) throw new ProviderCredentialUnavailable();
      return vault.decryptProviderCredential({
        orgId,
        provider,
        providerKeyId: row.id,
        providerEnvelope: { ciphertext: row.ciphertext, iv: row.iv, authTag: row.auth_tag },
        organizationEnvelope: {
          kekVersion: row.kek_version,
          wrappedDek: row.wrapped_dek,
          dekIv: row.dek_iv,
          dekAuthTag: row.dek_auth_tag,
        },
      });
    } catch {
      throw new ProviderCredentialUnavailable();
    }
  };
}

export function createOpenAiCredentialLoader(pool: pg.Pool, vault: EnvelopeVault) {
  return createProviderCredentialLoader(pool, vault, 'openai');
}
