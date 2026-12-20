import type {
  StoredVaultSecretRecord,
  StoredVaultUpstreamRecord,
  VaultReminderTier,
  VaultScope,
  VaultUpstreamProviderKind,
} from "../../vault/vault-types.ts";
import type { StoredWebAuthnChallenge, StoredWebAuthnCredential } from "../../vault/vault-webauthn.ts";
import type { RequestTransaction } from "./connection-request-store.ts";
import type { RuntimeRow } from "./runtime-sql.ts";

import { readInteger, readString } from "./runtime-sql.ts";

const secretColumns =
  "scope, name, folder, ciphertext, hint, description, created_at, updated_at, expires_at, provider, rotation_url, last_rotated_at, reminded_tier";

export interface VaultMoveUpdate {
  folder: string;
  ciphertext: string;
  description?: string;
  hasDescription?: boolean;
  updatedAt: string;
}

export type VaultMoveResult =
  | { status: "updated"; record: StoredVaultSecretRecord }
  | { status: "not_found" }
  | { status: "conflict" };

export interface VaultSecretMetaUpdate {
  expiresAt?: string;
  keyProvider?: string;
  rotationUrl?: string;
  remindedTier?: VaultReminderTier;
}

export interface VaultReminderMark {
  scope: VaultScope;
  folder: string;
  name: string;
  tier: VaultReminderTier;
}

export interface IVaultStore {
  listSecrets(scope?: VaultScope): Promise<StoredVaultSecretRecord[]>;
  getSecret(scope: VaultScope, name: string, folder?: string): Promise<StoredVaultSecretRecord | undefined>;
  listSecretsByName(scope: VaultScope, name: string): Promise<StoredVaultSecretRecord[]>;
  upsertSecret(record: StoredVaultSecretRecord): Promise<void>;
  moveSecret(scope: VaultScope, fromFolder: string, name: string, update: VaultMoveUpdate): Promise<VaultMoveResult>;
  deleteSecret(scope: VaultScope, name: string, folder?: string): Promise<boolean>;
  updateSecretMeta(
    scope: VaultScope,
    folder: string,
    name: string,
    meta: VaultSecretMetaUpdate,
  ): Promise<StoredVaultSecretRecord | undefined>;
  markReminded(marks: readonly VaultReminderMark[]): Promise<void>;
  getCronState(key: string): Promise<string | undefined>;
  setCronState(key: string, value: string, updatedAt: string): Promise<void>;
  listUpstreamConfigs(): Promise<StoredVaultUpstreamRecord[]>;
  getUpstreamConfig(scope: VaultScope): Promise<StoredVaultUpstreamRecord | undefined>;
  upsertUpstreamConfig(record: StoredVaultUpstreamRecord): Promise<void>;
  deleteUpstreamConfig(scope: VaultScope): Promise<boolean>;
  listWebAuthnCredentials(): Promise<StoredWebAuthnCredential[]>;
  getWebAuthnCredential(credentialId: string): Promise<StoredWebAuthnCredential | undefined>;
  insertWebAuthnCredential(record: StoredWebAuthnCredential): Promise<void>;
  updateWebAuthnCredentialUsage(credentialId: string, signCount: number, lastUsedAt: string): Promise<void>;
  deleteWebAuthnCredential(credentialId: string): Promise<boolean>;
  insertWebAuthnChallenge(record: StoredWebAuthnChallenge): Promise<void>;
  consumeWebAuthnChallenge(challenge: string, kind: "register" | "authenticate", nowIso: string): Promise<boolean>;
}

/**
 * Persistent storage for encrypted Vault secrets and per-scope upstream adapter configs.
 * Secrets are uniquely keyed by `(scope, folder, name)` so multi-env and multi-host keys
 * can reuse clean service key names across folders.
 */
export class SqlVaultStore implements IVaultStore {
  private readonly transaction: RequestTransaction;

  constructor(transaction: RequestTransaction) {
    this.transaction = transaction;
  }

  async listSecrets(scope?: VaultScope): Promise<StoredVaultSecretRecord[]> {
    const [rows] = await this.transaction([
      scope
        ? {
            sql: `
              select ${secretColumns}
              from vault_secrets
              where scope = ?
              order by folder asc, name asc
            `,
            values: [scope],
          }
        : {
            sql: `
              select ${secretColumns}
              from vault_secrets
              order by scope asc, folder asc, name asc
            `,
            values: [],
          },
    ]);
    return (rows ?? []).map(readSecretRow);
  }

  async getSecret(scope: VaultScope, name: string, folder = ""): Promise<StoredVaultSecretRecord | undefined> {
    const [rows] = await this.transaction([
      {
        sql: `
          select ${secretColumns}
          from vault_secrets
          where scope = ? and folder = ? and name = ?
        `,
        values: [scope, folder, name],
      },
    ]);
    const row = rows?.[0];
    return row ? readSecretRow(row) : undefined;
  }

  async listSecretsByName(scope: VaultScope, name: string): Promise<StoredVaultSecretRecord[]> {
    const [rows] = await this.transaction([
      {
        sql: `
          select ${secretColumns}
          from vault_secrets
          where scope = ? and name = ?
          order by folder asc
        `,
        values: [scope, name],
      },
    ]);
    return (rows ?? []).map(readSecretRow);
  }

  async upsertSecret(record: StoredVaultSecretRecord): Promise<void> {
    await this.transaction([
      {
        sql: `
          insert into vault_secrets (
            scope, folder, name, ciphertext, hint, description, created_at, updated_at,
            expires_at, provider, rotation_url, last_rotated_at, reminded_tier
          )
          values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          on conflict(scope, folder, name) do update set
            ciphertext = excluded.ciphertext,
            hint = excluded.hint,
            description = excluded.description,
            updated_at = excluded.updated_at,
            expires_at = excluded.expires_at,
            provider = excluded.provider,
            rotation_url = excluded.rotation_url,
            last_rotated_at = excluded.last_rotated_at,
            reminded_tier = excluded.reminded_tier
        `,
        values: [
          record.scope,
          record.folder,
          record.name,
          record.ciphertext,
          record.hint,
          record.description ?? null,
          record.createdAt,
          record.updatedAt,
          record.expiresAt ?? null,
          record.keyProvider ?? null,
          record.rotationUrl ?? null,
          record.lastRotatedAt ?? null,
          record.remindedTier ?? null,
        ],
      },
    ]);
  }

  async moveSecret(
    scope: VaultScope,
    fromFolder: string,
    name: string,
    update: VaultMoveUpdate,
  ): Promise<VaultMoveResult> {
    if (fromFolder !== update.folder) {
      const existingTarget = await this.getSecret(scope, name, update.folder);
      if (existingTarget) {
        return { status: "conflict" };
      }
    }

    try {
      const [rows] = await this.transaction([
        update.hasDescription
          ? {
              sql: `
                update vault_secrets
                set folder = ?, ciphertext = ?, description = ?, updated_at = ?
                where scope = ? and folder = ? and name = ?
                returning ${secretColumns}
              `,
              values: [
                update.folder,
                update.ciphertext,
                update.description ?? null,
                update.updatedAt,
                scope,
                fromFolder,
                name,
              ],
            }
          : {
              sql: `
                update vault_secrets
                set folder = ?, ciphertext = ?, updated_at = ?
                where scope = ? and folder = ? and name = ?
                returning ${secretColumns}
              `,
              values: [update.folder, update.ciphertext, update.updatedAt, scope, fromFolder, name],
            },
      ]);
      const row = rows?.[0];
      return row ? { status: "updated", record: readSecretRow(row) } : { status: "not_found" };
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        return { status: "conflict" };
      }
      throw error;
    }
  }

  async deleteSecret(scope: VaultScope, name: string, folder = ""): Promise<boolean> {
    const [rows] = await this.transaction([
      {
        sql: "delete from vault_secrets where scope = ? and folder = ? and name = ? returning name",
        values: [scope, folder, name],
      },
    ]);
    return (rows?.length ?? 0) > 0;
  }

  async updateSecretMeta(
    scope: VaultScope,
    folder: string,
    name: string,
    meta: VaultSecretMetaUpdate,
  ): Promise<StoredVaultSecretRecord | undefined> {
    const [rows] = await this.transaction([
      {
        sql: `
          update vault_secrets
          set expires_at = ?, provider = ?, rotation_url = ?, reminded_tier = ?
          where scope = ? and folder = ? and name = ?
          returning ${secretColumns}
        `,
        values: [
          meta.expiresAt ?? null,
          meta.keyProvider ?? null,
          meta.rotationUrl ?? null,
          meta.remindedTier ?? null,
          scope,
          folder,
          name,
        ],
      },
    ]);
    const row = rows?.[0];
    return row ? readSecretRow(row) : undefined;
  }

  async markReminded(marks: readonly VaultReminderMark[]): Promise<void> {
    if (marks.length === 0) {
      return;
    }
    await this.transaction(
      marks.map((mark) => ({
        sql: "update vault_secrets set reminded_tier = ? where scope = ? and folder = ? and name = ?",
        values: [mark.tier, mark.scope, mark.folder, mark.name],
      })),
    );
  }

  async getCronState(key: string): Promise<string | undefined> {
    const [rows] = await this.transaction([{ sql: "select value from vault_cron_state where key = ?", values: [key] }]);
    const row = rows?.[0];
    return row ? readString(row, "value") : undefined;
  }

  async setCronState(key: string, value: string, updatedAt: string): Promise<void> {
    await this.transaction([
      {
        sql: `
          insert into vault_cron_state (key, value, updated_at)
          values (?, ?, ?)
          on conflict(key) do update set value = excluded.value, updated_at = excluded.updated_at
        `,
        values: [key, value, updatedAt],
      },
    ]);
  }

  async listUpstreamConfigs(): Promise<StoredVaultUpstreamRecord[]> {
    const [rows] = await this.transaction([
      {
        sql: `
          select scope, provider, config_ciphertext, label, created_at, updated_at
          from vault_upstream_configs
          order by scope asc
        `,
        values: [],
      },
    ]);
    return (rows ?? []).map(readUpstreamRow);
  }

  async getUpstreamConfig(scope: VaultScope): Promise<StoredVaultUpstreamRecord | undefined> {
    const [rows] = await this.transaction([
      {
        sql: `
          select scope, provider, config_ciphertext, label, created_at, updated_at
          from vault_upstream_configs
          where scope = ?
        `,
        values: [scope],
      },
    ]);
    const row = rows?.[0];
    return row ? readUpstreamRow(row) : undefined;
  }

  async upsertUpstreamConfig(record: StoredVaultUpstreamRecord): Promise<void> {
    await this.transaction([
      {
        sql: `
          insert into vault_upstream_configs (scope, provider, config_ciphertext, label, created_at, updated_at)
          values (?, ?, ?, ?, ?, ?)
          on conflict(scope) do update set
            provider = excluded.provider,
            config_ciphertext = excluded.config_ciphertext,
            label = excluded.label,
            updated_at = excluded.updated_at
        `,
        values: [
          record.scope,
          record.provider,
          record.configCiphertext,
          record.label ?? null,
          record.createdAt,
          record.updatedAt,
        ],
      },
    ]);
  }

  async deleteUpstreamConfig(scope: VaultScope): Promise<boolean> {
    const [rows] = await this.transaction([
      {
        sql: "delete from vault_upstream_configs where scope = ? returning scope",
        values: [scope],
      },
    ]);
    return (rows?.length ?? 0) > 0;
  }

  async listWebAuthnCredentials(): Promise<StoredWebAuthnCredential[]> {
    const [rows] = await this.transaction([
      {
        sql: `
          select credential_id, public_key_spki, algorithm, sign_count, label, transports, created_at, last_used_at
          from vault_webauthn_credentials
          order by created_at asc
        `,
        values: [],
      },
    ]);
    return (rows ?? []).map(readWebAuthnCredentialRow);
  }

  async getWebAuthnCredential(credentialId: string): Promise<StoredWebAuthnCredential | undefined> {
    const [rows] = await this.transaction([
      {
        sql: `
          select credential_id, public_key_spki, algorithm, sign_count, label, transports, created_at, last_used_at
          from vault_webauthn_credentials
          where credential_id = ?
        `,
        values: [credentialId],
      },
    ]);
    const row = rows?.[0];
    return row ? readWebAuthnCredentialRow(row) : undefined;
  }

  async insertWebAuthnCredential(record: StoredWebAuthnCredential): Promise<void> {
    await this.transaction([
      {
        sql: `
          insert into vault_webauthn_credentials (
            credential_id, public_key_spki, algorithm, sign_count, label, transports, created_at, last_used_at
          )
          values (?, ?, ?, ?, ?, ?, ?, ?)
        `,
        values: [
          record.credentialId,
          record.publicKeySpki,
          record.algorithm,
          record.signCount,
          record.label,
          record.transports.length > 0 ? JSON.stringify(record.transports) : null,
          record.createdAt,
          record.lastUsedAt ?? null,
        ],
      },
    ]);
  }

  async updateWebAuthnCredentialUsage(credentialId: string, signCount: number, lastUsedAt: string): Promise<void> {
    await this.transaction([
      {
        sql: `
          update vault_webauthn_credentials
          set sign_count = ?, last_used_at = ?
          where credential_id = ?
        `,
        values: [signCount, lastUsedAt, credentialId],
      },
    ]);
  }

  async deleteWebAuthnCredential(credentialId: string): Promise<boolean> {
    const [rows] = await this.transaction([
      {
        sql: "delete from vault_webauthn_credentials where credential_id = ? returning credential_id",
        values: [credentialId],
      },
    ]);
    return (rows?.length ?? 0) > 0;
  }

  async insertWebAuthnChallenge(record: StoredWebAuthnChallenge): Promise<void> {
    await this.transaction([
      {
        sql: "delete from vault_webauthn_challenges where expires_at <= ?",
        values: [record.createdAt],
      },
      {
        sql: `
          insert into vault_webauthn_challenges (challenge, kind, expires_at, created_at)
          values (?, ?, ?, ?)
        `,
        values: [record.challenge, record.kind, record.expiresAt, record.createdAt],
      },
    ]);
  }

  async consumeWebAuthnChallenge(
    challenge: string,
    kind: "register" | "authenticate",
    nowIso: string,
  ): Promise<boolean> {
    const [rows] = await this.transaction([
      {
        sql: `
          delete from vault_webauthn_challenges
          where challenge = ? and kind = ? and expires_at > ?
          returning challenge
        `,
        values: [challenge, kind, nowIso],
      },
    ]);
    return (rows?.length ?? 0) > 0;
  }
}

function isUniqueConstraintError(error: unknown): boolean {
  if (!error || typeof error !== "object") {
    return false;
  }
  const pgCode = (error as { code?: unknown }).code;
  if (pgCode === "23505" || pgCode === "SQLITE_CONSTRAINT_PRIMARYKEY" || pgCode === "SQLITE_CONSTRAINT_UNIQUE") {
    return true;
  }
  const message = error instanceof Error ? error.message : String(error);
  return /unique constraint|primary key|duplicate key/i.test(message);
}

function readSecretRow(row: RuntimeRow): StoredVaultSecretRecord {
  return {
    scope: readString(row, "scope") as VaultScope,
    name: readString(row, "name"),
    folder: row.folder == null ? "" : readString(row, "folder"),
    ciphertext: readString(row, "ciphertext"),
    hint: readString(row, "hint"),
    description: row.description == null ? undefined : readString(row, "description"),
    createdAt: readString(row, "created_at"),
    updatedAt: readString(row, "updated_at"),
    expiresAt: row.expires_at == null ? undefined : readString(row, "expires_at"),
    keyProvider: row.provider == null ? undefined : readString(row, "provider"),
    rotationUrl: row.rotation_url == null ? undefined : readString(row, "rotation_url"),
    lastRotatedAt: row.last_rotated_at == null ? undefined : readString(row, "last_rotated_at"),
    remindedTier: row.reminded_tier == null ? undefined : (readString(row, "reminded_tier") as VaultReminderTier),
  };
}

function readUpstreamRow(row: RuntimeRow): StoredVaultUpstreamRecord {
  return {
    scope: readString(row, "scope") as VaultScope,
    provider: readString(row, "provider") as VaultUpstreamProviderKind,
    configCiphertext: readString(row, "config_ciphertext"),
    label: row.label == null ? undefined : readString(row, "label"),
    createdAt: readString(row, "created_at"),
    updatedAt: readString(row, "updated_at"),
  };
}

function readWebAuthnCredentialRow(row: RuntimeRow): StoredWebAuthnCredential {
  let transports: string[] = [];
  if (row.transports != null) {
    try {
      const parsed = JSON.parse(readString(row, "transports")) as unknown;
      if (Array.isArray(parsed)) {
        transports = parsed.filter((item): item is string => typeof item === "string");
      }
    } catch {
      transports = [];
    }
  }
  return {
    credentialId: readString(row, "credential_id"),
    publicKeySpki: readString(row, "public_key_spki"),
    algorithm: readInteger(row, "algorithm"),
    signCount: readInteger(row, "sign_count"),
    label: readString(row, "label"),
    transports,
    createdAt: readString(row, "created_at"),
    lastUsedAt: row.last_used_at == null ? undefined : readString(row, "last_used_at"),
  };
}
