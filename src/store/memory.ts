import { randomUUID } from 'node:crypto';
import type { AuthRequest, ClientRecord, CodeRecord, GrantRecord, Note, RefreshTokenRecord, Store, UseResult } from './types.js';

/** The same behavior as the DynamoDB store, in memory. Used by the tests; `now` is injectable so tests can move time. */
export class MemoryStore implements Store {
  private clients = new Map<string, { client: ClientRecord; expiresAt?: number }>();
  private requests = new Map<string, AuthRequest>();
  private codes = new Map<string, CodeRecord>();
  private grants = new Map<string, GrantRecord>();
  private refresh = new Map<string, RefreshTokenRecord>();
  private counters = new Map<string, number>();
  private notes = new Map<string, Note[]>();

  constructor(private readonly now: () => number = () => Math.floor(Date.now() / 1000)) {}

  private live<T extends { expiresAt?: number }>(item: T | undefined): T | null {
    return item && (item.expiresAt === undefined || item.expiresAt > this.now()) ? item : null;
  }

  async putClient(client: ClientRecord, expiresAt?: number) {
    this.clients.set(client.clientId, expiresAt === undefined ? { client } : { client, expiresAt });
  }
  async getClient(clientId: string) {
    return this.live(this.clients.get(clientId))?.client ?? null;
  }
  async keepClient(clientId: string) {
    const entry = this.clients.get(clientId);
    if (entry) this.clients.set(clientId, { client: entry.client });
  }

  async putAuthRequest(request: AuthRequest) {
    this.requests.set(request.id, structuredClone(request));
  }
  async getAuthRequest(id: string) {
    const r = this.live(this.requests.get(id));
    return r ? structuredClone(r) : null;
  }
  async takeAuthRequest(id: string) {
    const r = this.live(this.requests.get(id));
    this.requests.delete(id);
    return r ? structuredClone(r) : null;
  }

  async putCode(code: CodeRecord) {
    this.codes.set(code.codeHash, { ...code });
  }
  async getCode(codeHash: string) {
    const c = this.live(this.codes.get(codeHash));
    return c ? { ...c } : null;
  }
  async useCode(codeHash: string): Promise<UseResult<CodeRecord>> {
    const c = this.live(this.codes.get(codeHash));
    if (!c) return { kind: 'unknown' };
    if (c.usedAt !== undefined) return { kind: 'reused', record: { ...c } };
    c.usedAt = this.now();
    return { kind: 'used', record: { ...c } };
  }

  async putGrant(grant: GrantRecord) {
    this.grants.set(grant.grantId, { ...grant });
  }
  async getGrant(grantId: string) {
    const g = this.live(this.grants.get(grantId));
    return g ? { ...g } : null;
  }
  async revokeGrant(grantId: string) {
    const g = this.grants.get(grantId);
    if (g && g.revokedAt === undefined) g.revokedAt = this.now();
  }

  async putRefreshToken(token: RefreshTokenRecord) {
    this.refresh.set(token.tokenHash, { ...token });
  }
  async getRefreshToken(tokenHash: string) {
    const t = this.live(this.refresh.get(tokenHash));
    return t ? { ...t } : null;
  }
  async rotateRefreshToken(tokenHash: string): Promise<UseResult<RefreshTokenRecord>> {
    const t = this.live(this.refresh.get(tokenHash));
    if (!t) return { kind: 'unknown' };
    if (t.rotatedAt !== undefined) return { kind: 'reused', record: { ...t } };
    t.rotatedAt = this.now();
    return { kind: 'used', record: { ...t } };
  }

  async hit(key: string, windowSeconds: number) {
    const k = `${key}#${Math.floor(this.now() / windowSeconds)}`;
    const n = (this.counters.get(k) ?? 0) + 1;
    this.counters.set(k, n);
    return n;
  }

  async addNote(userId: string, text: string) {
    const note = { id: randomUUID(), text, createdAt: this.now() };
    this.notes.set(userId, [note, ...(this.notes.get(userId) ?? [])]);
    return note;
  }
  async listNotes(userId: string, limit: number) {
    return (this.notes.get(userId) ?? []).slice(0, limit);
  }
}
