import { randomUUID } from 'node:crypto';
import { ConditionalCheckFailedException, DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DeleteCommand, DynamoDBDocumentClient, GetCommand, PutCommand, QueryCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import type { AuthRequest, ClientRecord, CodeRecord, GrantRecord, Note, RefreshTokenRecord, Store, UseResult } from './types.js';

/**
 * One table, `pk` and `sk`, and a `ttl` attribute that DynamoDB uses to delete expired items. TTL deletion runs in the background
 * and can lag, so every read here checks `expiresAt` itself.
 *
 *   CLIENT#<id>      -           a registered or resolved client
 *   REQUEST#<id>     -           an authorization request while the user signs in
 *   CODE#<hash>      -           an authorization code (hashed)
 *   GRANT#<id>       -           a user's approval of a client
 *   REFRESH#<hash>   -           a refresh token (hashed)
 *   RATE#<key>#<n>   -           a rate-limit counter for one window
 *   USER#<id>        NOTE#<t>#<id>   the sample tools' notes
 */
export class DynamoStore implements Store {
  private readonly db: DynamoDBDocumentClient;

  constructor(
    private readonly table: string,
    client = new DynamoDBClient({}),
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {
    this.db = DynamoDBDocumentClient.from(client, { marshallOptions: { removeUndefinedValues: true } });
  }

  private async get<T>(pk: string, sk = '-'): Promise<T | null> {
    const { Item } = await this.db.send(new GetCommand({ TableName: this.table, Key: { pk, sk }, ConsistentRead: true }));
    if (!Item) return null;
    if (typeof Item['expiresAt'] === 'number' && Item['expiresAt'] <= this.now()) return null;
    return Item['data'] as T;
  }

  private async put(pk: string, data: object, expiresAt?: number, sk = '-') {
    await this.db.send(new PutCommand({ TableName: this.table, Item: { pk, sk, data, expiresAt, ttl: expiresAt } }));
  }

  /** Deletes and returns in one call, so only one caller gets the item. */
  private async take<T>(pk: string): Promise<T | null> {
    const { Attributes } = await this.db.send(new DeleteCommand({ TableName: this.table, Key: { pk, sk: '-' }, ReturnValues: 'ALL_OLD' }));
    if (!Attributes) return null;
    if (typeof Attributes['expiresAt'] === 'number' && Attributes['expiresAt'] <= this.now()) return null;
    return Attributes['data'] as T;
  }

  putClient(client: ClientRecord, expiresAt?: number) {
    return this.put(`CLIENT#${client.clientId}`, client, expiresAt);
  }
  getClient(clientId: string) {
    return this.get<ClientRecord>(`CLIENT#${clientId}`);
  }
  async keepClient(clientId: string) {
    await this.db.send(new UpdateCommand({
      TableName: this.table, Key: { pk: `CLIENT#${clientId}`, sk: '-' },
      UpdateExpression: 'REMOVE expiresAt, #ttl', ExpressionAttributeNames: { '#ttl': 'ttl' }, ConditionExpression: 'attribute_exists(pk)',
    })).catch((error: unknown) => { if (!(error instanceof ConditionalCheckFailedException)) throw error; });
  }

  putAuthRequest(request: AuthRequest) {
    return this.put(`REQUEST#${request.id}`, request, request.expiresAt);
  }
  getAuthRequest(id: string) {
    return this.get<AuthRequest>(`REQUEST#${id}`);
  }
  takeAuthRequest(id: string) {
    return this.take<AuthRequest>(`REQUEST#${id}`);
  }

  putCode(code: CodeRecord) {
    return this.put(`CODE#${code.codeHash}`, code, code.expiresAt);
  }
  getCode(codeHash: string) {
    return this.get<CodeRecord>(`CODE#${codeHash}`);
  }
  useCode(codeHash: string) {
    return this.useOnce<CodeRecord>(`CODE#${codeHash}`, 'usedAt');
  }

  putGrant(grant: GrantRecord) {
    return this.put(`GRANT#${grant.grantId}`, grant, grant.expiresAt);
  }
  getGrant(grantId: string) {
    return this.get<GrantRecord>(`GRANT#${grantId}`);
  }
  async revokeGrant(grantId: string) {
    await this.db.send(new UpdateCommand({
      TableName: this.table, Key: { pk: `GRANT#${grantId}`, sk: '-' },
      UpdateExpression: 'SET #data.revokedAt = :now', ConditionExpression: 'attribute_exists(pk) AND attribute_not_exists(#data.revokedAt)',
      ExpressionAttributeNames: { '#data': 'data' }, ExpressionAttributeValues: { ':now': this.now() },
    })).catch((error: unknown) => { if (!(error instanceof ConditionalCheckFailedException)) throw error; });
  }

  putRefreshToken(token: RefreshTokenRecord) {
    return this.put(`REFRESH#${token.tokenHash}`, token, token.expiresAt);
  }
  getRefreshToken(tokenHash: string) {
    return this.get<RefreshTokenRecord>(`REFRESH#${tokenHash}`);
  }

  rotateRefreshToken(tokenHash: string) {
    return this.useOnce<RefreshTokenRecord>(`REFRESH#${tokenHash}`, 'rotatedAt');
  }

  /**
   * The conditional update is the whole trick: it only succeeds while the item is unused and unexpired, so of two requests with the
   * same code or token exactly one sees `used`. The other reads the record back and gets `reused`.
   */
  private async useOnce<T extends { expiresAt: number }>(pk: string, mark: 'usedAt' | 'rotatedAt'): Promise<UseResult<T>> {
    const now = this.now();
    try {
      const { Attributes } = await this.db.send(new UpdateCommand({
        TableName: this.table, Key: { pk, sk: '-' },
        UpdateExpression: 'SET #data.#mark = :now',
        ConditionExpression: 'attribute_exists(pk) AND attribute_not_exists(#data.#mark) AND expiresAt > :now',
        ExpressionAttributeNames: { '#data': 'data', '#mark': mark }, ExpressionAttributeValues: { ':now': now }, ReturnValues: 'ALL_NEW',
      }));
      return { kind: 'used', record: Attributes!['data'] as T };
    } catch (error) {
      if (!(error instanceof ConditionalCheckFailedException)) throw error;
      const record = await this.get<T & Partial<Record<typeof mark, number>>>(pk);
      return record?.[mark] !== undefined ? { kind: 'reused', record } : { kind: 'unknown' };
    }
  }

  async hit(key: string, windowSeconds: number) {
    const window = Math.floor(this.now() / windowSeconds);
    const { Attributes } = await this.db.send(new UpdateCommand({
      TableName: this.table, Key: { pk: `RATE#${key}#${window}`, sk: '-' },
      UpdateExpression: 'ADD n :one SET #ttl = if_not_exists(#ttl, :ttl)',
      ExpressionAttributeNames: { '#ttl': 'ttl' }, ExpressionAttributeValues: { ':one': 1, ':ttl': (window + 2) * windowSeconds },
      ReturnValues: 'UPDATED_NEW',
    }));
    return Number(Attributes?.['n'] ?? 1);
  }

  async addNote(userId: string, text: string): Promise<Note> {
    const note = { id: randomUUID(), text, createdAt: this.now() };
    await this.put(`USER#${userId}`, note, undefined, `NOTE#${String(note.createdAt).padStart(12, '0')}#${note.id}`);
    return note;
  }
  async listNotes(userId: string, limit: number): Promise<Note[]> {
    const { Items } = await this.db.send(new QueryCommand({
      TableName: this.table, KeyConditionExpression: 'pk = :pk AND begins_with(sk, :note)',
      ExpressionAttributeValues: { ':pk': `USER#${userId}`, ':note': 'NOTE#' }, ScanIndexForward: false, Limit: limit,
    }));
    return (Items ?? []).map((i) => i['data'] as Note);
  }
}
