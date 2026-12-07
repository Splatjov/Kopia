import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { SerializedCookieJar } from "tough-cookie";
import type { AuditEvent } from "./audit.js";
import { CampusNetError } from "./errors.js";
import type { SessionPayload } from "./session-payload.js";

export type MoodleSessionPayload = {
  cookieJar: SerializedCookieJar;
  issuedAt: number;
  username: string;
};

export type TeamsTokens = {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
};

const SESSION_TTL_MS = 180 * 24 * 60 * 60 * 1_000;

/**
 * How long audit events are kept. They hold upstream response bodies, so this
 * window bounds disk use; it matches the seven-day diagnostic retention.
 */
export const AUDIT_RETENTION_MS = 7 * 24 * 60 * 60 * 1_000;

export type CampusNetCredentials = {
  username: string;
  password: string;
};

export type StoredSession = {
  token: string;
  username: string;
  displayName: string;
  campusNet: SessionPayload;
  credentials?: CampusNetCredentials;
};

export type ChatMessage = {
  id: string;
  authorId: string;
  authorName: string;
  body: string;
  createdAt: string;
  replyTo?: { id: string; authorName: string; body: string };
};

export type Confession = {
  id: string;
  number: number;
  body: string;
  score: number;
  myVote: -1 | 0 | 1;
  replies: number;
  createdAt: string;
};

export type StoredWalletSession<T> = {
  token: string;
  tokenHash: string;
  secanda: T;
};

export type ServerProfile = {
  userId: string;
  username: string;
  officialName: string;
  chosenName: string;
  email?: string;
  emailVerified: boolean;
};

export type WalletFriend = { id: string; fullName: string; emailHint: string; connected: boolean };
export type DelegatedPaymentRequest = {
  id: string;
  requesterId: string;
  requesterName: string;
  payerId: string;
  payerName: string;
  /**
   * `uncertain` means SECANDA accepted the terminal operation but the result
   * could not be confirmed. It must stay distinct from `failed`: the payer's
   * money may already have moved, so neither side may retry on the strength of
   * this record. Balance-share uses carry the same distinction.
   */
  status: "pending" | "processing" | "paid" | "completed" | "rejected" | "expired" | "failed" | "uncertain";
  receipt?: unknown;
  createdAt: string;
  expiresAt: string;
};

export type BalanceShareMode = "once" | "day" | "week" | "month";
export type BalanceShareGrant = {
  id: string;
  ownerId: string;
  ownerName: string;
  recipientId: string;
  recipientName: string;
  mode: BalanceShareMode;
  status: "active" | "processing" | "uncertain" | "consumed" | "revoked" | "expired";
  usedCount: number;
  createdAt: string;
  expiresAt: string;
};

export type BalanceShareUse = {
  id: string;
  grant: BalanceShareGrant;
  ownerSessionHash: string;
};

export type SecandaPaymentEvent = {
  id: string;
  secandaUserId: string;
  paymentId: string;
  status: string;
  observedAt: number;
  progress: unknown;
};

function tokenHash(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function chatDisplayName(user: "u" | "pu", wallet: "s" | "ps"): string {
  const login = `LOWER(TRIM(${user}.username))`;
  const campusName = `TRIM(${user}.display_name)`;
  const walletName = `TRIM(${wallet}.secanda_name)`;
  return `COALESCE(NULLIF(TRIM(${user}.chosen_name), ''),
    CASE WHEN LOWER(${campusName}) NOT IN ('', 'campusnet user', ${login}) THEN ${campusName} END,
    CASE WHEN LOWER(${walletName}) NOT IN ('', ${login}) THEN ${walletName} END,
    'KOPIA member')`;
}

const CHAT_MESSAGES = `SELECT m.id,m.user_id,m.body,m.created_at,${chatDisplayName("u", "s")} AS display_name,
  p.id AS reply_id,p.body AS reply_body,${chatDisplayName("pu", "ps")} AS reply_author
  FROM chat_messages m JOIN users u ON u.id=m.user_id
  LEFT JOIN secanda_links s ON s.user_id=u.id
  LEFT JOIN chat_messages p ON p.id=m.reply_to_id LEFT JOIN users pu ON pu.id=p.user_id
  LEFT JOIN secanda_links ps ON ps.user_id=pu.id`;

class SecretBox {
  /** The first key encrypts; every key, including retired ones, may decrypt. */
  private readonly keys: Buffer[];

  constructor(secret: string, previousSecrets: string[] = []) {
    this.keys = [secret, ...previousSecrets].map((value) => {
      if (value.length < 32) throw new Error("CAMPUSNET_SESSION_SECRET must contain at least 32 characters.");
      return createHash("sha256").update(value, "utf8").digest();
    });
  }

  seal(value: unknown): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.keys[0]!, iv);
    const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
    return [
      "v1",
      iv.toString("base64url"),
      encrypted.toString("base64url"),
      cipher.getAuthTag().toString("base64url"),
    ].join(".");
  }

  open<T>(value: string): T {
    return JSON.parse(this.decrypt(value).plaintext) as T;
  }

  /** Re-encrypts a value with the current key, or returns null when it already uses it. */
  reseal(value: string): string | null {
    const { plaintext, keyIndex } = this.decrypt(value);
    return keyIndex === 0 ? null : this.seal(JSON.parse(plaintext));
  }

  private decrypt(value: string): { plaintext: string; keyIndex: number } {
    const [version, rawIv, rawEncrypted, rawTag] = value.split(".");
    if (version !== "v1" || !rawIv || !rawEncrypted || !rawTag) throw new Error("Malformed encrypted value.");
    let failure: unknown;
    for (const [keyIndex, key] of this.keys.entries()) {
      try {
        const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(rawIv, "base64url"));
        decipher.setAuthTag(Buffer.from(rawTag, "base64url"));
        const plaintext = Buffer.concat([
          decipher.update(Buffer.from(rawEncrypted, "base64url")),
          decipher.final(),
        ]).toString("utf8");
        return { plaintext, keyIndex };
      } catch (error) {
        failure = error;
      }
    }
    throw failure;
  }
}

/** Owner-only permissions for the database and its WAL files; SQLite gives new WAL files the same mode. */
function restrictDatabaseFiles(path: string): void {
  for (const suffix of ["", "-wal", "-shm"]) {
    try {
      chmodSync(`${path}${suffix}`, 0o600);
    } catch {
      /* Missing files, in-memory databases and files owned by another user are left as they are. */
    }
  }
}

export class AppStore {
  private readonly db: DatabaseSync;
  private readonly box: SecretBox;
  private readonly voteKey: Buffer;

  constructor(path: string, secret: string, previousSecrets: string[] = []) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.box = new SecretBox(secret, previousSecrets);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        campusnet_secret TEXT NOT NULL,
        credentials_secret TEXT,
        secanda_secret TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
      CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions(expires_at);
      CREATE TABLE IF NOT EXISTS chat_messages (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS chat_created_idx ON chat_messages(created_at DESC);
      CREATE TABLE IF NOT EXISTS confessions (
        id TEXT PRIMARY KEY,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS confessions_created_idx ON confessions(created_at DESC);
      CREATE TABLE IF NOT EXISTS confession_issuance (
        day TEXT NOT NULL,
        account_key TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        response TEXT NOT NULL,
        PRIMARY KEY(day, account_key)
      );
      CREATE TABLE IF NOT EXISTS confession_redemptions (
        token_hash TEXT PRIMARY KEY,
        day TEXT NOT NULL,
        confession_id TEXT NOT NULL
      );
      DROP TABLE IF EXISTS confession_likes;
      CREATE TABLE IF NOT EXISTS server_keys (
        name TEXT PRIMARY KEY,
        key_secret TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS confession_votes (
        confession_id TEXT NOT NULL REFERENCES confessions(id) ON DELETE CASCADE,
        actor_id TEXT NOT NULL,
        vote INTEGER NOT NULL CHECK(vote IN (-1, 1)),
        PRIMARY KEY(confession_id, actor_id)
      );
      CREATE TABLE IF NOT EXISTS community_events (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        category TEXT,
        starts_at INTEGER NOT NULL,
        location TEXT,
        url TEXT,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS community_events_start_idx ON community_events(starts_at);
      CREATE TABLE IF NOT EXISTS public_cache (
        key TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS payment_requests (
        id TEXT PRIMARY KEY,
        requester_user_id TEXT NOT NULL REFERENCES users(id),
        payer_user_id TEXT NOT NULL REFERENCES users(id),
        qr_secret TEXT NOT NULL,
        merchant TEXT,
        amount REAL,
        currency TEXT,
        status TEXT NOT NULL,
        receipt_json TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS wallet_people (
        id TEXT PRIMARY KEY, full_name TEXT NOT NULL, email TEXT NOT NULL, updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS exam_monitors (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        state_secret TEXT, checked_at INTEGER, next_check INTEGER NOT NULL DEFAULT 0, error TEXT
      );
      CREATE TABLE IF NOT EXISTS push_devices (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        session_hash TEXT NOT NULL REFERENCES sessions(token_hash) ON DELETE CASCADE,
        token_secret TEXT NOT NULL, environment TEXT NOT NULL, updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS push_outbox (
        id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES push_devices(id) ON DELETE CASCADE,
        count INTEGER NOT NULL, created_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt INTEGER NOT NULL DEFAULT 0, sent_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS wallet_sessions (
        token_hash TEXT PRIMARY KEY,
        app_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
        secanda_user_id TEXT NOT NULL,
        secanda_email TEXT NOT NULL,
        secanda_name TEXT NOT NULL,
        secanda_secret TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS wallet_email_idx ON wallet_sessions(secanda_email);
      CREATE TABLE IF NOT EXISTS delegated_payment_requests (
        id TEXT PRIMARY KEY,
        requester_secanda_user_id TEXT NOT NULL,
        requester_name TEXT NOT NULL,
        payer_secanda_user_id TEXT NOT NULL,
        payer_name TEXT NOT NULL,
        qr_secret TEXT NOT NULL,
        status TEXT NOT NULL,
        receipt_json TEXT,
        error_message TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS delegated_requester_idx ON delegated_payment_requests(requester_secanda_user_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS delegated_payer_idx ON delegated_payment_requests(payer_secanda_user_id, created_at DESC);
      CREATE TABLE IF NOT EXISTS balance_share_grants (
        id TEXT PRIMARY KEY,
        owner_secanda_user_id TEXT NOT NULL,
        owner_name TEXT NOT NULL,
        recipient_secanda_user_id TEXT NOT NULL,
        recipient_name TEXT NOT NULL,
        mode TEXT NOT NULL,
        status TEXT NOT NULL,
        used_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS balance_share_owner_idx ON balance_share_grants(owner_secanda_user_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS balance_share_recipient_idx ON balance_share_grants(recipient_secanda_user_id, created_at DESC);
      CREATE TABLE IF NOT EXISTS balance_share_uses (
        id TEXT PRIMARY KEY,
        grant_id TEXT NOT NULL REFERENCES balance_share_grants(id) ON DELETE CASCADE,
        status TEXT NOT NULL,
        payment_id TEXT,
        receipt_json TEXT,
        error_message TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS balance_share_use_grant_idx ON balance_share_uses(grant_id, created_at DESC);
      CREATE TABLE IF NOT EXISTS secanda_payment_attempts (
        payment_id TEXT PRIMARY KEY,
        secanda_user_id TEXT NOT NULL,
        status TEXT NOT NULL,
        amount REAL,
        currency TEXT,
        purpose TEXT,
        receipt TEXT,
        detail_json TEXT,
        detail_error TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS secanda_payment_user_idx ON secanda_payment_attempts(secanda_user_id, updated_at DESC);
      CREATE TABLE IF NOT EXISTS secanda_payment_events (
        id TEXT PRIMARY KEY,
        payment_id TEXT NOT NULL,
        secanda_user_id TEXT NOT NULL,
        status TEXT NOT NULL,
        payload_secret TEXT NOT NULL,
        observed_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS secanda_payment_event_payment_idx ON secanda_payment_events(payment_id, observed_at);
      CREATE INDEX IF NOT EXISTS secanda_payment_event_user_idx ON secanda_payment_events(secanda_user_id, observed_at DESC);
      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        system TEXT NOT NULL,
        operation TEXT NOT NULL,
        method TEXT NOT NULL,
        status INTEGER,
        duration_ms INTEGER NOT NULL,
        subject_kind TEXT,
        subject_hash TEXT,
        payload_secret TEXT NOT NULL,
        occurred_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS audit_request_idx ON audit_events(request_id, occurred_at);
      CREATE INDEX IF NOT EXISTS audit_system_idx ON audit_events(system, occurred_at DESC);
      CREATE INDEX IF NOT EXISTS audit_subject_idx ON audit_events(subject_kind, subject_hash, occurred_at DESC);
      CREATE INDEX IF NOT EXISTS audit_occurred_idx ON audit_events(occurred_at);
      CREATE TABLE IF NOT EXISTS diagnostic_reports (
        id TEXT PRIMARY KEY,
        client_report_id TEXT,
        subject_kind TEXT NOT NULL,
        subject_hash TEXT NOT NULL,
        subject_secret TEXT NOT NULL,
        kind TEXT NOT NULL,
        reason TEXT,
        fingerprint_hash TEXT,
        platform TEXT,
        app_version TEXT,
        payload_secret TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS diagnostic_report_created_idx ON diagnostic_reports(created_at DESC);
      DROP TABLE IF EXISTS diagnostic_media;
      CREATE TABLE IF NOT EXISTS campusnet_links (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        username TEXT NOT NULL UNIQUE,
        campusnet_secret TEXT NOT NULL,
        credentials_secret TEXT,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS secanda_links (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        secanda_user_id TEXT NOT NULL UNIQUE,
        secanda_email TEXT NOT NULL,
        secanda_name TEXT NOT NULL,
        secanda_secret TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS email_challenges (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        email TEXT NOT NULL,
        purpose TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
      );
      CREATE INDEX IF NOT EXISTS email_challenge_lookup_idx ON email_challenges(email, purpose, created_at DESC);
      CREATE TABLE IF NOT EXISTS moodle_links (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        session_secret TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS teams_links (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        tokens_secret TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      DROP TABLE IF EXISTS teams_browser_links;
      DELETE FROM users WHERE id LIKE 'teams-guest:%';
    `);
    try {
      this.db.exec("ALTER TABLE confessions ADD COLUMN number INTEGER");
    } catch {
      /* existing column */
    }
    try {
      this.db.exec(
        "ALTER TABLE chat_messages ADD COLUMN reply_to_id TEXT REFERENCES chat_messages(id) ON DELETE SET NULL",
      );
    } catch {
      /* existing column */
    }
    for (const sql of [
      "ALTER TABLE diagnostic_reports ADD COLUMN client_report_id TEXT",
      "ALTER TABLE diagnostic_reports ADD COLUMN reason TEXT",
      "ALTER TABLE diagnostic_reports ADD COLUMN fingerprint_hash TEXT",
      "ALTER TABLE diagnostic_reports ADD COLUMN subject_secret TEXT",
    ]) {
      try {
        this.db.exec(sql);
      } catch {
        /* existing column */
      }
    }
    this.db.exec(`
      CREATE UNIQUE INDEX IF NOT EXISTS diagnostic_report_client_idx ON diagnostic_reports(client_report_id) WHERE client_report_id IS NOT NULL;
      CREATE INDEX IF NOT EXISTS diagnostic_report_release_idx ON diagnostic_reports(app_version, platform, kind, created_at DESC);
    `);
    this.db.exec(`WITH ranked AS (SELECT id, ROW_NUMBER() OVER (ORDER BY created_at, id) AS n FROM confessions)
      UPDATE confessions SET number=(SELECT n FROM ranked WHERE ranked.id=confessions.id) WHERE number IS NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS confession_number_idx ON confessions(number);`);
    try {
      this.db.exec("ALTER TABLE sessions ADD COLUMN credentials_secret TEXT");
    } catch {
      // Column already exists.
    }
    for (const sql of [
      "ALTER TABLE users ADD COLUMN chosen_name TEXT",
      "ALTER TABLE users ADD COLUMN email TEXT",
      "ALTER TABLE users ADD COLUMN email_verified_at INTEGER",
    ]) {
      try {
        this.db.exec(sql);
      } catch {
        /* existing column */
      }
    }
    this.db.exec(`
      CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique_idx ON users(email) WHERE email IS NOT NULL;
      -- Sessions already hold everything required to reconnect. Retire the duplicate store.
      DELETE FROM campusnet_links;
    `);
    this.db.exec(`INSERT OR IGNORE INTO wallet_people(id, full_name, email, updated_at)
      SELECT secanda_user_id, secanda_name, secanda_email, updated_at FROM wallet_sessions ORDER BY updated_at DESC`);
    // Captures the raw check-in/status payloads (added after first release).
    // For dining-terminal payments no customer endpoint exposes the amount, so
    // the raw bodies are kept to discover any field that carries it.
    try {
      this.db.exec("ALTER TABLE secanda_payment_attempts ADD COLUMN raw_json TEXT");
    } catch {
      // Column already exists.
    }
    // The terminal QR payload may carry the amount the cashier entered. It is
    // sealed (never plaintext) because an unconsumed terminal token could be
    // replayed; sealed storage keeps the analysis value without that risk.
    try {
      this.db.exec("ALTER TABLE secanda_payment_attempts ADD COLUMN qr_payload TEXT");
    } catch {
      // Column already exists.
    }
    // A process restart cannot resume an in-flight terminal request. Fail those
    // requests explicitly so the requester never waits forever on "processing".
    this.db
      .prepare(
        `
      UPDATE delegated_payment_requests
      SET status = 'uncertain',
          error_message = COALESCE(error_message, 'The payment was interrupted while the server restarted.'),
          updated_at = ?
      WHERE status = 'processing'
    `,
      )
      .run(Date.now());
    // A checked-in SECANDA operation can settle even if this process dies
    // before receiving the final status. Keep duration uses counted and
    // lock one-use grants after a restart rather than reopening them and
    // risking a second charge.
    const recoveryNow = Date.now();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(
          `
        UPDATE balance_share_uses
        SET status = 'uncertain',
            error_message = COALESCE(error_message, 'The shared payment was interrupted while the server restarted.'),
            updated_at = ?
        WHERE status = 'processing'
      `,
        )
        .run(recoveryNow);
      this.db
        .prepare(
          `
        UPDATE balance_share_grants
        SET status = CASE WHEN expires_at < ? THEN 'expired' ELSE 'uncertain' END,
            updated_at = ?
        WHERE mode = 'once' AND status = 'processing'
      `,
        )
        .run(recoveryNow, recoveryNow);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
    this.voteKey = this.serverKey("confession-votes");
    this.db.function("confession_voter", { deterministic: true }, (actor, confessionId) =>
      this.confessionVoter(String(actor), String(confessionId)),
    );
    this.pseudonymizeConfessionVotes();
    restrictDatabaseFiles(path);
  }

  /**
   * Re-encrypts every stored secret with the current key, so that retired keys
   * can be removed after a rotation. Values no key can read are counted, not changed.
   */
  reencryptSecrets(): { updated: number; unreadable: number } {
    let updated = 0;
    let unreadable = 0;
    const tables = this.db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
      .all() as Array<{ name: string }>;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const { name: table } of tables) {
        const columns = (this.db.prepare(`PRAGMA table_info("${table}")`).all() as Array<{ name: string }>)
          .map((column) => column.name)
          .filter((column) => column.endsWith("_secret"));
        for (const column of columns) {
          const rows = this.db
            .prepare(`SELECT rowid AS id, "${column}" AS value FROM "${table}" WHERE "${column}" LIKE 'v1.%'`)
            .all() as Array<{ id: number; value: string }>;
          const update = this.db.prepare(`UPDATE "${table}" SET "${column}" = ? WHERE rowid = ?`);
          for (const row of rows) {
            let resealed: string | null;
            try {
              resealed = this.box.reseal(row.value);
            } catch {
              unreadable += 1;
              continue;
            }
            if (resealed === null) continue;
            update.run(resealed, row.id);
            updated += 1;
          }
        }
      }
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
    return { updated, unreadable };
  }

  readServerSecret(name: string): string | undefined {
    const row = this.db.prepare("SELECT key_secret FROM server_keys WHERE name = ?").get(name) as
      { key_secret: string } | undefined;
    return row && this.box.open<string>(row.key_secret);
  }

  saveServerSecret(name: string, value: string): string {
    this.db
      .prepare("INSERT INTO server_keys(name, key_secret) VALUES(?, ?) ON CONFLICT(name) DO NOTHING")
      .run(name, this.box.seal(value));
    return this.readServerSecret(name)!;
  }

  /** A random key created once per database and stored encrypted with the session secret. */
  serverKey(name: string): Buffer {
    return Buffer.from(
      this.readServerSecret(name) ?? this.saveServerSecret(name, randomBytes(32).toString("base64")),
      "base64",
    );
  }

  /**
   * A per-confession pseudonym lets a repeat vote replace the first without
   * storing the account ID in the vote table. The server can recompute it.
   */
  private confessionVoter(actorId: string, confessionId: string): string {
    return `h1:${createHmac("sha256", this.voteKey).update(`${actorId}\n${confessionId}`).digest("hex")}`;
  }

  /** Converts votes stored by earlier versions under the plain actor identifier. */
  private pseudonymizeConfessionVotes(): void {
    const legacy = this.db
      .prepare("SELECT confession_id, actor_id FROM confession_votes WHERE actor_id NOT LIKE 'h1:%'")
      .all() as Array<{ confession_id: string; actor_id: string }>;
    if (legacy.length === 0) return;
    const update = this.db.prepare("UPDATE confession_votes SET actor_id = ? WHERE confession_id = ? AND actor_id = ?");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const row of legacy)
        update.run(this.confessionVoter(row.actor_id, row.confession_id), row.confession_id, row.actor_id);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  createSession(
    username: string,
    displayName: string,
    campusNet: SessionPayload,
    password?: string,
  ): StoredSession & { userId: string } {
    const now = Date.now();
    const existing = this.db.prepare("SELECT id FROM users WHERE username = ?").get(username) as
      { id: string } | undefined;
    const userId = existing?.id ?? randomUUID();
    this.db
      .prepare(
        `
      INSERT INTO users(id, username, display_name, created_at, updated_at) VALUES(?, ?, ?, ?, ?)
      ON CONFLICT(username) DO UPDATE SET display_name = excluded.display_name, updated_at = excluded.updated_at
    `,
      )
      .run(userId, username, displayName, now, now);
    const token = randomBytes(32).toString("base64url");
    const credentials = password ? { username, password } : undefined;
    const credentialsSecret = credentials ? this.box.seal(credentials) : null;
    if (credentialsSecret) {
      // A successful fresh login upgrades every still-active device session for
      // this CampusNet user, so an older phone session also gains auto re-login
      // without exposing or rotating its opaque app token.
      this.db
        .prepare(
          `
        UPDATE sessions SET credentials_secret = ?, updated_at = ?
        WHERE user_id = ? AND expires_at > ?
      `,
        )
        .run(credentialsSecret, now, userId, now);
    }
    const campusNetSecret = this.box.seal(campusNet);
    this.db
      .prepare(
        "INSERT INTO sessions(token_hash, user_id, campusnet_secret, credentials_secret, created_at, updated_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
      )
      .run(tokenHash(token), userId, campusNetSecret, credentialsSecret, now, now, now + SESSION_TTL_MS);
    return { token, userId, username, displayName, campusNet, credentials };
  }

  session(token: string): (StoredSession & { userId: string }) | null {
    const row = this.db
      .prepare(
        `
      SELECT s.user_id, s.campusnet_secret, s.credentials_secret, s.expires_at, u.username, u.display_name
      FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?
    `,
      )
      .get(tokenHash(token)) as
      | {
          user_id: string;
          campusnet_secret: string;
          credentials_secret: string | null;
          expires_at: number;
          username: string;
          display_name: string;
        }
      | undefined;
    if (!row || row.expires_at < Date.now()) {
      if (row) this.deleteSession(token);
      return null;
    }
    return {
      token,
      userId: row.user_id,
      username: row.username,
      displayName: row.display_name,
      campusNet: this.box.open<SessionPayload>(row.campusnet_secret),
      credentials: row.credentials_secret ? this.box.open<CampusNetCredentials>(row.credentials_secret) : undefined,
    };
  }

  updateCampusNet(token: string, payload: SessionPayload, displayName?: string): void {
    const now = Date.now();
    const secret = this.box.seal({ ...payload, issuedAt: now });
    this.db
      .prepare("UPDATE sessions SET campusnet_secret = ?, updated_at = ?, expires_at = ? WHERE token_hash = ?")
      .run(secret, now, now + SESSION_TTL_MS, tokenHash(token));
    if (displayName?.trim()) {
      this.db
        .prepare(
          `
        UPDATE users SET display_name = ?, updated_at = ?
        WHERE id = (SELECT user_id FROM sessions WHERE token_hash = ?)
      `,
        )
        .run(displayName.trim(), now, tokenHash(token));
    }
  }

  deleteSession(token: string): void {
    this.db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash(token));
  }

  pruneExpiredCampusSessions(now = Date.now()): void {
    this.db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(now);
  }

  // A wallet link lives as long as one of its wallet sessions: once the last one has
  // gone unused for 180 days, the saved SECANDA credentials go too. The wallet directory
  // entry (wallet_people) stays so existing balance shares still resolve.
  pruneExpiredWalletLinks(now = Date.now()): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare("DELETE FROM wallet_sessions WHERE expires_at < ?").run(now);
      this.db
        .prepare(
          `DELETE FROM secanda_links WHERE NOT EXISTS (
            SELECT 1 FROM wallet_sessions s WHERE s.secanda_user_id = secanda_links.secanda_user_id
          )`,
        )
        .run();
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  sessionByHash(hash: string): (StoredSession & { userId: string }) | null {
    const row = this.db
      .prepare(
        `SELECT s.*, u.username, u.display_name FROM sessions s
      JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?`,
      )
      .get(hash, Date.now()) as
      | {
          user_id: string;
          username: string;
          display_name: string;
          campusnet_secret: string;
          credentials_secret: string | null;
        }
      | undefined;
    return row
      ? {
          token: hash,
          userId: row.user_id,
          username: row.username,
          displayName: row.display_name,
          campusNet: this.box.open(row.campusnet_secret),
          credentials: row.credentials_secret ? this.box.open(row.credentials_secret) : undefined,
        }
      : null;
  }

  // Background work (the grade check) saves renewed CampusNet cookies here. It must not
  // extend the session: only the user's own requests count as use, so stored credentials
  // still expire 180 days after the app was last used.
  updateCampusNetByHash(hash: string, payload: SessionPayload): void {
    const now = Date.now();
    const secret = this.box.seal({ ...payload, issuedAt: now });
    this.db.prepare("UPDATE sessions SET campusnet_secret=?, updated_at=? WHERE token_hash=?").run(secret, now, hash);
  }

  moodleSession(userId: string): MoodleSessionPayload | null {
    const row = this.db.prepare("SELECT session_secret FROM moodle_links WHERE user_id = ?").get(userId) as
      { session_secret: string } | undefined;
    return row ? this.box.open<MoodleSessionPayload>(row.session_secret) : null;
  }

  updateMoodleSession(userId: string, session: MoodleSessionPayload): void {
    this.db
      .prepare(
        `INSERT INTO moodle_links(user_id, session_secret, updated_at) VALUES(?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET session_secret = excluded.session_secret, updated_at = excluded.updated_at`,
      )
      .run(userId, this.box.seal(session), Date.now());
  }

  deleteMoodleSession(userId: string): void {
    this.db.prepare("DELETE FROM moodle_links WHERE user_id = ?").run(userId);
  }

  teamsTokens(userId: string): TeamsTokens | null {
    const row = this.db.prepare("SELECT tokens_secret FROM teams_links WHERE user_id = ?").get(userId) as
      { tokens_secret: string } | undefined;
    return row ? this.box.open<TeamsTokens>(row.tokens_secret) : null;
  }

  updateTeamsTokens(userId: string, tokens: TeamsTokens): void {
    this.db
      .prepare(
        `INSERT INTO teams_links(user_id, tokens_secret, updated_at) VALUES(?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET tokens_secret = excluded.tokens_secret, updated_at = excluded.updated_at`,
      )
      .run(userId, this.box.seal(tokens), Date.now());
  }

  deleteTeamsTokens(userId: string): void {
    this.db.prepare("DELETE FROM teams_links WHERE user_id = ?").run(userId);
  }

  profile(userId: string): ServerProfile | null {
    const row = this.db
      .prepare(`SELECT id,username,display_name,chosen_name,email,email_verified_at FROM users WHERE id=?`)
      .get(userId) as
      | {
          id: string;
          username: string;
          display_name: string;
          chosen_name: string | null;
          email: string | null;
          email_verified_at: number | null;
        }
      | undefined;
    return row
      ? {
          userId: row.id,
          username: row.username,
          officialName: row.display_name,
          chosenName: row.chosen_name ?? "",
          email: row.email ?? undefined,
          emailVerified: row.email_verified_at !== null,
        }
      : null;
  }

  updateChosenName(userId: string, chosenName: string): ServerProfile {
    this.db
      .prepare("UPDATE users SET chosen_name=?,updated_at=? WHERE id=?")
      .run(chosenName.trim().slice(0, 100) || null, Date.now(), userId);
    const profile = this.profile(userId);
    if (!profile) throw new Error("User not found.");
    return profile;
  }

  dueExamSessions(): Array<{ hash: string; userId: string }> {
    return this.db
      .prepare(
        `SELECT s.token_hash AS hash, s.user_id AS userId FROM sessions s
      LEFT JOIN exam_monitors m ON m.user_id=s.user_id WHERE s.expires_at>? AND COALESCE(m.next_check,0)<=?
      AND s.token_hash=(SELECT token_hash FROM sessions t WHERE t.user_id=s.user_id AND t.expires_at>?
        ORDER BY updated_at DESC, token_hash LIMIT 1) LIMIT 100`,
      )
      .all(Date.now(), Date.now(), Date.now()) as Array<{ hash: string; userId: string }>;
  }

  examMonitor(userId: string): {
    state: Record<string, string> | null;
    checkedAt: number | null;
    error: string | null;
  } {
    const row = this.db.prepare("SELECT * FROM exam_monitors WHERE user_id=?").get(userId) as
      { state_secret: string | null; checked_at: number | null; error: string | null } | undefined;
    return {
      state: row?.state_secret ? this.box.open(row.state_secret) : null,
      checkedAt: row?.checked_at ?? null,
      error: row?.error ?? null,
    };
  }

  saveExamCheck(userId: string, state: Record<string, string>, count: number): void {
    const now = Date.now();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(
          `INSERT INTO exam_monitors(user_id,state_secret,checked_at,next_check,error) VALUES(?,?,?,?,NULL)
        ON CONFLICT(user_id) DO UPDATE SET state_secret=excluded.state_secret,checked_at=excluded.checked_at,next_check=excluded.next_check,error=NULL`,
        )
        .run(userId, this.box.seal(state), now, now + 1_800_000);
      if (count > 0)
        for (const device of this.db.prepare(`SELECT id FROM push_devices WHERE user_id=?`).all(userId) as Array<{
          id: string;
        }>)
          this.db
            .prepare("INSERT INTO push_outbox(id,device_id,count,created_at) VALUES(?,?,?,?)")
            .run(randomUUID(), device.id, count, now);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  failExamCheck(userId: string, authFailed: boolean): void {
    this.db
      .prepare(
        `INSERT INTO exam_monitors(user_id,next_check,error) VALUES(?,?,?) ON CONFLICT(user_id)
      DO UPDATE SET next_check=excluded.next_check,error=excluded.error`,
      )
      .run(
        userId,
        Date.now() + (authFailed ? 3_600_000 : 1_800_000),
        authFailed ? "Reconnect CampusNet" : "CampusNet unavailable; will retry",
      );
  }

  registerPush(token: string, userId: string, sessionToken: string, environment: string): void {
    const id = tokenHash(token);
    // Moving a device to another account also removes its old queued notifications.
    this.db.prepare("DELETE FROM push_devices WHERE id=? AND user_id<>?").run(id, userId);
    this.db
      .prepare(
        `INSERT INTO push_devices(id,user_id,session_hash,token_secret,environment,updated_at) VALUES(?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET session_hash=excluded.session_hash,token_secret=excluded.token_secret,environment=excluded.environment,updated_at=excluded.updated_at`,
      )
      .run(id, userId, tokenHash(sessionToken), this.box.seal(token), environment, Date.now());
  }

  removePush(token: string, userId: string): void {
    this.db.prepare("DELETE FROM push_devices WHERE id=? AND user_id=?").run(tokenHash(token), userId);
  }

  pendingPush(): Array<{
    id: string;
    deviceId: string;
    token: string;
    environment: string;
    count: number;
    attempts: number;
  }> {
    return (
      this.db
        .prepare(
          `SELECT o.*,d.token_secret,d.environment FROM push_outbox o JOIN push_devices d ON d.id=o.device_id
      JOIN sessions s ON s.token_hash=d.session_hash WHERE o.sent_at IS NULL AND o.next_attempt<=? AND s.expires_at>?
      AND o.created_at>? ORDER BY o.created_at LIMIT 100`,
        )
        .all(Date.now(), Date.now(), Date.now() - 7 * 86_400_000) as Array<{
        id: string;
        device_id: string;
        token_secret: string;
        environment: string;
        count: number;
        attempts: number;
      }>
    ).map((row) => ({
      id: row.id,
      deviceId: row.device_id,
      token: this.box.open<string>(row.token_secret),
      environment: row.environment,
      count: row.count,
      attempts: row.attempts,
    }));
  }
  finishPush(id: string): void {
    this.db.prepare("UPDATE push_outbox SET sent_at=? WHERE id=?").run(Date.now(), id);
  }
  retryPush(id: string, attempts: number): void {
    this.db
      .prepare("UPDATE push_outbox SET attempts=attempts+1,next_attempt=? WHERE id=?")
      .run(Date.now() + Math.min(3_600_000, 30_000 * 2 ** Math.min(attempts, 7)), id);
  }
  dropPushDevice(id: string): void {
    this.db.prepare("DELETE FROM push_devices WHERE id=?").run(id);
  }
  walletUsers(): string[] {
    return (
      this.db
        .prepare("SELECT DISTINCT secanda_user_id AS id FROM wallet_sessions WHERE expires_at>?")
        .all(Date.now()) as Array<{ id: string }>
    ).map((row) => row.id);
  }

  recordAuditEvent(event: AuditEvent): void {
    this.db
      .prepare(
        `
      INSERT INTO audit_events(
        id, request_id, system, operation, method, status, duration_ms,
        subject_kind, subject_hash, payload_secret, occurred_at
      ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `,
      )
      .run(
        event.id,
        event.requestId,
        event.system,
        event.operation,
        event.method,
        event.status ?? null,
        event.durationMs,
        event.subject?.kind ?? null,
        event.subject ? tokenHash(event.subject.id) : null,
        this.box.seal(event),
        event.occurredAt,
      );
  }

  saveDiagnosticReport(
    subject: { kind: "campusnet" | "secanda"; id: string },
    input: {
      clientReportId?: string;
      kind: string;
      reason?: string;
      fingerprint?: string;
      platform?: string;
      appVersion?: string;
      payload: unknown;
    },
  ): string {
    const now = Date.now();
    this.db.prepare("DELETE FROM diagnostic_reports WHERE expires_at <= ?").run(now);
    if (input.clientReportId) {
      const existing = this.db
        .prepare("SELECT id FROM diagnostic_reports WHERE client_report_id = ?")
        .get(input.clientReportId) as { id: string } | undefined;
      if (existing) return existing.id;
    }
    const id = randomUUID();
    this.db
      .prepare(
        `
      INSERT INTO diagnostic_reports(
        id, client_report_id, subject_kind, subject_hash, subject_secret, kind, reason, fingerprint_hash,
        platform, app_version, payload_secret, created_at, expires_at
      ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `,
      )
      .run(
        id,
        input.clientReportId ?? null,
        subject.kind,
        tokenHash(subject.id),
        this.box.seal(subject.id),
        input.kind,
        input.reason ?? null,
        input.fingerprint ? tokenHash(input.fingerprint) : null,
        input.platform ?? null,
        input.appVersion ?? null,
        this.box.seal(input.payload),
        now,
        now + 7 * 86_400_000,
      );
    return id;
  }

  pruneDiagnostics(now = Date.now()): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare("DELETE FROM diagnostic_reports WHERE expires_at <= ?").run(now);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Drop audit events past the retention window. Audit rows carry upstream
   * response bodies, so without this sweep the database grows without bound;
   * it is deleted in bounded batches to keep the write lock short.
   */
  pruneAuditEvents(now = Date.now(), batchSize = 5_000): number {
    const cutoff = now - AUDIT_RETENTION_MS;
    let removed = 0;
    while (true) {
      const result = this.db
        .prepare("DELETE FROM audit_events WHERE id IN (SELECT id FROM audit_events WHERE occurred_at < ? LIMIT ?)")
        .run(cutoff, batchSize);
      const deleted = Number(result.changes ?? 0);
      removed += deleted;
      if (deleted < batchSize) return removed;
    }
  }

  diagnosticReports(limit = 1_000): Array<{
    id: string;
    clientReportId: string | null;
    subjectKind: string;
    subjectId: string | null;
    kind: string;
    reason: string | null;
    platform: string | null;
    appVersion: string | null;
    createdAt: number;
    expiresAt: number;
    payload: unknown;
  }> {
    const rows = this.db
      .prepare(
        `SELECT id,client_report_id,subject_kind,subject_secret,kind,reason,platform,app_version,payload_secret,created_at,expires_at
      FROM diagnostic_reports WHERE expires_at>? ORDER BY created_at DESC LIMIT ?`,
      )
      .all(Date.now(), Math.min(Math.max(limit, 1), 100_000)) as Array<{
      id: string;
      client_report_id: string | null;
      subject_kind: string;
      subject_secret: string | null;
      kind: string;
      reason: string | null;
      platform: string | null;
      app_version: string | null;
      payload_secret: string;
      created_at: number;
      expires_at: number;
    }>;
    return rows.map((row) => ({
      id: row.id,
      clientReportId: row.client_report_id,
      subjectKind: row.subject_kind,
      subjectId: row.subject_secret ? this.box.open<string>(row.subject_secret) : null,
      kind: row.kind,
      reason: row.reason,
      platform: row.platform,
      appVersion: row.app_version,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      payload: this.box.open<unknown>(row.payload_secret),
    }));
  }

  publicCache<T>(key: string): { value: T; updatedAt: number } | null {
    const row = this.db.prepare("SELECT payload_json, updated_at FROM public_cache WHERE key = ?").get(key) as
      { payload_json: string; updated_at: number } | undefined;
    if (!row) return null;
    try {
      return { value: JSON.parse(row.payload_json) as T, updatedAt: row.updated_at };
    } catch {
      return null;
    }
  }

  savePublicCache(key: string, value: unknown): void {
    this.db
      .prepare(
        `INSERT INTO public_cache(key,payload_json,updated_at) VALUES(?,?,?)
      ON CONFLICT(key) DO UPDATE SET payload_json=excluded.payload_json,updated_at=excluded.updated_at`,
      )
      .run(key, JSON.stringify(value), Date.now());
  }

  auditEvents(limit = 1_000): AuditEvent[] {
    const rows = this.db
      .prepare(
        `
      SELECT payload_secret FROM audit_events ORDER BY occurred_at DESC LIMIT ?
    `,
      )
      .all(Math.min(Math.max(limit, 1), 100_000)) as Array<{ payload_secret: string }>;
    return rows.map((row) => this.box.open<AuditEvent>(row.payload_secret));
  }

  chat(limit = 50, before?: { time: number; id: string }): ChatMessage[] {
    const rows = this.db
      .prepare(
        `${CHAT_MESSAGES}
      WHERE (? IS NULL OR m.created_at < ? OR (m.created_at = ? AND m.id < ?))
      ORDER BY m.created_at DESC, m.id DESC LIMIT ?`,
      )
      .all(
        before?.time ?? null,
        before?.time ?? null,
        before?.time ?? null,
        before?.id ?? null,
        Math.min(Math.max(limit, 1), 200),
      ) as Array<{
      id: string;
      user_id: string;
      display_name: string;
      body: string;
      created_at: number;
      reply_id: string | null;
      reply_body: string | null;
      reply_author: string | null;
    }>;
    return rows.reverse().map((row) => ({
      id: row.id,
      authorId: row.user_id,
      authorName: row.display_name,
      body: row.body,
      createdAt: new Date(row.created_at).toISOString(),
      replyTo:
        row.reply_id && row.reply_body && row.reply_author
          ? { id: row.reply_id, body: row.reply_body, authorName: row.reply_author }
          : undefined,
    }));
  }

  addChat(userId: string, body: string, requestId?: string, replyToId?: string): ChatMessage {
    const id = requestId ? createHash("sha256").update(`chat:${userId}:${requestId}`).digest("hex") : randomUUID();
    const now = Date.now();
    if (replyToId && !this.db.prepare("SELECT 1 FROM chat_messages WHERE id=?").get(replyToId))
      throw new Error("The replied-to message no longer exists.");
    this.db
      .prepare("INSERT OR IGNORE INTO chat_messages(id,user_id,body,created_at,reply_to_id) VALUES(?,?,?,?,?)")
      .run(id, userId, body, now, replyToId ?? null);
    return this.chatMessage(id);
  }

  private chatMessage(id: string): ChatMessage {
    const row = this.db.prepare(`${CHAT_MESSAGES} WHERE m.id=?`).get(id) as {
      id: string;
      user_id: string;
      body: string;
      created_at: number;
      display_name: string;
      reply_id: string | null;
      reply_body: string | null;
      reply_author: string | null;
    };
    return {
      id: row.id,
      authorId: row.user_id,
      authorName: row.display_name,
      body: row.body,
      createdAt: new Date(row.created_at).toISOString(),
      replyTo:
        row.reply_id && row.reply_body && row.reply_author
          ? { id: row.reply_id, body: row.reply_body, authorName: row.reply_author }
          : undefined,
    };
  }

  confessions(limit = 50, before?: { time: number; id: string }, actorId = ""): Confession[] {
    const rows = this.db
      .prepare(
        `SELECT c.id,c.number,c.body,c.created_at,COALESCE(SUM(v.vote),0) AS score,
      COALESCE((SELECT mine.vote FROM confession_votes mine WHERE mine.confession_id=c.id AND mine.actor_id=confession_voter(?, c.id)),0) AS my_vote
      FROM confessions c LEFT JOIN confession_votes v ON v.confession_id=c.id
      WHERE (? IS NULL OR c.created_at < ? OR (c.created_at = ? AND c.id < ?))
      GROUP BY c.id ORDER BY c.created_at DESC,c.id DESC LIMIT ?`,
      )
      .all(
        actorId,
        before?.time ?? null,
        before?.time ?? null,
        before?.time ?? null,
        before?.id ?? null,
        Math.min(Math.max(limit, 1), 200),
      ) as Array<{ id: string; number: number; body: string; created_at: number; score: number; my_vote: number }>;
    return rows.map((row) => ({
      id: row.id,
      number: row.number,
      body: row.body,
      score: Number(row.score),
      myVote: Number(row.my_vote) as -1 | 0 | 1,
      replies: 0,
      createdAt: new Date(row.created_at).toISOString(),
    }));
  }

  pruneConfessionTokens(day: string): void {
    this.db.prepare("DELETE FROM confession_issuance WHERE day < ?").run(day);
    this.db.prepare("DELETE FROM confession_redemptions WHERE day < ?").run(day);
    this.db
      .prepare("DELETE FROM server_keys WHERE name LIKE 'confession-issuer:%' AND name < ?")
      .run(`confession-issuer:${day}`);
  }

  confessionIssuance(day: string, accountKey: string): { request_hash: string; response: string } | undefined {
    return this.db
      .prepare("SELECT request_hash, response FROM confession_issuance WHERE day=? AND account_key=?")
      .get(day, accountKey) as { request_hash: string; response: string } | undefined;
  }

  saveConfessionIssuance(day: string, accountKey: string, requestHash: string, response: string): void {
    this.db
      .prepare(
        `INSERT INTO confession_issuance(day, account_key, request_hash, response)
      VALUES (?, ?, ?, ?) ON CONFLICT(day, account_key) DO NOTHING`,
      )
      .run(day, accountKey, requestHash, response);
  }

  redeemConfession(day: string, tokenHash: string, body: string): Confession {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const existing = this.db
        .prepare(
          `SELECT c.id, c.number, c.body, c.created_at
        FROM confession_redemptions r LEFT JOIN confessions c ON c.id = r.confession_id WHERE r.token_hash = ?`,
        )
        .get(tokenHash) as { id: string | null; number: number; body: string; created_at: number } | undefined;
      if (existing && (!existing.id || existing.body !== body))
        throw new CampusNetError("This publication token has already been used.", 409, "CONFESSION_TOKEN_USED");
      const confession = existing?.id
        ? this.publishedConfession({ ...existing, id: existing.id })
        : this.addConfession(body);
      if (!existing) {
        this.db
          .prepare("INSERT INTO confession_redemptions(token_hash, day, confession_id) VALUES (?, ?, ?)")
          .run(tokenHash, day, confession.id);
      }
      this.db.exec("COMMIT");
      return confession;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  addConfession(body: string, requestKey?: string): Confession {
    const id = requestKey ? createHash("sha256").update(`confession:${requestKey}`).digest("hex") : randomUUID();
    this.db
      .prepare(
        `INSERT OR IGNORE INTO confessions(id,number,body,created_at)
      VALUES(?,(SELECT COALESCE(MAX(number),0)+1 FROM confessions),?,?)`,
      )
      .run(id, body, Date.now());
    const row = this.db.prepare("SELECT id,number,body,created_at FROM confessions WHERE id=?").get(id) as {
      id: string;
      number: number;
      body: string;
      created_at: number;
    };
    return this.publishedConfession(row);
  }

  private publishedConfession(row: { id: string; number: number; body: string; created_at: number }): Confession {
    return {
      id: row.id,
      number: row.number,
      body: row.body,
      score: 0,
      myVote: 0,
      replies: 0,
      createdAt: new Date(row.created_at).toISOString(),
    };
  }

  voteConfession(confessionId: string, actorId: string, vote: -1 | 0 | 1): Confession {
    if (!this.db.prepare("SELECT 1 FROM confessions WHERE id=?").get(confessionId))
      throw new Error("Confession not found.");
    const voter = this.confessionVoter(actorId, confessionId);
    if (vote === 0)
      this.db.prepare("DELETE FROM confession_votes WHERE confession_id=? AND actor_id=?").run(confessionId, voter);
    else
      this.db
        .prepare(
          `INSERT INTO confession_votes(confession_id,actor_id,vote) VALUES(?,?,?)
      ON CONFLICT(confession_id,actor_id) DO UPDATE SET vote=excluded.vote`,
        )
        .run(confessionId, voter, vote);
    return this.confessions(200, undefined, actorId).find((item) => item.id === confessionId)!;
  }

  communityEvents(now = Date.now()): Array<{
    id: string;
    title: string;
    category?: string;
    startsAt: string;
    location?: string;
    url?: string;
    community: true;
    authorName: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT e.*,COALESCE(NULLIF(TRIM(u.chosen_name),''),u.display_name) AS author_name FROM community_events e
      JOIN users u ON u.id=e.user_id WHERE e.starts_at>=? ORDER BY e.starts_at LIMIT 300`,
      )
      .all(now) as Array<any>;
    return rows.map((row) => ({
      id: row.id,
      title: row.title,
      category: row.category ?? undefined,
      startsAt: new Date(row.starts_at).toISOString(),
      location: row.location ?? undefined,
      url: row.url ?? undefined,
      community: true,
      authorName: row.author_name,
    }));
  }

  addCommunityEvent(
    userId: string,
    input: { title: string; category?: string; startsAt: string; location?: string; url?: string },
  ) {
    const id = randomUUID(),
      startsAt = Date.parse(input.startsAt);
    this.db
      .prepare(
        "INSERT INTO community_events(id,user_id,title,category,starts_at,location,url,created_at) VALUES(?,?,?,?,?,?,?,?)",
      )
      .run(
        id,
        userId,
        input.title,
        input.category ?? null,
        startsAt,
        input.location ?? null,
        input.url ?? null,
        Date.now(),
      );
    return this.communityEvents(0).find((item) => item.id === id)!;
  }

  createWalletSession<T extends { user: { id: string; email: string; fullName: string } }>(
    secanda: T,
    appUserId?: string,
  ): StoredWalletSession<T> {
    secanda = this.currentWalletCredentials(secanda);
    const now = Date.now();
    const token = randomBytes(32).toString("base64url");
    this.db
      .prepare(
        `
      INSERT INTO wallet_sessions(token_hash, app_user_id, secanda_user_id, secanda_email, secanda_name, secanda_secret, created_at, updated_at, expires_at)
      VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
    `,
      )
      .run(
        tokenHash(token),
        appUserId ?? null,
        secanda.user.id,
        secanda.user.email.toLowerCase(),
        secanda.user.fullName,
        this.box.seal(secanda),
        now,
        now,
        now + SESSION_TTL_MS,
      );
    this.db
      .prepare(
        `INSERT INTO wallet_people(id, full_name, email, updated_at) VALUES(?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET full_name=excluded.full_name, email=excluded.email, updated_at=excluded.updated_at`,
      )
      .run(secanda.user.id, secanda.user.fullName, secanda.user.email.toLowerCase(), now);
    if (appUserId) this.saveSecandaLink(appUserId, secanda);
    this.updateWalletSessionByHash(tokenHash(token), secanda);
    return { token, tokenHash: tokenHash(token), secanda };
  }

  attachWalletSession<T extends { user: { id: string; email: string; fullName: string } }>(
    walletToken: string,
    userId: string,
  ): void {
    const session = this.walletSession<T>(walletToken);
    if (!session) throw new Error("SECANDA session expired.");
    this.db
      .prepare("UPDATE wallet_sessions SET app_user_id=?,updated_at=? WHERE token_hash=?")
      .run(userId, Date.now(), session.tokenHash);
    this.saveSecandaLink(userId, session.secanda);
  }

  walletSessionForAppUser<T extends { user: { id: string; email: string; fullName: string } }>(
    userId: string,
  ): StoredWalletSession<T> | null {
    const row = this.db.prepare("SELECT secanda_secret FROM secanda_links WHERE user_id=?").get(userId) as
      { secanda_secret: string } | undefined;
    return row ? this.createWalletSession(this.box.open<T>(row.secanda_secret), userId) : null;
  }

  // Used by the offline name-resync script: every linked SECANDA account, with the
  // KOPIA-recorded name we last confirmed the user chose (independent of whatever
  // SECANDA's own profile/card currently shows, which can drift back on its own).
  allSecandaLinks<T extends { user: { id: string; email: string; fullName: string } }>(): Array<{
    userId: string;
    secanda: T;
  }> {
    const rows = this.db.prepare("SELECT user_id,secanda_secret FROM secanda_links").all() as Array<{
      user_id: string;
      secanda_secret: string;
    }>;
    return rows.map((row) => ({ userId: row.user_id, secanda: this.box.open<T>(row.secanda_secret) }));
  }

  // Persists a re-synced SecandaTokens (fresh access/refresh tokens and the confirmed
  // fullName) to secanda_links and to every wallet_sessions row still attached to this
  // app user, so a stale duplicate row (see walletSessionForAppUser) can't resurface the
  // old name later. An operator script calls this, so it leaves each session's expiry alone.
  resyncSecandaLink<T extends { user: { id: string; email: string; fullName: string } }>(
    userId: string,
    secanda: T,
  ): void {
    const now = Date.now();
    this.saveSecandaLink(userId, secanda);
    for (const row of this.db
      .prepare("SELECT token_hash FROM wallet_sessions WHERE app_user_id=?")
      .all(userId) as Array<{ token_hash: string }>) {
      this.db
        .prepare("UPDATE wallet_sessions SET secanda_secret=?,secanda_name=?,updated_at=? WHERE token_hash=?")
        .run(this.box.seal(secanda), secanda.user.fullName, now, row.token_hash);
    }
  }

  private saveSecandaLink<T extends { user: { id: string; email: string; fullName: string } }>(
    userId: string,
    secanda: T,
  ): void {
    this.db
      .prepare(
        `INSERT INTO secanda_links(user_id,secanda_user_id,secanda_email,secanda_name,secanda_secret,updated_at)
      VALUES(?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET secanda_user_id=excluded.secanda_user_id,
      secanda_email=excluded.secanda_email,secanda_name=excluded.secanda_name,secanda_secret=excluded.secanda_secret,updated_at=excluded.updated_at`,
      )
      .run(
        userId,
        secanda.user.id,
        secanda.user.email.toLowerCase(),
        secanda.user.fullName,
        this.box.seal(secanda),
        Date.now(),
      );
  }

  walletSession<T>(token: string): (StoredWalletSession<T> & { appUserId?: string }) | null {
    const row = this.db
      .prepare("SELECT app_user_id, secanda_secret, expires_at FROM wallet_sessions WHERE token_hash = ?")
      .get(tokenHash(token)) as { app_user_id: string | null; secanda_secret: string; expires_at: number } | undefined;
    if (!row || row.expires_at < Date.now()) {
      if (row) this.deleteWalletSession(token);
      return null;
    }
    return {
      token,
      tokenHash: tokenHash(token),
      secanda: this.currentWalletCredentials(this.box.open<T>(row.secanda_secret)),
      appUserId: row.app_user_id ?? undefined,
    };
  }

  updateWalletSession<T extends { user: { id: string; email: string; fullName: string } }>(
    token: string,
    secanda: T,
  ): void {
    this.updateWalletSessionByHash(tokenHash(token), secanda);
  }

  // All devices for one SECANDA account use its freshest saved authorization.
  // Attaching an old device must not make a stale refresh token authoritative again.
  private currentWalletCredentials<T>(secanda: T): T {
    const incoming = secanda as T & { user?: { id: string }; expiresAt?: number };
    if (!incoming.user?.id || typeof incoming.expiresAt !== "number") return secanda;
    let current = incoming;
    const rows = this.db
      .prepare(
        `SELECT secanda_secret FROM wallet_sessions WHERE secanda_user_id=? AND expires_at>?
      UNION ALL SELECT secanda_secret FROM secanda_links WHERE secanda_user_id=?`,
      )
      .all(incoming.user.id, Date.now(), incoming.user.id) as Array<{ secanda_secret: string }>;
    for (const row of rows) {
      const candidate = this.box.open<typeof incoming>(row.secanda_secret);
      if (typeof candidate.expiresAt === "number" && candidate.expiresAt > (current.expiresAt ?? 0))
        current = candidate;
    }
    return current;
  }

  walletSessionForUser<T>(secandaUserId: string): { tokenHash: string; secanda: T } | null {
    const row = this.db
      .prepare(
        `
      SELECT token_hash, secanda_secret
      FROM wallet_sessions
      WHERE secanda_user_id = ? AND expires_at > ?
      ORDER BY updated_at DESC LIMIT 1
    `,
      )
      .get(secandaUserId, Date.now()) as { token_hash: string; secanda_secret: string } | undefined;
    return row
      ? { tokenHash: row.token_hash, secanda: this.currentWalletCredentials(this.box.open<T>(row.secanda_secret)) }
      : null;
  }

  // Saves rotated SECANDA credentials on every live session of the account. Pass
  // extendExpiry: false from background renewal, which is not use of the wallet, so an
  // unused link still expires 180 days after it was last used.
  updateWalletSessionByHash<T extends { user: { id: string; email: string; fullName: string } }>(
    hash: string,
    secanda: T,
    { extendExpiry = true }: { extendExpiry?: boolean } = {},
  ): void {
    const row = this.db.prepare("SELECT secanda_user_id FROM wallet_sessions WHERE token_hash=?").get(hash) as
      { secanda_user_id: string } | undefined;
    if (!row) return;
    if (row.secanda_user_id !== secanda.user.id) throw new Error("SECANDA session account cannot change.");
    const active = this.currentWalletCredentials(secanda);
    const now = Date.now();
    const secret = this.box.seal(active);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(
          `UPDATE wallet_sessions SET secanda_secret=?,secanda_name=?,secanda_email=?,updated_at=?,
          expires_at=CASE WHEN ? THEN ? ELSE expires_at END
        WHERE secanda_user_id=? AND expires_at>?`,
        )
        .run(
          secret,
          active.user.fullName,
          active.user.email.toLowerCase(),
          now,
          extendExpiry ? 1 : 0,
          now + SESSION_TTL_MS,
          active.user.id,
          now,
        );
      this.db
        .prepare(
          `UPDATE secanda_links SET secanda_secret=?,secanda_name=?,secanda_email=?,updated_at=? WHERE secanda_user_id=?`,
        )
        .run(secret, active.user.fullName, active.user.email.toLowerCase(), now, active.user.id);
      this.db
        .prepare("UPDATE wallet_people SET full_name=?,email=?,updated_at=? WHERE id=?")
        .run(active.user.fullName, active.user.email.toLowerCase(), now, active.user.id);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  removeExpiredSecandaAuthorization(rejected: {
    user: { id: string };
    refreshToken: string;
    accessToken: string;
  }): void {
    type Credential = { refreshToken?: string; accessToken?: string };
    const matches = (encrypted: string): boolean => {
      const stored = this.box.open<Credential>(encrypted);
      return rejected.refreshToken
        ? stored.refreshToken === rejected.refreshToken
        : !stored.refreshToken && stored.accessToken === rejected.accessToken;
    };

    // A new link may have been saved while SECANDA was answering the refresh
    // request. Check each saved credential before removing it.
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const wallets = this.db
        .prepare("SELECT token_hash, secanda_secret FROM wallet_sessions WHERE secanda_user_id = ?")
        .all(rejected.user.id) as Array<{ token_hash: string; secanda_secret: string }>;
      const removeWallet = this.db.prepare("DELETE FROM wallet_sessions WHERE token_hash = ?");
      for (const wallet of wallets) {
        if (matches(wallet.secanda_secret)) removeWallet.run(wallet.token_hash);
      }

      const link = this.db
        .prepare("SELECT secanda_secret FROM secanda_links WHERE secanda_user_id = ?")
        .get(rejected.user.id) as { secanda_secret: string } | undefined;
      if (link && matches(link.secanda_secret)) {
        this.db.prepare("DELETE FROM secanda_links WHERE secanda_user_id = ?").run(rejected.user.id);
      }
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  deleteWalletSession(token: string): void {
    this.db.prepare("DELETE FROM wallet_sessions WHERE token_hash = ?").run(tokenHash(token));
  }

  // Unlinking revokes the account's SECANDA authorization, which all its devices share,
  // so remove every wallet session of the account and its saved link. Otherwise the next
  // sign-in would restore the link from secanda_links with revoked credentials. The
  // wallet directory entry (wallet_people) stays so existing balance shares still resolve.
  unlinkWallet(secandaUserId: string): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare("DELETE FROM wallet_sessions WHERE secanda_user_id = ?").run(secandaUserId);
      this.db.prepare("DELETE FROM secanda_links WHERE secanda_user_id = ?").run(secandaUserId);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  walletFriends(currentSecandaUserId: string): WalletFriend[] {
    const rows = this.db
      .prepare(
        `
      SELECT p.*, EXISTS(SELECT 1 FROM wallet_sessions s WHERE s.secanda_user_id=p.id AND s.expires_at>?) AS connected
      FROM wallet_people p WHERE p.id<>? ORDER BY p.full_name COLLATE NOCASE LIMIT 500
    `,
      )
      .all(Date.now(), currentSecandaUserId) as Array<{
      id: string;
      full_name: string;
      email: string;
      connected: number;
    }>;
    return rows.map((row) => ({
      id: row.id,
      fullName: row.full_name,
      emailHint: maskEmail(row.email),
      connected: Boolean(row.connected),
    }));
  }

  createBalanceShare(
    owner: { id: string; fullName: string },
    recipientId: string,
    mode: BalanceShareMode,
  ): BalanceShareGrant {
    if (recipientId === owner.id)
      throw new CampusNetError("Choose someone else to share with.", 400, "INVALID_BALANCE_SHARE");
    const recipient = this.db
      .prepare(
        `
      SELECT full_name AS secanda_name FROM wallet_people WHERE id = ?
    `,
      )
      .get(recipientId) as { secanda_name: string } | undefined;
    if (!recipient)
      throw new CampusNetError("That CampusPlus wallet is no longer available.", 404, "WALLET_FRIEND_NOT_FOUND");
    const durations: Record<BalanceShareMode, number> = {
      once: 30 * 24 * 60 * 60_000,
      day: 24 * 60 * 60_000,
      week: 7 * 24 * 60 * 60_000,
      month: 30 * 24 * 60 * 60_000,
    };
    const now = Date.now();
    const id = randomUUID();
    const expiresAt = now + durations[mode];
    this.db
      .prepare(
        `
      INSERT INTO balance_share_grants(
        id, owner_secanda_user_id, owner_name, recipient_secanda_user_id,
        recipient_name, mode, status, used_count, created_at, updated_at, expires_at
      ) VALUES(?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, ?)
    `,
      )
      .run(id, owner.id, owner.fullName, recipientId, recipient.secanda_name, mode, now, now, expiresAt);
    return {
      id,
      ownerId: owner.id,
      ownerName: owner.fullName,
      recipientId,
      recipientName: recipient.secanda_name,
      mode,
      status: "active",
      usedCount: 0,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
    };
  }

  balanceShares(secandaUserId: string, direction: "incoming" | "outgoing"): BalanceShareGrant[] {
    this.expireBalanceShares();
    const column = direction === "incoming" ? "recipient_secanda_user_id" : "owner_secanda_user_id";
    const rows = this.db
      .prepare(
        `
      SELECT * FROM balance_share_grants WHERE ${column} = ? ORDER BY created_at DESC LIMIT 100
    `,
      )
      .all(secandaUserId) as BalanceShareRow[];
    return rows.map(publicBalanceShareRow);
  }

  revokeBalanceShare(id: string, ownerId: string): void {
    const result = this.db
      .prepare(
        `
      UPDATE balance_share_grants SET status = 'revoked', updated_at = ?
      WHERE id = ? AND owner_secanda_user_id = ? AND status IN ('active', 'processing', 'uncertain')
    `,
      )
      .run(Date.now(), id, ownerId);
    if (result.changes !== 1)
      throw new CampusNetError("This balance share can no longer be revoked.", 409, "BALANCE_SHARE_UNAVAILABLE");
  }

  beginBalanceShareUse(id: string, recipientId: string): BalanceShareUse {
    this.expireBalanceShares();
    const row = this.db
      .prepare(
        `
      SELECT * FROM balance_share_grants WHERE id = ? AND recipient_secanda_user_id = ?
    `,
      )
      .get(id, recipientId) as BalanceShareRow | undefined;
    if (!row) throw new CampusNetError("Balance share was not found.", 404, "BALANCE_SHARE_NOT_FOUND");
    if (row.status !== "active")
      throw new CampusNetError(`Balance share is already ${row.status}.`, 409, "BALANCE_SHARE_UNAVAILABLE");
    const ownerSession = this.walletSessionForUser<unknown>(row.owner_secanda_user_id);
    if (!ownerSession)
      throw new CampusNetError(
        "The owner must reconnect SECANDA before this balance can be used.",
        409,
        "BALANCE_OWNER_RECONNECT_REQUIRED",
      );

    const now = Date.now();
    const nextStatus = row.mode === "once" ? "processing" : "active";
    const useId = randomUUID();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const claimed = this.db
        .prepare(
          `
        UPDATE balance_share_grants
        SET status = ?, used_count = used_count + 1, updated_at = ?
        WHERE id = ? AND recipient_secanda_user_id = ? AND status = 'active' AND expires_at >= ?
      `,
        )
        .run(nextStatus, now, id, recipientId, now);
      if (claimed.changes !== 1)
        throw new CampusNetError("This balance share can no longer be used.", 409, "BALANCE_SHARE_UNAVAILABLE");
      this.db
        .prepare(
          `
        INSERT INTO balance_share_uses(id, grant_id, status, created_at, updated_at)
        VALUES(?, ?, 'processing', ?, ?)
      `,
        )
        .run(useId, id, now, now);
      const current = this.db.prepare("SELECT * FROM balance_share_grants WHERE id = ?").get(id) as BalanceShareRow;
      this.db.exec("COMMIT");
      return { id: useId, grant: publicBalanceShareRow(current), ownerSessionHash: ownerSession.tokenHash };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  attachBalanceSharePayment(useId: string, paymentId: string): void {
    const normalizedPaymentId = paymentId.trim();
    if (!normalizedPaymentId) return;
    const result = this.db
      .prepare(
        `
      UPDATE balance_share_uses SET payment_id = ?, updated_at = ?
      WHERE id = ? AND status = 'processing' AND (payment_id IS NULL OR payment_id = ?)
    `,
      )
      .run(normalizedPaymentId, Date.now(), useId, normalizedPaymentId);
    if (result.changes !== 1)
      throw new CampusNetError(
        "The shared payment attempt could not be associated with its SECANDA operation.",
        409,
        "BALANCE_SHARE_UNAVAILABLE",
      );
  }

  finishBalanceShareUse(
    useId: string,
    outcome: "paid" | "completed" | "failed" | "uncertain",
    paymentId?: string,
    receipt?: unknown,
    errorMessage?: string,
  ): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          `
        SELECT u.grant_id, u.payment_id, g.mode, g.status, g.expires_at
        FROM balance_share_uses u JOIN balance_share_grants g ON g.id = u.grant_id
        WHERE u.id = ? AND u.status = 'processing'
      `,
        )
        .get(useId) as
        | {
            grant_id: string;
            payment_id: string | null;
            mode: BalanceShareMode;
            status: BalanceShareGrant["status"];
            expires_at: number;
          }
        | undefined;
      if (!row) {
        this.db.exec("COMMIT");
        return;
      }
      const now = Date.now();
      const normalizedPaymentId = paymentId?.trim() || row.payment_id;
      this.db
        .prepare(
          `
        UPDATE balance_share_uses
        SET status = ?, payment_id = ?, receipt_json = ?, error_message = ?, updated_at = ?
        WHERE id = ? AND status = 'processing'
      `,
        )
        .run(
          outcome,
          normalizedPaymentId ?? null,
          receipt === undefined ? null : JSON.stringify(receipt),
          errorMessage ?? null,
          now,
          useId,
        );
      if (outcome === "failed") {
        this.db
          .prepare(
            `
          UPDATE balance_share_grants
          SET status = CASE
                WHEN mode = 'once' AND status = 'processing' AND expires_at < ? THEN 'expired'
                WHEN mode = 'once' AND status = 'processing' THEN 'active'
                ELSE status
              END,
              used_count = MAX(used_count - 1, 0), updated_at = ?
          WHERE id = ?
        `,
          )
          .run(now, now, row.grant_id);
      } else if (row.mode === "once") {
        // An uncertain checked-in operation may already have charged. Lock the
        // one-use grant fail-closed instead of making a second charge possible
        // after a transport failure.
        this.db
          .prepare(
            `
          UPDATE balance_share_grants
          SET status = CASE WHEN status = 'processing' THEN ? ELSE status END,
              updated_at = ?
          WHERE id = ?
        `,
          )
          .run(outcome === "uncertain" ? "uncertain" : "consumed", now, row.grant_id);
      }
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  recordSecandaPayment(
    secandaUserId: string,
    progress: {
      paymentId: string;
      status: string;
      detail?: { amount?: number | string; currency?: string; purpose?: string; receipt?: string };
      detailError?: string;
      observedAt: number;
      raw?: unknown;
    },
    qrPayload?: string,
  ): void {
    this.db
      .prepare(
        `
      INSERT INTO secanda_payment_events(
        id, payment_id, secanda_user_id, status, payload_secret, observed_at
      ) VALUES(?, ?, ?, ?, ?, ?)
    `,
      )
      .run(
        randomUUID(),
        progress.paymentId,
        secandaUserId,
        progress.status,
        this.box.seal(progress),
        progress.observedAt,
      );
    const rawAmount = progress.detail?.amount;
    const amount = rawAmount === undefined ? null : Math.abs(Number(rawAmount));
    const finiteAmount = amount !== null && Number.isFinite(amount) ? amount : null;
    const detailJson = progress.detail === undefined ? null : JSON.stringify(progress.detail);
    const rawJson = progress.raw === undefined ? null : JSON.stringify(progress.raw);
    this.db
      .prepare(
        `
      INSERT INTO secanda_payment_attempts(
        payment_id, secanda_user_id, status, amount, currency, purpose, receipt,
        detail_json, raw_json, qr_payload, detail_error, created_at, updated_at
      ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(payment_id) DO UPDATE SET
        status = excluded.status,
        amount = COALESCE(excluded.amount, secanda_payment_attempts.amount),
        currency = COALESCE(excluded.currency, secanda_payment_attempts.currency),
        purpose = COALESCE(excluded.purpose, secanda_payment_attempts.purpose),
        receipt = COALESCE(excluded.receipt, secanda_payment_attempts.receipt),
        detail_json = COALESCE(excluded.detail_json, secanda_payment_attempts.detail_json),
        raw_json = COALESCE(secanda_payment_attempts.raw_json, excluded.raw_json),
        qr_payload = COALESCE(secanda_payment_attempts.qr_payload, excluded.qr_payload),
        detail_error = CASE
          WHEN excluded.detail_json IS NOT NULL THEN NULL
          ELSE COALESCE(excluded.detail_error, secanda_payment_attempts.detail_error)
        END,
        updated_at = excluded.updated_at
    `,
      )
      .run(
        progress.paymentId,
        secandaUserId,
        progress.status,
        finiteAmount,
        progress.detail?.currency?.trim() || null,
        progress.detail?.purpose?.trim() || null,
        progress.detail?.receipt?.trim() || null,
        detailJson,
        rawJson,
        qrPayload === undefined ? null : this.box.seal(qrPayload),
        progress.detailError ?? null,
        progress.observedAt,
        progress.observedAt,
      );
  }

  secandaPaymentEvents(limit = 1_000): SecandaPaymentEvent[] {
    const rows = this.db
      .prepare(
        `
      SELECT id, payment_id, secanda_user_id, status, payload_secret, observed_at
      FROM secanda_payment_events ORDER BY observed_at DESC LIMIT ?
    `,
      )
      .all(Math.min(Math.max(limit, 1), 100_000)) as Array<{
      id: string;
      payment_id: string;
      secanda_user_id: string;
      status: string;
      payload_secret: string;
      observed_at: number;
    }>;
    return rows.map((row) => ({
      id: row.id,
      secandaUserId: row.secanda_user_id,
      paymentId: row.payment_id,
      status: row.status,
      observedAt: row.observed_at,
      progress: this.box.open<unknown>(row.payload_secret),
    }));
  }

  ownsSecandaPayment(secandaUserId: string, paymentId: string): boolean {
    return (
      this.db
        .prepare("SELECT 1 AS found FROM secanda_payment_attempts WHERE payment_id = ? AND secanda_user_id = ?")
        .get(paymentId, secandaUserId) !== undefined
    );
  }

  createDelegatedPayment(
    requester: { id: string; fullName: string },
    payerId: string,
    qrPayload: string,
  ): DelegatedPaymentRequest {
    const payer = this.db
      .prepare(
        "SELECT secanda_name FROM wallet_sessions WHERE secanda_user_id = ? AND expires_at > ? ORDER BY updated_at DESC LIMIT 1",
      )
      .get(payerId, Date.now()) as { secanda_name: string } | undefined;
    if (!payer) throw new Error("That CampusPlus wallet is no longer available.");
    if (payerId === requester.id) throw new Error("Choose someone else to approve this payment.");
    const now = Date.now();
    const id = randomUUID();
    const expiresAt = now + 5 * 60_000;
    this.db
      .prepare(
        `
      INSERT INTO delegated_payment_requests(id, requester_secanda_user_id, requester_name, payer_secanda_user_id, payer_name, qr_secret, status, created_at, updated_at, expires_at)
      VALUES(?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
    `,
      )
      .run(
        id,
        requester.id,
        requester.fullName,
        payerId,
        payer.secanda_name,
        this.box.seal(qrPayload),
        now,
        now,
        expiresAt,
      );
    return {
      id,
      requesterId: requester.id,
      requesterName: requester.fullName,
      payerId,
      payerName: payer.secanda_name,
      status: "pending",
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
    };
  }

  delegatedPayments(secandaUserId: string, direction: "incoming" | "outgoing"): DelegatedPaymentRequest[] {
    this.expireDelegatedPayments();
    const column = direction === "incoming" ? "payer_secanda_user_id" : "requester_secanda_user_id";
    const rows = this.db
      .prepare(`SELECT * FROM delegated_payment_requests WHERE ${column} = ? ORDER BY created_at DESC LIMIT 50`)
      .all(secandaUserId) as DelegatedRow[];
    return rows.map(publicDelegatedRow);
  }

  delegatedPaymentForApproval(id: string, payerId: string): { request: DelegatedPaymentRequest; qrPayload: string } {
    this.expireDelegatedPayments();
    const row = this.db
      .prepare("SELECT * FROM delegated_payment_requests WHERE id = ? AND payer_secanda_user_id = ?")
      .get(id, payerId) as DelegatedRow | undefined;
    if (!row) throw new Error("Payment request was not found.");
    if (row.status !== "pending") throw new Error(`Payment request is already ${row.status}.`);
    const now = Date.now();
    const claimed = this.db
      .prepare(
        `
      UPDATE delegated_payment_requests
      SET status = 'processing', updated_at = ?
      WHERE id = ? AND payer_secanda_user_id = ? AND status = 'pending' AND expires_at >= ?
    `,
      )
      .run(now, id, payerId, now);
    if (claimed.changes !== 1) {
      const current = this.db
        .prepare("SELECT status FROM delegated_payment_requests WHERE id = ? AND payer_secanda_user_id = ?")
        .get(id, payerId) as { status: DelegatedPaymentRequest["status"] } | undefined;
      throw new Error(current ? `Payment request is already ${current.status}.` : "Payment request was not found.");
    }
    return {
      request: { ...publicDelegatedRow(row), status: "processing" },
      qrPayload: this.box.open<string>(row.qr_secret),
    };
  }

  finishDelegatedPayment(
    id: string,
    status: "paid" | "completed" | "rejected" | "failed" | "uncertain",
    receipt?: unknown,
    errorMessage?: string,
  ): void {
    this.db
      .prepare(
        "UPDATE delegated_payment_requests SET status = ?, receipt_json = ?, error_message = ?, updated_at = ? WHERE id = ? AND status = 'processing'",
      )
      .run(status, receipt === undefined ? null : JSON.stringify(receipt), errorMessage ?? null, Date.now(), id);
  }

  rejectDelegatedPayment(id: string, payerId: string): void {
    const result = this.db
      .prepare(
        "UPDATE delegated_payment_requests SET status = 'rejected', updated_at = ? WHERE id = ? AND payer_secanda_user_id = ? AND status = 'pending'",
      )
      .run(Date.now(), id, payerId);
    if (result.changes === 0) throw new Error("This payment request can no longer be rejected.");
  }

  private expireDelegatedPayments(): void {
    this.db
      .prepare(
        "UPDATE delegated_payment_requests SET status = 'expired', updated_at = ? WHERE status = 'pending' AND expires_at < ?",
      )
      .run(Date.now(), Date.now());
  }

  private expireBalanceShares(): void {
    this.db
      .prepare(
        `
      UPDATE balance_share_grants SET status = 'expired', updated_at = ?
      WHERE status IN ('active', 'processing', 'uncertain') AND expires_at < ?
    `,
      )
      .run(Date.now(), Date.now());
  }
}

type DelegatedRow = {
  id: string;
  requester_secanda_user_id: string;
  requester_name: string;
  payer_secanda_user_id: string;
  payer_name: string;
  qr_secret: string;
  status: DelegatedPaymentRequest["status"];
  receipt_json: string | null;
  created_at: number;
  expires_at: number;
};

function publicDelegatedRow(row: DelegatedRow): DelegatedPaymentRequest {
  return {
    id: row.id,
    requesterId: row.requester_secanda_user_id,
    requesterName: row.requester_name,
    payerId: row.payer_secanda_user_id,
    payerName: row.payer_name,
    status: row.status,
    receipt: row.receipt_json ? JSON.parse(row.receipt_json) : undefined,
    createdAt: new Date(row.created_at).toISOString(),
    expiresAt: new Date(row.expires_at).toISOString(),
  };
}

type BalanceShareRow = {
  id: string;
  owner_secanda_user_id: string;
  owner_name: string;
  recipient_secanda_user_id: string;
  recipient_name: string;
  mode: BalanceShareMode;
  status: BalanceShareGrant["status"];
  used_count: number;
  created_at: number;
  expires_at: number;
};

function publicBalanceShareRow(row: BalanceShareRow): BalanceShareGrant {
  return {
    id: row.id,
    ownerId: row.owner_secanda_user_id,
    ownerName: row.owner_name,
    recipientId: row.recipient_secanda_user_id,
    recipientName: row.recipient_name,
    mode: row.mode,
    status: row.status,
    usedCount: row.used_count,
    createdAt: new Date(row.created_at).toISOString(),
    expiresAt: new Date(row.expires_at).toISOString(),
  };
}

function maskEmail(email: string): string {
  const [local = "", domain = ""] = email.split("@");
  return `${local.slice(0, 2)}${local.length > 2 ? "***" : ""}@${domain}`;
}
