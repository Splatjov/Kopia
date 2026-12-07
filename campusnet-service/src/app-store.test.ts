import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { AppStore, AUDIT_RETENTION_MS } from "./app-store.js";

test("stores CampusNet material server-side behind an opaque token", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-store-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    const session = store.createSession(
      "student",
      "Student Name",
      {
        cookieJar: {
          version: "tough-cookie@6.0.0",
          storeType: "MemoryCookieStore",
          rejectPublicSuffixes: true,
          enableLooseMode: false,
          allowSpecialUseDomain: true,
          prefixSecurity: "silent",
          cookies: [],
        },
        rootUrl: "https://campusnet.constructor.university/start",
        issuedAt: Date.now(),
        username: "student",
      },
      "a-login-password-that-must-stay-encrypted",
    );
    assert.equal(session.token.includes("."), false);
    assert.equal(store.session(session.token)?.username, "student");
    assert.equal(store.session(session.token)?.credentials?.password, "a-login-password-that-must-stay-encrypted");
    store.updateCampusNet(session.token, session.campusNet, "Correct Student Name");
    assert.equal(store.session(session.token)?.displayName, "Correct Student Name");
    assert.equal(store.session(`${session.token}changed`), null);

    const db = new DatabaseSync(join(directory, "test.sqlite"));
    const row = db.prepare("SELECT credentials_secret FROM sessions").get() as { credentials_secret: string };
    assert.equal(row.credentials_secret.includes("a-login-password-that-must-stay-encrypted"), false);
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("server profile name is reflected in existing chat messages", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-profile-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    const session = store.createSession(
      "student",
      "Legal Name",
      {
        cookieJar: {
          version: "tough-cookie@6.0.0",
          storeType: "MemoryCookieStore",
          rejectPublicSuffixes: true,
          enableLooseMode: false,
          allowSpecialUseDomain: true,
          prefixSecurity: "silent",
          cookies: [],
        },
        rootUrl: "https://campusnet.constructor.university/start",
        issuedAt: Date.now(),
        username: "student",
      },
      "secret-password",
    );
    store.addChat(session.userId, "hello");
    store.updateChosenName(session.userId, "Chosen Name");
    assert.equal(store.chat()[0]?.authorName, "Chosen Name");
    store.updateCampusNet(session.token, session.campusNet, "Updated Legal Name");
    assert.equal(store.chat()[0]?.authorName, "Chosen Name");
    assert.equal(store.profile(session.userId)?.officialName, "Updated Legal Name");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("chat resolves a CampusNet login to the linked name in messages and replies", () => {
  const store = new AppStore(":memory:", "a secure test secret with at least thirty two characters");
  const session = store.createSession("alogin", "ALOGIN", {
    cookieJar: {
      version: "tough-cookie@6.0.0",
      storeType: "MemoryCookieStore",
      rejectPublicSuffixes: true,
      enableLooseMode: true,
      prefixSecurity: "silent",
      cookies: [],
    },
    rootUrl: "https://campusnet.constructor.university/start",
    issuedAt: Date.now(),
    username: "alogin",
  });
  const message = store.addChat(session.userId, "hello");
  assert.equal(message.authorName, "KOPIA member");
  store.createWalletSession(
    { user: { id: "wallet-1", email: "test@example.com", fullName: "Student Name" } },
    session.userId,
  );
  const reply = store.addChat(session.userId, "reply", undefined, message.id);
  assert.equal(reply.authorName, "Student Name");
  assert.equal(reply.replyTo?.authorName, "Student Name");
  assert.equal(store.chat().find((item) => item.id === message.id)?.authorName, "Student Name");
  store.updateChosenName(session.userId, "Chosen Name");
  assert.equal(store.chat().find((item) => item.id === reply.id)?.replyTo?.authorName, "Chosen Name");
});

test("a linked SECANDA wallet is restored for its app user and secrets stay encrypted at rest", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-wallet-link-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    const original = store.createSession(
      "student",
      "Student",
      {
        cookieJar: {
          version: "tough-cookie@6.0.0",
          storeType: "MemoryCookieStore",
          rejectPublicSuffixes: true,
          enableLooseMode: false,
          allowSpecialUseDomain: true,
          prefixSecurity: "silent",
          cookies: [],
        },
        rootUrl: "https://campusnet.constructor.university/start",
        issuedAt: Date.now(),
        username: "student",
      },
      "secret-password",
    );
    const wallet = store.createWalletSession({
      accessToken: "encrypted-at-rest",
      user: { id: "secanda-1", email: "wallet@example.test", fullName: "Student" },
    });
    store.attachWalletSession(wallet.token, original.userId);
    store.updateWalletSession(wallet.token, {
      accessToken: "rotated-token",
      user: { id: "secanda-1", email: "wallet@example.test", fullName: "Student" },
    });
    const restoredWallet = store.walletSessionForAppUser<{
      accessToken: string;
      user: { id: string; email: string; fullName: string };
    }>(original.userId);
    assert.equal(restoredWallet?.secanda.user.id, "secanda-1");
    assert.equal(restoredWallet?.secanda.accessToken, "rotated-token");
    const db = new DatabaseSync(join(directory, "test.sqlite"));
    const persisted = JSON.stringify({
      campus: db
        .prepare("SELECT campusnet_secret,credentials_secret FROM sessions WHERE user_id = ?")
        .get(original.userId),
      wallet: db.prepare("SELECT secanda_secret FROM secanda_links WHERE user_id = ?").get(original.userId),
    });
    assert.equal(persisted.includes("secret-password"), false);
    assert.equal(persisted.includes("encrypted-at-rest"), false);
    assert.equal(persisted.includes("rotated-token"), false);
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a fresh login upgrades older active device sessions for auto re-login", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-credential-upgrade-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    const payload = {
      cookieJar: {
        version: "tough-cookie@6.0.0",
        storeType: "MemoryCookieStore",
        rejectPublicSuffixes: true,
        enableLooseMode: false,
        allowSpecialUseDomain: true,
        prefixSecurity: "silent",
        cookies: [],
      },
      rootUrl: "https://campusnet.constructor.university/start",
      issuedAt: Date.now(),
      username: "student",
    };
    const olderPhone = store.createSession("student", "Student Name", payload);
    assert.equal(store.session(olderPhone.token)?.credentials, undefined);

    store.createSession("student", "Student Name", payload, "newly-confirmed-password");
    assert.deepEqual(store.session(olderPhone.token)?.credentials, {
      username: "student",
      password: "newly-confirmed-password",
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("stores complete audit payloads encrypted while keeping searchable metadata", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-audit-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    store.recordAuditEvent({
      id: "audit-1",
      requestId: "request-1",
      system: "secanda",
      operation: "GET platform.secanda.app/api/v1/Identifiers/expand",
      method: "GET",
      requestUrl: "https://platform.secanda.app/api/v1/Identifiers/expand",
      responseUrl: "https://platform.secanda.app/api/v1/Identifiers/expand",
      status: 200,
      durationMs: 42,
      occurredAt: Date.now(),
      subject: { kind: "secanda", id: "private-user-id" },
      responseHeaders: [["content-type", "application/json"]],
      responseBody: { encoding: "utf8", data: '{"private":"full-response"}', byteLength: 36 },
    });

    const [event] = store.auditEvents();
    assert.equal(event?.responseBody?.data, '{"private":"full-response"}');
    const db = new DatabaseSync(path);
    const row = db.prepare("SELECT subject_hash, payload_secret FROM audit_events").get() as {
      subject_hash: string;
      payload_secret: string;
    };
    assert.equal(row.subject_hash.includes("private-user-id"), false);
    assert.equal(row.payload_secret.includes("full-response"), false);
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("audit retention drops events past the window and keeps recent ones", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-audit-retention-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const now = Date.now();
    const record = (id: string, occurredAt: number) =>
      store.recordAuditEvent({
        id,
        requestId: id,
        system: "campusnet",
        operation: "GET campusnet.constructor.university/scripts/mgrqispi.dll",
        method: "GET",
        requestUrl: "https://campusnet.constructor.university/scripts/mgrqispi.dll",
        status: 200,
        durationMs: 10,
        occurredAt,
        responseBody: { encoding: "utf8", data: "<html></html>", byteLength: 13 },
      });

    record("stale", now - AUDIT_RETENTION_MS - 60_000);
    record("edge", now - AUDIT_RETENTION_MS + 60_000);
    record("fresh", now - 1_000);

    assert.equal(store.pruneAuditEvents(now), 1, "only the event past the window is removed");

    const db = new DatabaseSync(path);
    const remaining = (db.prepare("SELECT id FROM audit_events ORDER BY id").all() as Array<{ id: string }>).map(
      (row) => row.id,
    );
    db.close();
    assert.deepEqual(remaining, ["edge", "fresh"]);
    assert.equal(store.pruneAuditEvents(now), 0, "a second sweep with nothing to do removes nothing");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("audit retention clears a backlog larger than one delete batch", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-audit-batch-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const now = Date.now();
    for (let index = 0; index < 25; index += 1) {
      store.recordAuditEvent({
        id: `stale-${index}`,
        requestId: `stale-${index}`,
        system: "campusnet",
        operation: "GET campusnet.constructor.university/scripts/mgrqispi.dll",
        method: "GET",
        requestUrl: "https://campusnet.constructor.university/scripts/mgrqispi.dll",
        status: 200,
        durationMs: 10,
        occurredAt: now - AUDIT_RETENTION_MS - 60_000,
        responseBody: { encoding: "utf8", data: "<html></html>", byteLength: 13 },
      });
    }

    assert.equal(store.pruneAuditEvents(now, 10), 25, "batched deletes must drain the whole backlog");
    const db = new DatabaseSync(path);
    const { total } = db.prepare("SELECT COUNT(*) AS total FROM audit_events").get() as { total: number };
    db.close();
    assert.equal(total, 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("delegated payments expose no QR payload and require the intended payer", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-payment-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    store.createWalletSession({ user: { id: "requester", email: "requester@example.test", fullName: "Requester" } });
    store.createWalletSession({ user: { id: "payer", email: "payer@example.test", fullName: "Payer" } });
    const request = store.createDelegatedPayment(
      { id: "requester", fullName: "Requester" },
      "payer",
      "sensitive-terminal-token",
    );
    assert.equal(JSON.stringify(request).includes("sensitive-terminal-token"), false);
    assert.throws(() => store.delegatedPaymentForApproval(request.id, "requester"));
    assert.equal(store.delegatedPaymentForApproval(request.id, "payer").qrPayload, "sensitive-terminal-token");
    assert.throws(() => store.delegatedPaymentForApproval(request.id, "payer"), /already processing/u);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a delegated payment interrupted by restart is uncertain, never a clean failure", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-payment-restart-"));
  try {
    const path = join(directory, "test.sqlite");
    const secret = "a secure test secret that is at least thirty two characters long";
    const first = new AppStore(path, secret);
    first.createWalletSession({ user: { id: "requester", email: "requester@example.test", fullName: "Requester" } });
    first.createWalletSession({ user: { id: "payer", email: "payer@example.test", fullName: "Payer" } });
    const request = first.createDelegatedPayment({ id: "requester", fullName: "Requester" }, "payer", "terminal-token");
    first.delegatedPaymentForApproval(request.id, "payer");

    const restarted = new AppStore(path, secret);
    // The payer may already have been charged, so it must not resolve as a
    // clean failure that invites a retry — the same rule balance-share uses follow.
    for (const direction of ["outgoing", "incoming"] as const) {
      const owner = direction === "outgoing" ? "requester" : "payer";
      assert.equal(restarted.delegatedPayments(owner, direction)[0]?.status, "uncertain");
    }

    // It must also not be left claimable again by the payer.
    assert.throws(() => restarted.delegatedPaymentForApproval(request.id, "payer"), /already uncertain/u);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("an uncertain delegated payment is never swept into expired", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-payment-uncertain-expiry-"));
  try {
    const path = join(directory, "test.sqlite");
    const secret = "a secure test secret that is at least thirty two characters long";
    const store = new AppStore(path, secret);
    store.createWalletSession({ user: { id: "requester", email: "requester@example.test", fullName: "Requester" } });
    store.createWalletSession({ user: { id: "payer", email: "payer@example.test", fullName: "Payer" } });
    const request = store.createDelegatedPayment({ id: "requester", fullName: "Requester" }, "payer", "terminal-token");
    store.delegatedPaymentForApproval(request.id, "payer");
    store.finishDelegatedPayment(request.id, "uncertain", undefined, "could not confirm");

    const db = new DatabaseSync(path);
    db.prepare("UPDATE delegated_payment_requests SET expires_at = ? WHERE id = ?").run(
      Date.now() - 60_000,
      request.id,
    );
    db.close();

    // Reading the list runs the expiry sweep; an ambiguous charge must survive it.
    assert.equal(store.delegatedPayments("requester", "outgoing")[0]?.status, "uncertain");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("balance sharing supports once, day, week, and month grants", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-balance-share-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    store.createWalletSession({
      accessToken: "owner-access",
      user: { id: "owner", email: "owner@example.test", fullName: "Owner" },
    });
    store.createWalletSession({
      accessToken: "recipient-access",
      user: { id: "recipient", email: "recipient@example.test", fullName: "Recipient" },
    });

    for (const mode of ["once", "day", "week", "month"] as const) {
      const grant = store.createBalanceShare({ id: "owner", fullName: "Owner" }, "recipient", mode);
      assert.equal(grant.mode, mode);
      assert.equal(grant.status, "active");
      assert.ok(Date.parse(grant.expiresAt) > Date.parse(grant.createdAt));

      const use = store.beginBalanceShareUse(grant.id, "recipient");
      assert.equal(use.grant.usedCount, 1);
      assert.equal(typeof use.ownerSessionHash, "string");
      assert.equal(use.ownerSessionHash.includes("owner-access"), false);
      store.finishBalanceShareUse(use.id, "completed", "payment-id", { outcome: "completed" });

      const updated = store.balanceShares("owner", "outgoing").find((item) => item.id === grant.id);
      assert.equal(updated?.status, mode === "once" ? "consumed" : "active");
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a failed one-transaction shared payment restores the grant and owner can revoke it", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-balance-share-retry-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    store.createWalletSession({ user: { id: "owner", email: "owner@example.test", fullName: "Owner" } });
    store.createWalletSession({ user: { id: "recipient", email: "recipient@example.test", fullName: "Recipient" } });
    const grant = store.createBalanceShare({ id: "owner", fullName: "Owner" }, "recipient", "once");
    assert.throws(() => store.beginBalanceShareUse(grant.id, "stranger"), /not found/u);

    const use = store.beginBalanceShareUse(grant.id, "recipient");
    assert.throws(() => store.beginBalanceShareUse(grant.id, "recipient"), /processing/u);
    store.finishBalanceShareUse(use.id, "failed", undefined, undefined, "terminal expired");
    assert.equal(store.balanceShares("recipient", "incoming")[0]?.status, "active");
    assert.equal(store.balanceShares("recipient", "incoming")[0]?.usedCount, 0);

    store.revokeBalanceShare(grant.id, "owner");
    assert.equal(store.balanceShares("recipient", "incoming")[0]?.status, "revoked");
    assert.throws(() => store.beginBalanceShareUse(grant.id, "recipient"), /revoked/u);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("failed duration-share attempts do not inflate the successful-use count", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-balance-share-duration-failure-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    store.createWalletSession({ user: { id: "owner", email: "owner@example.test", fullName: "Owner" } });
    store.createWalletSession({ user: { id: "recipient", email: "recipient@example.test", fullName: "Recipient" } });
    const grant = store.createBalanceShare({ id: "owner", fullName: "Owner" }, "recipient", "day");
    const use = store.beginBalanceShareUse(grant.id, "recipient");
    store.finishBalanceShareUse(use.id, "failed", undefined, undefined, "invalid terminal QR");
    const restored = store.balanceShares("recipient", "incoming")[0];
    assert.equal(restored?.status, "active");
    assert.equal(restored?.usedCount, 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a server restart keeps an in-flight one-use share fail-closed", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-balance-share-restart-"));
  try {
    const path = join(directory, "test.sqlite");
    const secret = "a secure test secret that is at least thirty two characters long";
    const first = new AppStore(path, secret);
    first.createWalletSession({ user: { id: "owner", email: "owner@example.test", fullName: "Owner" } });
    first.createWalletSession({ user: { id: "recipient", email: "recipient@example.test", fullName: "Recipient" } });
    const grant = first.createBalanceShare({ id: "owner", fullName: "Owner" }, "recipient", "once");
    const use = first.beginBalanceShareUse(grant.id, "recipient");
    first.attachBalanceSharePayment(use.id, "payment-in-flight");

    const restarted = new AppStore(path, secret);
    const recovered = restarted.balanceShares("recipient", "incoming")[0];
    assert.equal(recovered?.status, "uncertain");
    assert.equal(recovered?.usedCount, 1);
    assert.throws(() => restarted.beginBalanceShareUse(grant.id, "recipient"), /uncertain/u);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("persists SECANDA payment status and authoritative detail without storing the QR", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-secanda-payment-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const now = Date.now();
    store.recordSecandaPayment("secanda-user", { paymentId: "payment-42", status: "created", observedAt: now });
    store.recordSecandaPayment("secanda-user", {
      paymentId: "payment-42",
      status: "paid",
      detailError: "http_404",
      observedAt: now + 1,
    });
    store.recordSecandaPayment("secanda-user", {
      paymentId: "payment-42",
      status: "paid",
      detail: { amount: "7.35", currency: "EUR", purpose: "Campus café", receipt: "receipt-42" },
      observedAt: now + 2,
    });
    assert.equal(store.ownsSecandaPayment("secanda-user", "payment-42"), true);
    assert.equal(store.ownsSecandaPayment("another-user", "payment-42"), false);

    const db = new DatabaseSync(path);
    const row = db.prepare("SELECT * FROM secanda_payment_attempts WHERE payment_id = ?").get("payment-42") as Record<
      string,
      unknown
    >;
    assert.equal(row.secanda_user_id, "secanda-user");
    assert.equal(row.status, "paid");
    assert.equal(row.amount, 7.35);
    assert.equal(row.currency, "EUR");
    assert.equal(row.purpose, "Campus café");
    assert.equal(row.receipt, "receipt-42");
    assert.equal(row.detail_error, null);
    assert.equal(JSON.stringify(row).includes("terminal"), false);

    const paymentEvents = store.secandaPaymentEvents();
    assert.equal(paymentEvents.length, 3);
    assert.equal(paymentEvents[0]?.status, "paid");
    assert.deepEqual(paymentEvents[0]?.progress, {
      paymentId: "payment-42",
      status: "paid",
      detail: { amount: "7.35", currency: "EUR", purpose: "Campus café", receipt: "receipt-42" },
      observedAt: now + 2,
    });
    const eventRow = db
      .prepare("SELECT payload_secret FROM secanda_payment_events ORDER BY observed_at DESC LIMIT 1")
      .get() as { payload_secret: string };
    assert.equal(eventRow.payload_secret.includes("Campus café"), false);
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("stores explicitly shared diagnostics encrypted with seven-day expiry", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-diagnostics-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const reportId = store.saveDiagnosticReport(
      { kind: "campusnet", id: "student-private-id" },
      {
        clientReportId: "69f84566-f8dd-4a16-88e5-cedc649384ab",
        kind: "crash",
        reason: "react-render",
        fingerprint: "private stack",
        platform: "ios",
        appVersion: "1.0.0 (35)",
        payload: { message: "screen failed" },
      },
    );
    const duplicateReportId = store.saveDiagnosticReport(
      { kind: "campusnet", id: "student-private-id" },
      {
        clientReportId: "69f84566-f8dd-4a16-88e5-cedc649384ab",
        kind: "crash",
        reason: "react-render",
        platform: "ios",
        payload: { message: "duplicate" },
      },
    );
    const db = new DatabaseSync(path);
    assert.equal(duplicateReportId, reportId);
    const report = db.prepare("SELECT * FROM diagnostic_reports WHERE id = ?").get(reportId) as Record<string, unknown>;
    assert.equal(report.subject_kind, "campusnet");
    assert.equal(String(report.subject_hash).includes("student-private-id"), false);
    assert.equal(String(report.subject_secret).includes("student-private-id"), false);
    assert.equal(String(report.payload_secret).includes("screen failed"), false);
    assert.equal(String(report.fingerprint_hash).includes("private stack"), false);
    assert.ok(Number(report.expires_at) >= Date.now() + 6 * 86_400_000);
    assert.equal(db.prepare("SELECT name FROM sqlite_master WHERE name = 'diagnostic_media'").get(), undefined);
    assert.equal(store.diagnosticReports()[0]?.subjectId, "student-private-id");
    assert.equal(store.diagnosticReports()[0]?.reason, "react-render");
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("diagnostic retention removes expired reports", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-diagnostics-retention-"));
  try {
    const store = new AppStore(
      join(directory, "test.sqlite"),
      "a secure test secret that is at least thirty two characters long",
    );
    const reportId = store.saveDiagnosticReport(
      { kind: "campusnet", id: "student" },
      {
        clientReportId: "441b312d-f035-48e7-82e8-ee63e70185c1",
        kind: "crash",
        reason: "test",
        payload: { message: "boom" },
      },
    );
    assert.equal(
      store.diagnosticReports().some((report) => report.id === reportId),
      true,
    );
    store.pruneDiagnostics(Date.now() + 8 * 86_400_000);
    assert.equal(store.diagnosticReports().length, 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("SECANDA rotation reaches all devices and stale device writes cannot restore old credentials", () => {
  const directory = mkdtempSync(join(tmpdir(), "kopia-wallet-rotation-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const original = {
      accessToken: "old-access",
      refreshToken: "old-refresh",
      expiresAt: Date.now() - 1,
      user: { id: "wallet-user", email: "wallet@example.test", fullName: "Student" },
    };
    const phone = store.createWalletSession(original);
    const emulator = store.createWalletSession(original);
    const other = store.createWalletSession({ ...original, user: { ...original.user, id: "other-user" } });
    const refreshed = {
      ...original,
      accessToken: "new-access",
      refreshToken: "new-refresh",
      expiresAt: Date.now() + 3600000,
    };
    store.updateWalletSession(phone.token, refreshed);
    const db = new DatabaseSync(path);
    const rows = db
      .prepare("SELECT secanda_secret FROM wallet_sessions WHERE secanda_user_id=?")
      .all(original.user.id) as Array<{ secanda_secret: string }>;
    assert.equal(
      new Set(rows.map((row) => row.secanda_secret)).size,
      1,
      "rotation must persist to both rows, not just mask stale reads",
    );
    assert.equal(store.walletSession<typeof original>(emulator.token)?.secanda.refreshToken, "new-refresh");
    store.updateWalletSession(emulator.token, original);
    assert.equal(store.walletSession<typeof original>(phone.token)?.secanda.refreshToken, "new-refresh");
    assert.equal(store.createWalletSession(original).secanda.refreshToken, "new-refresh");
    assert.equal(store.walletSession<typeof original>(other.token)?.secanda.refreshToken, "old-refresh");
    assert.throws(() => store.updateWalletSession(other.token, refreshed), /account cannot change/);
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("background renewal does not extend sessions; only use does", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-background-expiry-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const campus = store.createSession(
      "student",
      "Student",
      {
        cookieJar: {
          version: "tough-cookie@6.0.0",
          storeType: "MemoryCookieStore",
          rejectPublicSuffixes: true,
          enableLooseMode: false,
          prefixSecurity: "silent",
          cookies: [],
        },
        rootUrl: "https://campusnet.constructor.university/start",
        issuedAt: Date.now(),
        username: "student",
      },
      "secret-password",
    );
    const owner = { id: "secanda-1", email: "wallet@example.test", fullName: "Student" };
    const wallet = store.createWalletSession({ user: owner }, campus.userId);
    const db = new DatabaseSync(path);
    // Both sessions were last used long ago and expire within the hour.
    const soon = Date.now() + 60 * 60_000;
    db.prepare("UPDATE sessions SET expires_at = ?").run(soon);
    db.prepare("UPDATE wallet_sessions SET expires_at = ?").run(soon);
    const campusHash = (db.prepare("SELECT token_hash FROM sessions").get() as { token_hash: string }).token_hash;
    const expiries = () => ({
      campus: (db.prepare("SELECT expires_at FROM sessions").get() as { expires_at: number }).expires_at,
      wallet: (db.prepare("SELECT expires_at FROM wallet_sessions").get() as { expires_at: number }).expires_at,
    });

    store.updateCampusNetByHash(campusHash, campus.campusNet);
    store.updateWalletSessionByHash(wallet.tokenHash, { user: owner, accessToken: "renewed" }, { extendExpiry: false });
    assert.deepEqual(expiries(), { campus: soon, wallet: soon });

    store.updateWalletSessionByHash(wallet.tokenHash, { user: owner, accessToken: "used" });
    store.updateCampusNet(campus.token, campus.campusNet);
    const used = expiries();
    assert.ok(used.campus > Date.now() + 179 * 24 * 60 * 60_000);
    assert.ok(used.wallet > Date.now() + 179 * 24 * 60 * 60_000);
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("unlinking removes every wallet session and the saved link but keeps the directory entry", () => {
  const store = new AppStore(":memory:", "a secure test secret with at least thirty two characters");
  const campus = store.createSession("student", "Student", {
    cookieJar: {
      version: "tough-cookie@6.0.0",
      storeType: "MemoryCookieStore",
      rejectPublicSuffixes: true,
      enableLooseMode: true,
      prefixSecurity: "silent",
      cookies: [],
    },
    rootUrl: "https://campusnet.constructor.university/start",
    issuedAt: Date.now(),
    username: "student",
  });
  const person = { id: "secanda-1", email: "wallet@example.test", fullName: "Student" };
  const other = { id: "secanda-2", email: "other@example.test", fullName: "Other" };
  const phone = store.createWalletSession({ user: person }, campus.userId);
  const laptop = store.createWalletSession({ user: person }, campus.userId);
  const otherWallet = store.createWalletSession({ user: other });

  store.unlinkWallet(person.id);

  assert.equal(store.walletSession(phone.token), null);
  assert.equal(store.walletSession(laptop.token), null);
  assert.equal(store.walletSessionForAppUser(campus.userId), null);
  assert.notEqual(store.walletSession(otherWallet.token), null);
  assert.deepEqual(
    store.walletFriends(other.id).map((friend) => [friend.id, friend.connected]),
    [[person.id, false]],
  );
});

test("a wallet link whose sessions have all expired is pruned with its credentials", () => {
  const directory = mkdtempSync(join(tmpdir(), "campusplus-wallet-prune-"));
  try {
    const path = join(directory, "test.sqlite");
    const store = new AppStore(path, "a secure test secret that is at least thirty two characters long");
    const campus = store.createSession("student", "Student", {
      cookieJar: {
        version: "tough-cookie@6.0.0",
        storeType: "MemoryCookieStore",
        rejectPublicSuffixes: true,
        enableLooseMode: true,
        prefixSecurity: "silent",
        cookies: [],
      },
      rootUrl: "https://campusnet.constructor.university/start",
      issuedAt: Date.now(),
      username: "student",
    });
    const kept = store.createSession("kept", "Kept", {
      cookieJar: {
        version: "tough-cookie@6.0.0",
        storeType: "MemoryCookieStore",
        rejectPublicSuffixes: true,
        enableLooseMode: true,
        prefixSecurity: "silent",
        cookies: [],
      },
      rootUrl: "https://campusnet.constructor.university/start",
      issuedAt: Date.now(),
      username: "kept",
    });
    store.createWalletSession({ user: { id: "stale", email: "stale@example.test", fullName: "Stale" } }, campus.userId);
    store.createWalletSession({ user: { id: "live", email: "live@example.test", fullName: "Live" } }, kept.userId);
    const db = new DatabaseSync(path);
    db.prepare("UPDATE wallet_sessions SET expires_at = ? WHERE secanda_user_id = 'stale'").run(Date.now() - 1);

    store.pruneExpiredWalletLinks();

    assert.deepEqual(
      db
        .prepare("SELECT secanda_user_id AS id FROM secanda_links ORDER BY id")
        .all()
        .map((row) => row.id),
      ["live"],
    );
    assert.deepEqual(
      db
        .prepare("SELECT secanda_user_id AS id FROM wallet_sessions ORDER BY id")
        .all()
        .map((row) => row.id),
      ["live"],
    );
    assert.equal(store.walletSessionForAppUser(campus.userId), null);
    assert.equal(store.walletSessionForAppUser(kept.userId)?.secanda.user.id, "live");
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
