import { createHash, randomBytes, randomUUID } from "node:crypto";
import { startBackgroundJobs, campusSessionKey } from "./background-jobs.js";
import { academicCalendar } from "./academic-calendar.js";
import { ApnsSender } from "./push-service.js";
import { serve, type HttpBindings } from "@hono/node-server";
import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import { z } from "zod";
import {
  captureResponse,
  configureAuditRecorder,
  disableAuditPersistence,
  newAuditContext,
  setAuditSubject,
  withAuditContext,
} from "./audit.js";
import { executeBalanceSharePayment } from "./balance-share-payment.js";
import { CampusNetClient } from "./campusnet-client.js";
import { resumeOrReloginCampusNet } from "./campusnet-session.js";
import {
  CampusNetError,
  InvalidCredentialsError,
  LoginThrottledError,
  SecandaAuthorizationExpiredError,
  SessionExpiredError,
} from "./errors.js";
import { LoginAttemptGuard } from "./login-attempt-guard.js";
import { normalizeIp, requestSource, RequestBudget, RequestRateError } from "./request-budget.js";
import { PrivateTokenCodec } from "./private-token-codec.js";
import { sessionSecrets } from "./secrets.js";
import { ReadCache, cacheKey } from "./read-cache.js";
import type { SessionPayload } from "./session-payload.js";
import { KeyedSerialQueue } from "./keyed-serial-queue.js";
import { AppStore, type StoredSession } from "./app-store.js";
import { ConfessionTokens } from "./confession-tokens.js";
import { MoodleClient } from "./moodle-client.js";
import { beginTeamsAuthorization, completeTeamsAuthorization, teamsConfigured, teamsHomework } from "./teams-client.js";
import { campusEvents } from "./events.js";
import { transitBoard } from "./transit.js";
import { diningMenu } from "./dining.js";
import {
  exchangeSecandaCode,
  secandaCardLayout,
  validateSecandaCard,
  exportSecandaLedger,
  payWithSecanda,
  recoverSecandaPayment,
  refreshSecanda,
  revokeSecanda,
  secandaTransactionReceipt,
  secandaWallet,
  updateSecandaProfileName,
  type SecandaTokens,
} from "./secanda-service.js";

const loginSchema = z.object({
  username: z.string().trim().min(1).max(128),
  password: z.string().min(1).max(512),
  privateMode: z.boolean().default(false),
});
const isoDate = z.string().refine((value) => !Number.isNaN(Date.parse(value)), "Invalid ISO date.");
const dateRangeSchema = z
  .object({ from: isoDate.optional(), to: isoDate.optional() })
  .refine(
    (range) =>
      !range.from ||
      !range.to ||
      (Date.parse(range.from) <= Date.parse(range.to) &&
        Date.parse(range.to) - Date.parse(range.from) <= 31 * 86_400_000),
    "Request a date range of at most 31 days.",
  );
const homeworkDateRangeSchema = z
  .object({ from: isoDate.optional(), to: isoDate.optional() })
  .refine(
    (range) =>
      !range.from ||
      !range.to ||
      (Date.parse(range.from) <= Date.parse(range.to) &&
        Date.parse(range.to) - Date.parse(range.from) <= 1_900 * 86_400_000),
    "Request a homework range of at most 60 months.",
  );
const socialPostSchema = z.object({
  body: z.string().trim().min(1).max(1_000),
  requestId: z.string().uuid().optional(),
});
const chatPostSchema = socialPostSchema.extend({ replyToId: z.string().min(1).max(128).optional() });
const eventPostSchema = z.object({
  title: z.string().trim().min(2).max(160),
  category: z.string().trim().max(80).optional(),
  startsAt: isoDate,
  location: z.string().trim().max(160).optional(),
  url: z
    .url({ protocol: /^https?$/u })
    .max(1_000)
    .optional(),
});
const secandaLinkSchema = z.object({
  code: z.string().min(1).max(8_192),
  codeVerifier: z.string().min(32).max(256),
  redirectUri: z.literal("constructors://"),
  email: z.email().max(320),
  appSessionToken: z.string().min(32).max(256).optional(),
  privateMode: z.boolean().default(false),
});
const PRIVATE_MODE_ENABLED = false;
const profileSchema = z.object({ chosenName: z.string().trim().max(100) });
const secandaProfileNameSchema = z.object({
  firstName: z.string().trim().min(1).max(100),
  lastName: z.string().trim().min(1).max(100),
});
const secandaPaySchema = z.object({ qrPayload: z.string().min(1).max(8_192) });
const ledgerExportSchema = z.object({
  fileType: z.enum(["Csv", "Pdf"]).default("Pdf"),
  from: isoDate.optional(),
  to: isoDate.optional(),
  languageCode: z.string().trim().toLowerCase().length(2).optional(),
});
const secandaTransactionIdSchema = z.string().regex(/^\d{1,19}$/, "Invalid SECANDA transaction ID.");
const secandaAccountPathSchema = z
  .string()
  .regex(/^\d{1,19}-\d{1,19}-\d{1,19}-\d{1,19}$/, "Invalid SECANDA account reference.");
const delegatedPaymentSchema = z.object({
  payerId: z.string().min(1).max(512),
  qrPayload: z.string().min(1).max(8_192),
});
const balanceShareSchema = z.object({
  recipientId: z.string().min(1).max(512),
  mode: z.enum(["once", "day", "week", "month"]),
});
const requestIdSchema = z.string().uuid();
const diagnosticLogSchema = z.object({
  clientReportId: z.string().uuid(),
  kind: z.enum(["shake", "automatic", "crash"]),
  reason: z.string().trim().min(1).max(128),
  fingerprint: z.string().trim().max(1_000).optional(),
  platform: z.enum(["ios", "android", "web"]),
  appVersion: z.string().trim().max(64),
  occurredAt: z.number().int().positive(),
  entries: z
    .array(
      z.object({
        at: z.number().int().positive(),
        level: z.enum(["info", "warn", "error"]),
        category: z.string().trim().min(1).max(64),
        message: z.string().trim().min(1).max(2_000),
        meta: z.record(z.string(), z.unknown()).optional(),
      }),
    )
    .max(200),
  installationId: z.string().uuid(),
  sessionId: z.string().uuid(),
  device: z.record(z.string(), z.unknown()).optional(),
});
const teamsAuthorizationCompleteSchema = z.object({
  code: z.string().min(1).max(16_384),
  state: z.string().min(20).max(16_384),
});

const port = Number(process.env.PORT ?? "8787");
const allowedOrigins = (
  process.env.ALLOWED_ORIGINS ??
  "http://localhost:8081,http://127.0.0.1:8081,http://localhost:8082,http://127.0.0.1:8082,http://localhost:8083,http://127.0.0.1:8083,http://localhost:19006,http://127.0.0.1:19006"
)
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);
const { current: sessionSecret, previous: previousSessionSecrets } = sessionSecrets();

const databasePath = process.env.CAMPUSPLUS_DATABASE_PATH ?? "./data/campusplus.sqlite";
export const store = new AppStore(databasePath, sessionSecret, previousSessionSecrets);
const confessionTokens = new ConfessionTokens(store, "confessions.kopia");
store.pruneExpiredCampusSessions();
store.pruneExpiredWalletLinks();
store.pruneDiagnostics();
const retainedAuditEvents = store.pruneAuditEvents();
if (retainedAuditEvents > 0) console.info(`Audit retention removed ${retainedAuditEvents} expired events at startup.`);
const diagnosticRetentionTimer = setInterval(
  () => {
    store.pruneDiagnostics();
    try {
      store.pruneAuditEvents();
      store.pruneExpiredCampusSessions();
      store.pruneExpiredWalletLinks();
    } catch (error) {
      console.error("Audit retention cleanup failed.", error);
    }
  },
  6 * 60 * 60_000,
);
diagnosticRetentionTimer.unref();
configureAuditRecorder((event) => store.recordAuditEvent(event), {
  capturePayloads: process.env.KOPIA_AUDIT_CAPTURE_PAYLOADS === "true",
});
const pushSender = new ApnsSender();
const privateTokens = new PrivateTokenCodec(sessionSecret, previousSessionSecrets);
const loginAttemptGuard = new LoginAttemptGuard();
const requestBudget = new RequestBudget();
const trustedProxies = new Set(
  (process.env.TRUSTED_PROXY_IPS ?? "")
    .split(",")
    .map(normalizeIp)
    .filter((ip) => ip != null),
);
/**
 * Collapses repeated academic reads from polling clients. The window is short
 * enough that a manual pull-to-refresh still feels live, but long enough to
 * absorb a fixed-interval poll and any duplicate concurrent screens.
 */
const academicReads = new ReadCache(Number(process.env.CAMPUSPLUS_ACADEMIC_CACHE_MS ?? 60_000));
const learningOperations = new KeyedSerialQueue();
type SocialSession = { token: string; actorId: string; socialOnly: true };
type ActiveSession =
  (StoredSession & { userId: string; privateMode?: false }) | (StoredSession & { privateMode: true }) | SocialSession;
type AppEnv = {
  Bindings: HttpBindings;
  Variables: { client: CampusNetClient; session: ActiveSession; auditCaptured?: boolean };
};
export const app = new Hono<AppEnv>();

function limitSource(context: Context<AppEnv>, operation: string, limit: number, sharedLimit: number): void {
  const source = requestSource(
    context.env?.incoming?.socket.remoteAddress,
    context.req.header("X-Forwarded-For"),
    trustedProxies,
  );
  requestBudget.consume(`${operation}:${source.key}`, source.shared ? sharedLimit : limit);
}

app.use("*", async (context, next) =>
  withAuditContext(newAuditContext(), async () => {
    const startedAt = Date.now();
    await next();
    if (!context.get("auditCaptured")) {
      await captureResponse(
        "campusplus",
        `${context.req.method} ${new URL(context.req.url).pathname}`,
        context.req.method,
        context.req.url,
        context.res,
        startedAt,
      );
    }
  }),
);
// Exclude both token issuance and publication from the application's audit records.
app.use("/v1/*", async (context, next) => {
  if (context.req.path === "/v1/confessions" || context.req.path.startsWith("/v1/confessions/"))
    disableAuditPersistence();
  await next();
});
app.use(secureHeaders());
app.use("*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});
const corsMiddleware = cors({
  origin: (origin) => (allowedOrigins.includes(origin) ? origin : null),
  allowHeaders: ["Authorization", "Content-Type"],
  allowMethods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  exposeHeaders: ["Content-Type", "Retry-After"],
  maxAge: 600,
  credentials: false,
});
// The web client probes /health before every login attempt (see campusNetApi.login), so it
// needs the same CORS treatment as /v1/*; without it the browser blocks that
// cross-origin GET and login fails before it ever reaches the CampusNet credential check.
app.use("/v1/*", corsMiddleware);
app.use("/health", corsMiddleware);

// Keep the Teams implementation available for later, while the current release
// serves homework exclusively from Moodle.
app.use("/v1/*", async (context, next) => {
  if (
    process.env.TEAMS_HOMEWORK_ENABLED !== "true" &&
    /^\/v1\/(?:integrations\/teams(?:\/|$)|homework\/teams$)/u.test(context.req.path)
  ) {
    return context.json({ error: { code: "NOT_FOUND", message: "Not found." } }, 404);
  }
  await next();
});

app.get("/health", (context) =>
  context.json({ ok: true, service: "campusnet-adapter", time: new Date().toISOString() }),
);

const loginBodyLimit = bodyLimit({
  maxSize: 4 * 1024,
  onError: (context) =>
    context.json({ error: { code: "PAYLOAD_TOO_LARGE", message: "Login request is too large." } }, 413),
});
const apiBodyLimit = bodyLimit({
  maxSize: 256 * 1024,
  onError: (context) =>
    context.json({ error: { code: "PAYLOAD_TOO_LARGE", message: "Request body is too large." } }, 413),
});
app.use("/v1/*", (context, next) =>
  (context.req.path === "/v1/auth/login" ? loginBodyLimit : apiBodyLimit)(context, next),
);

app.post("/v1/auth/login", async (context) => {
  limitSource(context, "login", 30, 600);
  let input: unknown;
  try {
    input = await context.req.json();
  } catch {
    return context.json({ error: { code: "INVALID_REQUEST", message: "Invalid JSON request." } }, 400);
  }
  const credentials = loginSchema.parse(input);
  const privateMode = PRIVATE_MODE_ENABLED && credentials.privateMode;
  if (privateMode) disableAuditPersistence();
  loginAttemptGuard.begin(credentials.username);
  try {
    const client = await CampusNetClient.login(credentials.username, credentials.password);
    loginAttemptGuard.clear(credentials.username);
    const user = client.user();
    setAuditSubject({ kind: "campusnet", id: credentials.username });
    const session = privateMode
      ? {
          token: privateTokens.encode("campusnet", client.sessionPayload()),
          username: credentials.username,
          displayName: user.displayName,
          campusNet: client.sessionPayload(),
          privateMode: true as const,
        }
      : store.createSession(credentials.username, user.displayName, client.sessionPayload(), credentials.password);
    return context.json({
      data: {
        user: {
          ...user,
          userId: "userId" in session ? session.userId : undefined,
          username: session.username,
          accountMode: privateMode ? "private" : "standard",
        },
      },
      sessionToken: session.token,
    });
  } catch (error) {
    if (error instanceof InvalidCredentialsError) {
      loginAttemptGuard.recordFailure(credentials.username);
    } else {
      loginAttemptGuard.finish(credentials.username);
    }
    throw error;
  }
});

app.get("/v1/events", async (context) =>
  context.json({
    data: [...(await campusEvents()), ...store.communityEvents()]
      .map((event) => ({ ...event, url: event.url && /^https?:\/\//iu.test(event.url) ? event.url : undefined }))
      .sort((a, b) => Date.parse(a.startsAt) - Date.parse(b.startsAt)),
  }),
);
app.get("/v1/academic-calendar", async (context) => context.json({ data: await academicCalendar() }));
app.get("/v1/transit", async (context) => {
  const mode = z.enum(["all", "buses", "rs1"]).default("all").parse(context.req.query("mode"));
  return context.json({ data: await transitBoard(mode) });
});
app.get("/v1/dining", async (context) => context.json({ data: await diningMenu(store) }));

app.post("/v1/diagnostics/logs", async (context) => {
  const subject = requireDiagnosticSubject(context);
  setAuditSubject(subject);
  const input = diagnosticLogSchema.parse(await context.req.json());
  const id = store.saveDiagnosticReport(subject, {
    clientReportId: input.clientReportId,
    kind: input.kind,
    reason: input.reason,
    fingerprint: input.fingerprint,
    platform: input.platform,
    appVersion: input.appVersion,
    payload: input,
  });
  return context.json({ data: { id, retainedDays: 7 } }, 201);
});

app.post("/v1/secanda/link", async (context) => {
  const input = secandaLinkSchema.parse(await context.req.json());
  const privateMode = PRIVATE_MODE_ENABLED && input.privateMode;
  if (privateMode) disableAuditPersistence();
  const tokens = await exchangeSecandaCode(input.code, input.codeVerifier, input.redirectUri, input.email);
  setAuditSubject({ kind: "secanda", id: tokens.user.id });
  const appSession = !privateMode && input.appSessionToken ? store.session(input.appSessionToken) : null;
  if (!privateMode && input.appSessionToken && !appSession)
    throw new SessionExpiredError("KOPIA account session expired. Sign in again before linking SECANDA.");
  const walletSession = privateMode
    ? { token: privateTokens.encode("secanda", tokens), tokenHash: "", secanda: tokens, privateMode: true as const }
    : store.createWalletSession(tokens, appSession?.userId);
  return context.json({ data: { user: tokens.user }, sessionToken: walletSession.token }, 201);
});

app.post("/v1/secanda/attach", async (context) => {
  const wallet = requireWalletSession(context);
  const input = z.object({ appSessionToken: z.string().min(32).max(256) }).parse(await context.req.json());
  const appSession = store.session(input.appSessionToken);
  if (!appSession) throw new SessionExpiredError("KOPIA account session expired.");
  store.attachWalletSession<SecandaTokens>(wallet.token, appSession.userId);
  return context.json({ data: { attached: true }, sessionToken: wallet.token });
});

app.post("/v1/secanda/profile/name", async (context) => {
  const input = secandaProfileNameSchema.parse(await context.req.json());
  const walletSession = await requireFreshWalletSession(context);
  const result = await updateSecandaProfileName(walletSession.secanda, input.firstName, input.lastName);
  store.updateWalletSession(walletSession.token, result.tokens);
  return context.json({
    data: { profile: result.profile, wallet: result.wallet },
    sessionToken: walletSession.token,
    user: result.tokens.user,
  });
});

app.get("/v1/secanda/cards/:cardId/validation", async (context) => {
  const cardId = z
    .string()
    .regex(/^\d+-\d+-\d+-\d+$/u)
    .parse(context.req.param("cardId"));
  const session = await requireFreshWalletSession(context),
    result = await validateSecandaCard(session.secanda, cardId).catch((error: unknown) => {
      if (error instanceof Error && "status" in error && error.status === 404)
        throw new CampusNetError("Campus card is not linked to this account.", 404, "CARD_NOT_FOUND");
      throw error;
    });
  store.updateWalletSession(session.token, result.tokens);
  return context.json({ data: result.validation, sessionToken: session.token });
});
app.get("/v1/secanda/cards/:cardId/layout", async (context) => {
  const cardId = z
    .string()
    .regex(/^\d+-\d+-\d+-\d+$/u)
    .parse(context.req.param("cardId"));
  const session = await requireFreshWalletSession(context);
  const result = await secandaCardLayout(session.secanda, cardId).catch((error: unknown) => {
    if (error instanceof Error && "status" in error && error.status === 404)
      throw new CampusNetError("Campus card is not linked to this account.", 404, "CARD_NOT_FOUND");
    throw error;
  });
  store.updateWalletSession(session.token, result.tokens);
  return context.json({ data: result.layout, sessionToken: session.token });
});
app.get("/v1/secanda/wallet", async (context) => {
  const walletSession = await requireFreshWalletSession(context);
  const result = await secandaWallet(walletSession.secanda);
  store.updateWalletSession(walletSession.token, result.tokens);
  return context.json({ data: result.wallet, sessionToken: walletSession.token, user: result.tokens.user });
});

app.post("/v1/secanda/pay", async (context) => {
  const walletSession = await requireFreshWalletSession(context);
  const input = secandaPaySchema.parse(await context.req.json());
  const result = await payWithSecanda(
    walletSession.secanda,
    input.qrPayload,
    walletSession.privateMode
      ? undefined
      : (progress) => store.recordSecandaPayment(walletSession.secanda.user.id, progress, input.qrPayload),
    context.req.raw.signal,
  );
  store.updateWalletSession(walletSession.token, result.tokens);
  return context.json({ data: result.receipt, sessionToken: walletSession.token });
});

app.get("/v1/secanda/transactions/export", async (context) => {
  const walletSession = await requireFreshWalletSession(context);
  const query = ledgerExportSchema.parse({
    fileType: context.req.query("fileType") ?? undefined,
    from: context.req.query("from") ?? undefined,
    to: context.req.query("to") ?? undefined,
    languageCode: context.req.query("languageCode") ?? undefined,
  });
  const result = await exportSecandaLedger(walletSession.secanda, query);
  store.updateWalletSession(walletSession.token, result.tokens);
  context.header("Content-Type", result.export.contentType);
  context.header("Content-Disposition", `attachment; filename="${result.export.fileName}"`);
  return context.body(new Uint8Array(result.export.body));
});

app.get("/v1/secanda/transactions/:id/receipt", async (context) => {
  const walletSession = await requireFreshWalletSession(context);
  const transactionId = secandaTransactionIdSchema.parse(context.req.param("id"));
  const accountPath = secandaAccountPathSchema.parse(context.req.query("account"));
  const parts = accountPath.split("-").map(Number);
  if (parts.length !== 4 || parts.some((value) => !Number.isFinite(value))) {
    return context.json({ error: { code: "INVALID_REQUEST", message: "Invalid SECANDA account reference." } }, 400);
  }
  const [identifierId, affiliationId, personId, accountId] = parts as [number, number, number, number];
  const result = await secandaTransactionReceipt(
    walletSession.secanda,
    { identifierId, affiliationId, personId, accountId },
    transactionId,
  );
  store.updateWalletSession(walletSession.token, result.tokens);
  context.header("Content-Type", result.receipt.contentType);
  context.header("Content-Disposition", `attachment; filename="${result.receipt.fileName}"`);
  return context.body(new Uint8Array(result.receipt.body));
});

app.get("/v1/secanda/payments/:id/detail", async (context) => {
  const walletSession = await requireFreshWalletSession(context);
  if (walletSession.privateMode) throw privateFeature("Server-side payment recovery");
  const paymentId = requestIdSchema.parse(context.req.param("id"));
  if (!store.ownsSecandaPayment(walletSession.secanda.user.id, paymentId)) {
    return context.json({ error: { code: "PAYMENT_NOT_FOUND", message: "SECANDA payment was not found." } }, 404);
  }
  const result = await recoverSecandaPayment(walletSession.secanda, paymentId, (progress) => {
    store.recordSecandaPayment(walletSession.secanda.user.id, progress);
  });
  store.updateWalletSession(walletSession.token, result.tokens);
  return context.json({ data: result.receipt, sessionToken: walletSession.token });
});

app.delete("/v1/secanda/session", async (context) => {
  const walletSession = await requireFreshWalletSession(context);
  store.unlinkWallet(walletSession.secanda.user.id);
  await revokeSecanda(walletSession.secanda);
  return context.body(null, 204);
});

app.get("/v1/secanda/friends", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  return context.json({ data: store.walletFriends(walletSession.secanda.user.id), sessionToken: walletSession.token });
});

app.post("/v1/secanda/payment-requests", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  const input = delegatedPaymentSchema.parse(await context.req.json());
  const request = store.createDelegatedPayment(walletSession.secanda.user, input.payerId, input.qrPayload);
  return context.json({ data: request, sessionToken: walletSession.token }, 201);
});

app.get("/v1/secanda/payment-requests/incoming", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  return context.json({
    data: store.delegatedPayments(walletSession.secanda.user.id, "incoming"),
    sessionToken: walletSession.token,
  });
});

app.get("/v1/secanda/payment-requests/outgoing", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  return context.json({
    data: store.delegatedPayments(walletSession.secanda.user.id, "outgoing"),
    sessionToken: walletSession.token,
  });
});

app.post("/v1/secanda/payment-requests/:id/approve", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  const id = requestIdSchema.parse(context.req.param("id"));
  const approval = store.delegatedPaymentForApproval(id, walletSession.secanda.user.id);
  let checkedIn = false;
  let lastStatus: string | undefined;
  try {
    const result = await payWithSecanda(
      walletSession.secanda,
      approval.qrPayload,
      (progress) => {
        checkedIn = true;
        lastStatus = progress.status;
        store.recordSecandaPayment(walletSession.secanda.user.id, progress);
      },
      context.req.raw.signal,
    );
    store.updateWalletSession(walletSession.token, result.tokens);
    store.finishDelegatedPayment(id, result.receipt.outcome, result.receipt);
    return context.json({ data: result.receipt, sessionToken: walletSession.token });
  } catch (error) {
    // Once SECANDA has issued a payment ID the operation may already have
    // charged the payer. Only a status SECANDA itself reported as final may be
    // recorded as a clean failure; anything else stays `uncertain` so neither
    // side is invited to retry a purchase that may have gone through. This
    // mirrors executeBalanceSharePayment.
    const terminalFailure = lastStatus === "rejected" || lastStatus === "expired" || lastStatus === "aborted";
    const outcome = checkedIn && !terminalFailure ? "uncertain" : "failed";
    store.finishDelegatedPayment(id, outcome, undefined, error instanceof Error ? error.message : "Payment failed.");
    if (outcome === "uncertain" && !(error instanceof CampusNetError)) {
      throw new CampusNetError(
        "SECANDA accepted the terminal operation, but KOPIA could not confirm the result. Do not retry this payment; check your SECANDA activity first.",
        409,
        "DELEGATED_PAYMENT_RESULT_UNKNOWN",
      );
    }
    throw error;
  }
});

app.post("/v1/secanda/payment-requests/:id/reject", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  const id = requestIdSchema.parse(context.req.param("id"));
  store.rejectDelegatedPayment(id, walletSession.secanda.user.id);
  return context.body(null, 204);
});

app.post("/v1/secanda/balance-shares", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  const input = balanceShareSchema.parse(await context.req.json());
  const grant = store.createBalanceShare(walletSession.secanda.user, input.recipientId, input.mode);
  return context.json({ data: grant, sessionToken: walletSession.token }, 201);
});

app.get("/v1/secanda/balance-shares/incoming", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  return context.json({
    data: store.balanceShares(walletSession.secanda.user.id, "incoming"),
    sessionToken: walletSession.token,
  });
});

app.get("/v1/secanda/balance-shares/outgoing", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  return context.json({
    data: store.balanceShares(walletSession.secanda.user.id, "outgoing"),
    sessionToken: walletSession.token,
  });
});

app.delete("/v1/secanda/balance-shares/:id", async (context) => {
  const walletSession = await requireFreshCloudWalletSession(context);
  const id = requestIdSchema.parse(context.req.param("id"));
  store.revokeBalanceShare(id, walletSession.secanda.user.id);
  return context.body(null, 204);
});

app.post("/v1/secanda/balance-shares/:id/pay", async (context) => {
  const recipientSession = await requireFreshCloudWalletSession(context);
  const id = requestIdSchema.parse(context.req.param("id"));
  const input = secandaPaySchema.parse(await context.req.json());
  const receipt = await executeBalanceSharePayment(
    store,
    id,
    recipientSession.secanda.user.id,
    input.qrPayload,
    freshWalletSessionForUser,
    undefined,
    context.req.raw.signal,
  );
  return context.json({ data: receipt, sessionToken: recipientSession.token });
});

app.get("/v1/confessions/publication", async (context) => {
  limitSource(context, "confession-config", 60, 1_200);
  return context.json({ data: await confessionTokens.config() });
});

app.post("/v1/confessions/publish", async (context) => {
  if (context.req.header("Authorization") || context.req.header("Cookie")) {
    return context.json(
      {
        error: {
          code: "CONFESSION_CREDENTIALS_NOT_ALLOWED",
          message: "Publish using only a single-use token.",
        },
      },
      400,
    );
  }
  limitSource(context, "confession-publish", 30, 600);
  const input = z
    .strictObject({
      token: z.string().max(512),
      body: socialPostSchema.shape.body,
    })
    .safeParse(await context.req.json().catch(() => undefined));
  if (!input.success) {
    return context.json({ error: { code: "INVALID_REQUEST", message: "Invalid publication request." } }, 400);
  }
  return context.json({ data: await confessionTokens.redeem(input.data.token, input.data.body) }, 201);
});

app.post("/v1/confessions", confessionsReadOnly);
app.post("/v1/confessions/:id/vote", confessionsReadOnly);

function confessionsReadOnly(context: Context<AppEnv>) {
  return context.json(
    {
      error: { code: "CONFESSIONS_READ_ONLY", message: "This version of Confessions is read-only." },
    },
    403,
  );
}

app.post("/v1/confessions/session", (context) => {
  limitSource(context, "confession-session", 30, 600);
  const actorId = `anonymous:${randomUUID()}`;
  return context.json({ data: { token: privateTokens.encode("social", { actorId }) } }, 201);
});

app.use("/v1/*", async (context, next) => {
  const authorization = context.req.header("Authorization") ?? "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (token.startsWith("kp1.social.")) {
    try {
      const payload = privateTokens.decode<{ actorId?: unknown }>(token, "social");
      if (typeof payload.actorId !== "string" || !/^anonymous:[0-9a-f-]{36}$/iu.test(payload.actorId))
        throw new Error("Invalid anonymous session.");
      const confessionsRoute =
        context.req.path === "/v1/confessions" || context.req.path.startsWith("/v1/confessions/");
      if (!confessionsRoute) throw new SessionExpiredError("This anonymous session is only valid for Confessions.");
      disableAuditPersistence();
      context.set("session", { token, actorId: payload.actorId, socialOnly: true });
      await next();
      return;
    } catch (error) {
      if (error instanceof SessionExpiredError) throw error;
      throw new SessionExpiredError("Confessions session expired. Reopen Confessions to continue.");
    }
  }
  if (PRIVATE_MODE_ENABLED && token.startsWith("kp1.campusnet.")) disableAuditPersistence();
  if (!token) throw new SessionExpiredError("Missing CampusNet session.");
  let session: ActiveSession | null = store.session(token);
  if (PRIVATE_MODE_ENABLED && !session && token.startsWith("kp1.campusnet."))
    try {
      const payload = privateTokens.decode<SessionPayload>(token, "campusnet");
      session = {
        token,
        username: payload.username ?? "private",
        displayName: payload.username ?? "Private user",
        campusNet: payload,
        privateMode: true,
      };
    } catch {
      /* handled below */
    }
  if (!session) throw new SessionExpiredError("KOPIA session expired.");
  setAuditSubject({ kind: "campusnet", id: session.username });
  if (
    context.req.path.startsWith("/v1/chat/") ||
    context.req.path.startsWith("/v1/confessions") ||
    context.req.path === "/v1/events" ||
    context.req.path === "/v1/auth/logout" ||
    context.req.path.startsWith("/v1/notifications") ||
    context.req.path.startsWith("/v1/profile") ||
    context.req.path.startsWith("/v1/account/") ||
    context.req.path.startsWith("/v1/homework/") ||
    context.req.path.startsWith("/v1/integrations/")
  ) {
    if (session.privateMode && context.req.path.startsWith("/v1/chat/")) throw privateFeature("Chat");
    if (
      session.privateMode &&
      (context.req.path.startsWith("/v1/notifications") ||
        context.req.path.startsWith("/v1/profile") ||
        context.req.path.startsWith("/v1/account/"))
    )
      throw privateFeature("This feature");
    context.set("session", session);
    await next();
    return;
  }
  await withCampusNetOperation(session.token, async () => {
    const latest = session.privateMode ? session : store.session(session.token);
    if (!latest) throw new SessionExpiredError("CampusPlus session expired.");
    let client: CampusNetClient;
    try {
      client = session.privateMode
        ? await CampusNetClient.resume(latest.campusNet)
        : await resumeOrReloginCampusNet(latest, store);
    } catch (error) {
      if (error instanceof CampusNetError) throw error;
      throw new SessionExpiredError();
    }
    context.set("client", client);
    context.set("session", latest);
    await next();
  });
});

app.post("/v1/auth/logout", async (context) => {
  const session = context.get("session");
  if (!isSocialSession(session) && !session.privateMode) store.deleteSession(session.token);
  return context.body(null, 204);
});

app.get("/v1/notifications/status", (context) => {
  const session = requireCloudSession(context.get("session")),
    monitor = store.examMonitor(session.userId);
  return context.json({
    data: { pushConfigured: pushSender.ready, intervalMinutes: 30, checkedAt: monitor.checkedAt, error: monitor.error },
  });
});
app.post("/v1/notifications/device", async (context) => {
  const input = z
    .object({ token: z.string().regex(/^[a-fA-F0-9]{64,200}$/), environment: z.enum(["development", "production"]) })
    .parse(await context.req.json());
  const session = requireCloudSession(context.get("session"));
  store.registerPush(input.token, session.userId, session.token, input.environment);
  return context.json({ data: { registered: true, pushConfigured: pushSender.ready } });
});
app.delete("/v1/notifications/device", async (context) => {
  const input = z.object({ token: z.string().min(64).max(200) }).parse(await context.req.json());
  store.removePush(input.token, requireCloudSession(context.get("session")).userId);
  return context.body(null, 204);
});

app.get("/v1/profile", (context) => {
  const profile = store.profile(requireCloudSession(context.get("session")).userId);
  if (!profile) throw new SessionExpiredError();
  return context.json({ data: profile, sessionToken: context.get("session").token });
});
app.patch("/v1/profile", async (context) => {
  const input = profileSchema.parse(await context.req.json());
  return context.json({
    data: store.updateChosenName(requireCloudSession(context.get("session")).userId, input.chosenName),
    sessionToken: context.get("session").token,
  });
});
app.get("/v1/account/secanda/session", (context) => {
  const session = requireCloudSession(context.get("session")),
    wallet = store.walletSessionForAppUser<SecandaTokens>(session.userId);
  return context.json({
    data: wallet ? { sessionToken: wallet.token, user: wallet.secanda.user } : null,
    sessionToken: context.get("session").token,
  });
});

/**
 * Moodle uses the CampusNet username/password, so a successful CampusNet sign
 * in is enough to establish and then retain a separate Moodle cookie jar.
 * The jar (and never the password) is encrypted at rest per CampusPlus user.
 */
app.get("/v1/homework/moodle", async (context) => {
  const session = requireCloudSession(context.get("session"));
  const range = homeworkDateRangeSchema.parse({ from: context.req.query("from"), to: context.req.query("to") });
  let data: Awaited<ReturnType<MoodleClient["homework"]>> = [];
  await learningOperations.run(`moodle:${session.userId}`, async () => {
    let client: MoodleClient;
    const saved = store.moodleSession(session.userId);
    try {
      client = saved ? await MoodleClient.resume(saved) : await loginMoodleForSession(session);
    } catch (error) {
      if (!(error instanceof SessionExpiredError)) throw error;
      store.deleteMoodleSession(session.userId);
      client = await loginMoodleForSession(session);
    }
    data = await client.homework(range.from, range.to);
    store.updateMoodleSession(session.userId, client.sessionPayload());
  });
  return context.json({ data, sessionToken: session.token });
});

app.get("/v1/integrations/teams", (context) => {
  const session = requireCloudSession(context.get("session"));
  return context.json({
    data: { configured: teamsConfigured(), connected: Boolean(store.teamsTokens(session.userId)) },
    sessionToken: session.token,
  });
});

app.post("/v1/integrations/teams/authorize", (context) => {
  const session = requireCloudSession(context.get("session"));
  const codeVerifier = randomBytes(48).toString("base64url");
  // State is encrypted and tied to this exact app session before it is handed
  // to Microsoft. This blocks a completed authorization from another account.
  const state = privateTokens.encode("teams", {
    userId: session.userId,
    sessionHash: createHash("sha256").update(session.token).digest("hex"),
    codeVerifier,
  });
  const authorization = beginTeamsAuthorization(state, codeVerifier);
  return context.json({ data: authorization, sessionToken: session.token });
});

app.post("/v1/integrations/teams/complete", async (context) => {
  const session = requireCloudSession(context.get("session"));
  const input = teamsAuthorizationCompleteSchema.parse(await context.req.json());
  let state: { userId?: unknown; sessionHash?: unknown; codeVerifier?: unknown };
  try {
    state = privateTokens.decode(input.state, "teams");
  } catch {
    throw new CampusNetError(
      "Teams authorization state has expired. Start connecting Teams again.",
      400,
      "TEAMS_STATE_INVALID",
    );
  }
  const currentHash = createHash("sha256").update(session.token).digest("hex");
  if (state.userId !== session.userId || state.sessionHash !== currentHash || typeof state.codeVerifier !== "string") {
    throw new CampusNetError(
      "Teams authorization belongs to a different signed-in account.",
      403,
      "TEAMS_STATE_INVALID",
    );
  }
  const tokens = await completeTeamsAuthorization(input.code, state.codeVerifier);
  store.updateTeamsTokens(session.userId, tokens);
  return context.json({ data: { connected: true }, sessionToken: session.token }, 201);
});

app.delete("/v1/integrations/teams", (context) => {
  const session = requireCloudSession(context.get("session"));
  store.deleteTeamsTokens(session.userId);
  return context.body(null, 204);
});

app.get("/v1/homework/teams", async (context) => {
  const session = requireCloudSession(context.get("session"));
  let data: Awaited<ReturnType<typeof teamsHomework>>["homework"] = [];
  await learningOperations.run(`teams:${session.userId}`, async () => {
    const saved = store.teamsTokens(session.userId);
    if (!saved) throw new SessionExpiredError("Connect Teams before viewing its assignments.");
    const result = await teamsHomework(saved);
    store.updateTeamsTokens(session.userId, result.tokens);
    data = result.homework;
  });
  return context.json({ data, sessionToken: session.token });
});

app.get("/v1/me", (context) =>
  respond(context, context.get("client"), (client) => {
    const session = requireCampusSession(context.get("session")),
      upstream = client.user(),
      profile = session.privateMode ? null : store.profile(session.userId);
    return {
      ...upstream,
      userId: session.privateMode ? undefined : session.userId,
      username: session.username,
      displayName: profile?.chosenName || upstream.displayName,
      accountMode: session.privateMode ? "private" : "standard",
    };
  }),
);

app.get("/v1/schedule", (context) => {
  const range = dateRangeSchema.parse({ from: context.req.query("from"), to: context.req.query("to") });
  return respond(context, context.get("client"), (client) =>
    academicReads.read(cacheKey(subjectKey(context), "schedule", range.from, range.to), async () =>
      client.schedule(range.from, range.to),
    ),
  );
});

app.get("/v1/courses", (context) =>
  respond(context, context.get("client"), (client) =>
    academicReads.read(cacheKey(subjectKey(context), "courses"), async () => client.courses()),
  ),
);

app.get("/v1/results", (context) =>
  respond(context, context.get("client"), (client) =>
    academicReads.read(cacheKey(subjectKey(context), "results", context.req.query("study")), async () =>
      client.results(context.req.query("study")),
    ),
  ),
);

const socialCursorSchema = z.object({ time: z.number().int().nonnegative(), id: z.string().min(1).max(128) });
function socialCursor(raw: string | undefined) {
  if (!raw) return undefined;
  let decoded: unknown;
  try {
    decoded = JSON.parse(Buffer.from(z.string().max(512).parse(raw), "base64url").toString());
  } catch {
    decoded = null;
  }
  return socialCursorSchema.parse(decoded);
}
function nextSocialCursor(items: Array<{ id: string; createdAt: string }>, oldestFirst: boolean) {
  const oldest = oldestFirst ? items[0] : items.at(-1);
  return items.length === 50 && oldest
    ? Buffer.from(JSON.stringify({ time: Date.parse(oldest.createdAt), id: oldest.id })).toString("base64url")
    : null;
}
app.get("/v1/chat/messages", (context) => {
  const session = requireCloudSession(context.get("session"));
  const data = store
    .chat(50, socialCursor(context.req.query("before")))
    .map((message) => ({ ...message, mine: message.authorId === session.userId }));
  return context.json({ data, nextCursor: nextSocialCursor(data, true), sessionToken: session.token });
});
app.post("/v1/chat/messages", async (context) => {
  const input = chatPostSchema.parse(await context.req.json()),
    session = requireCloudSession(context.get("session"));
  return context.json(
    {
      data: { ...store.addChat(session.userId, input.body, input.requestId, input.replyToId), mine: true },
      sessionToken: session.token,
    },
    201,
  );
});
app.get("/v1/confessions", (context) => {
  const session = context.get("session"),
    actor = confessionActor(session),
    data = store.confessions(50, socialCursor(context.req.query("before")), actor);
  return context.json({ data, nextCursor: nextSocialCursor(data, false), sessionToken: session.token });
});
app.post("/v1/confessions/publication/tokens", async (context) => {
  const session = requireCampusSession(context.get("session"));
  const username = session.campusNet.username?.trim();
  if (!username) throw new SessionExpiredError("Sign in to CampusNet to request publication tokens.");
  limitSource(context, "confession-issuance", 30, 600);
  const input = z
    .strictObject({
      day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/u),
      requests: z.tuple([z.string().max(512), z.string().max(512)]),
    })
    .safeParse(await context.req.json().catch(() => undefined));
  if (!input.success) {
    return context.json({ error: { code: "INVALID_REQUEST", message: "Invalid token request." } }, 400);
  }
  return context.json({
    data: { responses: await confessionTokens.issue(username, input.data.day, input.data.requests) },
  });
});
app.post("/v1/events", async (context) => {
  const session = requireCloudSession(context.get("session")),
    input = eventPostSchema.parse(await context.req.json());
  return context.json({ data: store.addCommunityEvent(session.userId, input), sessionToken: session.token }, 201);
});
app.onError(async (error, context) => {
  const startedAt = Date.now();
  let response: Response;
  if (error instanceof z.ZodError) {
    response = context.json({ error: { code: "INVALID_REQUEST", message: "Invalid request." } }, 400);
  } else if (error instanceof CampusNetError) {
    if (error instanceof LoginThrottledError || error instanceof RequestRateError) {
      context.header("Retry-After", String(error.retryAfterSeconds));
    }
    response = context.json(
      { error: { code: error.code, message: error.message } },
      error.status as 400 | 401 | 409 | 410 | 429 | 502 | 503 | 504,
    );
  } else {
    console.error(error);
    response = context.json(
      { error: { code: "INTERNAL_ERROR", message: "The CampusNet adapter failed unexpectedly." } },
      500,
    );
  }
  await captureResponse(
    "campusplus",
    `${context.req.method} ${new URL(context.req.url).pathname}`,
    context.req.method,
    context.req.url,
    response,
    startedAt,
  );
  context.set("auditCaptured", true);
  return response;
});

if (process.env.CAMPUSPLUS_NO_LISTEN !== "1") {
  serve({ fetch: app.fetch, port, hostname: process.env.HOST ?? "127.0.0.1" }, ({ port: activePort }) => {
    console.log(`CampusNet adapter listening on http://127.0.0.1:${activePort}`);
  });
}

async function respond<T>(
  context: Context<AppEnv>,
  client: CampusNetClient,
  read: (client: CampusNetClient) => T | Promise<T>,
) {
  const data = await read(client);
  const session = requireCampusSession(context.get("session"));
  if (session.privateMode)
    return context.json({ data, sessionToken: privateTokens.encode("campusnet", client.sessionPayload()) });
  store.updateCampusNet(session.token, client.sessionPayload(), client.user().displayName);
  return context.json({ data, sessionToken: session.token });
}

/**
 * Cache partition for the signed-in account. Derived from the CampusNet
 * username so a resumed or rotated session token still hits the same entry,
 * and hashed so no login name is held in the cache key. Private-mode sessions
 * are partitioned separately from cloud sessions for the same account.
 */
function subjectKey(context: Context<AppEnv>): string {
  const session = requireCampusSession(context.get("session"));
  const scope = session.privateMode ? "private" : "cloud";
  return `${scope}:${createHash("sha256").update(session.username).digest("hex").slice(0, 32)}`;
}

function requireCloudSession(session: ActiveSession): StoredSession & { userId: string } {
  const campusSession = requireCampusSession(session);
  if (campusSession.privateMode) throw privateFeature("This feature");
  return campusSession;
}

async function loginMoodleForSession(session: StoredSession & { userId: string }): Promise<MoodleClient> {
  if (!session.credentials) {
    throw new SessionExpiredError("Moodle needs a fresh CampusNet sign-in before it can be connected.");
  }
  return MoodleClient.login(session.credentials.username, session.credentials.password);
}

function isSocialSession(session: ActiveSession): session is SocialSession {
  return "socialOnly" in session;
}

function requireCampusSession(session: ActiveSession): Exclude<ActiveSession, SocialSession> {
  if (isSocialSession(session)) throw new SessionExpiredError("This session cannot access CampusNet.");
  return session;
}

function confessionActor(session: ActiveSession): string {
  if (isSocialSession(session)) return session.actorId;
  return session.privateMode ? campusSessionKey(session.token) : session.userId;
}

function privateFeature(feature: string) {
  return new CampusNetError(`${feature} is unavailable for this session.`, 403, "PRIVATE_MODE_UNAVAILABLE");
}

function requireDiagnosticSubject(context: Context<AppEnv>): { kind: "campusnet" | "secanda"; id: string } {
  const authorization = context.req.header("Authorization") ?? "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!token) throw new SessionExpiredError("Sign in before sharing diagnostics.");
  if (token.startsWith("kp1.campusnet.") || token.startsWith("kp1.secanda.")) {
    throw privateFeature("Diagnostics upload");
  }
  const campusSession = store.session(token);
  if (campusSession) return { kind: "campusnet", id: campusSession.username };
  const walletSession = store.walletSession<SecandaTokens>(token);
  if (walletSession) return { kind: "secanda", id: walletSession.secanda.user.id };
  throw new SessionExpiredError("Your session expired. Sign in before sharing diagnostics.");
}

function requireWalletSession(context: Context<AppEnv>) {
  const authorization = context.req.header("Authorization") ?? "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  const session = token ? store.walletSession<SecandaTokens>(token) : null;
  if (!session) throw new SessionExpiredError("SECANDA link expired. Link the wallet again.");
  return session;
}

type ActiveWalletSession = {
  token: string;
  tokenHash: string;
  secanda: SecandaTokens;
  privateMode?: boolean;
  appUserId?: string;
};

const secandaRefreshes = new KeyedSerialQueue();

async function refreshStoredSecanda(tokens: SecandaTokens): Promise<SecandaTokens> {
  try {
    return await refreshSecanda(tokens);
  } catch (error) {
    if (error instanceof SecandaAuthorizationExpiredError) {
      store.removeExpiredSecandaAuthorization(tokens);
    }
    throw error;
  }
}

async function requireFreshWalletSession(context: Context<AppEnv>): Promise<ActiveWalletSession> {
  const authorization = context.req.header("Authorization") ?? "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (PRIVATE_MODE_ENABLED && token.startsWith("kp1.secanda.")) disableAuditPersistence();
  let initial: ActiveWalletSession | null = token ? store.walletSession<SecandaTokens>(token) : null;
  if (PRIVATE_MODE_ENABLED && !initial && token.startsWith("kp1.secanda."))
    try {
      initial = {
        token,
        tokenHash: "",
        secanda: privateTokens.decode<SecandaTokens>(token, "secanda"),
        privateMode: true,
      };
    } catch {
      /* handled below */
    }
  if (!initial) throw new SessionExpiredError("SECANDA link expired. Link the wallet again.");
  setAuditSubject({ kind: "secanda", id: initial.secanda.user.id });

  if (initial.privateMode) {
    const active = await refreshSecanda(initial.secanda);
    return { ...initial, secanda: active, token: privateTokens.encode("secanda", active) };
  }

  const key = `wallet-user:${initial.secanda.user.id}`;
  await secandaRefreshes.run(key, async () => {
    const latest = store.walletSession<SecandaTokens>(token);
    if (!latest) throw new SessionExpiredError("SECANDA link expired. Link the wallet again.");
    const active = await refreshStoredSecanda(latest.secanda);
    // SECANDA rotates refresh tokens. Persist the new token immediately so a
    // later wallet/payment failure cannot strand the otherwise valid session.
    store.updateWalletSession(token, active);
  });
  const current = store.walletSession<SecandaTokens>(token);
  if (!current) throw new SessionExpiredError("SECANDA link expired. Link the wallet again.");
  return current;
}

async function requireFreshCloudWalletSession(context: Context<AppEnv>) {
  const session = await requireFreshWalletSession(context);
  if (session.privateMode) throw privateFeature("Balance sharing and social wallet features");
  return session;
}

async function freshWalletSessionForUser(secandaUserId: string) {
  const initial = store.walletSessionForUser<SecandaTokens>(secandaUserId);
  if (!initial) {
    throw new SessionExpiredError("The balance owner must reconnect SECANDA.");
  }
  const key = `wallet-user:${initial.secanda.user.id}`;
  await secandaRefreshes.run(key, async () => {
    const latest = store.walletSessionForUser<SecandaTokens>(secandaUserId);
    if (!latest) throw new SessionExpiredError("The balance owner must reconnect SECANDA.");
    const active = await refreshStoredSecanda(latest.secanda);
    // Renewal alone is not use. A balance-share payment extends the owner's link
    // afterwards in executeBalanceSharePayment.
    store.updateWalletSessionByHash(latest.tokenHash, active, { extendExpiry: false });
  });
  const current = store.walletSessionForUser<SecandaTokens>(secandaUserId);
  if (!current) throw new SessionExpiredError("The balance owner must reconnect SECANDA.");
  return current;
}

const campusNetOperations = new KeyedSerialQueue();

async function withCampusNetOperation(token: string, operation: () => Promise<void>): Promise<void> {
  await campusNetOperations.run(campusSessionKey(token), operation);
}

if (process.env.CAMPUSPLUS_NO_BACKGROUND_JOBS !== "1") {
  startBackgroundJobs(store, campusNetOperations, freshWalletSessionForUser, pushSender);
}
