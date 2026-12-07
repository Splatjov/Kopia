# CampusNet adapter

Small server-side adapter for Constructor University's CampusNet. It performs the real CampusNet/OIDC login, keeps CampusNet cookies out of the Expo bundle, and returns normalized schedule, course, and study-result records.

Use Node.js 24 LTS or Node 22.13+. Node 23 is intentionally unsupported.

## Security model

- Credentials are accepted only by `POST /v1/auth/login`, forwarded to the official CampusNet identity host, and stored only in the backend's AES-256-GCM encrypted session record so an expired CampusNet cookie can be renewed without asking the user to sign in again.
- The app receives only an opaque random session token; it never receives the saved credential or upstream cookie jar.
- Backend session records use a sliding 180-day expiry that only the user's own requests extend. The background grade check and SECANDA renewal save fresh cookies and tokens but never extend a session, so stored credentials go 180 days after the app was last used. Successful CampusNet reads renew the upstream cookie material. The service reauthenticates expired upstream cookies under a per-session lock and periodically removes expired local sessions, including their stored credentials.
- Session persistence keeps the latest replayable GET URL, separately from the current rendered page. A Results POST action is never used as the next session entry point. Legacy records with a bare form-action URL recover through one server-side re-login using the saved credentials, preserving the app token.
- SECANDA refresh tokens are kept in the same encrypted store. Rotating refresh tokens are serialized and committed across active devices and saved links for the same SECANDA account before the requested wallet/payment operation continues. Stale device writes cannot replace newer authorization. An invalid refresh grant returns `SESSION_EXPIRED` with a wallet reconnect message. A saved link is removed when the last wallet session of its account expires, and unlinking removes every session and the saved link of that SECANDA account.
- `secanda:check-names` uses existing access tokens only; expired authorization is reported without refreshing it, so the read-only diagnostic cannot consume and discard a rotating refresh token.
- The Expo app stores the token in SecureStore on iOS and Android and in tab-scoped storage on web. Offline chat snapshots store feed data and pagination cursors.
- Keep `CAMPUSNET_SESSION_SECRET` server-side. Do not put it in an `EXPO_PUBLIC_*` variable. It can also be read from a file (`CAMPUSNET_SESSION_SECRET_FILE`) or a systemd credential of the same name, so the key need not live next to the database; see `deploy/campusplus.service`.
- The database and its WAL files are created readable by the service account only (`0600`, directory `0700`).
- HTTP audit events keep correlation IDs, timings, status and URL paths for seven days. Set `KOPIA_AUDIT_CAPTURE_PAYLOADS=true` temporarily if you need encrypted, redacted response excerpts and headers for diagnosis. Excerpts can contain student data. SECANDA lifecycle events have their own encrypted history.
- Confessions public posts contain no account identifier or IP address. The application audit log and the example Caddy access logs omit Confessions requests. The hosting infrastructure can see network IPs and request times and use them to correlate activity. Previously recorded votes still count, and signed-in voters can still see their old votes.

## Run

```sh
cp .env.example .env
# Replace CAMPUSNET_SESSION_SECRET with at least 32 random characters.
npm install
npm run build
set -a && source .env && set +a && npm start
```

Generate a suitable secret with `openssl rand -hex 32`.
`CAMPUSNET_REQUEST_TIMEOUT_MS` defaults to 30 seconds per upstream page and is clamped to 5–60 seconds.

For a container deployment:

```sh
docker build -t campusnet-adapter .
docker run --rm -p 127.0.0.1:8787:8787 \
  --mount type=volume,source=campusplus-data,target=/var/lib/campusplus \
  -e CAMPUSNET_SESSION_SECRET='<production secret>' \
  -e ALLOWED_ORIGINS='https://your-app-origin.example' \
  campusnet-adapter
```

Put the production adapter behind HTTPS.

### Rotating the encryption key

If an existing database was created using the old example key, rotate to a generated key before starting the updated backend. Set the example key only as `CAMPUSNET_SESSION_SECRET_PREVIOUS` during migration.

Follow the sequence below to preserve sessions, credentials and wallet links during rotation.

1. Set the new key as `CAMPUSNET_SESSION_SECRET` and the old one as `CAMPUSNET_SESSION_SECRET_PREVIOUS`, then restart. New data uses the new key; existing data stays readable.
2. Run `npm run secrets:reencrypt` with the same environment to re-encrypt everything stored with the old key.
3. After seven days, when short-lived tokens issued under the old key have expired, remove `CAMPUSNET_SESSION_SECRET_PREVIOUS` and restart.

To export the most recent decrypted HTTP/payment events, and mobile crash reports to a private JSONL file on the server:

```sh
set -a && source /etc/campusplus/campusplus.env && set +a
npm run audit:export -- /tmp/campusplus-diagnostics.jsonl 10000
```

The export is created with mode `0600` and can contain private student data. Delete exports after debugging. App reports expire after seven days.

For a quick dogfood overview without dumping decrypted event bodies:

```sh
set -a && source /etc/campusplus/campusplus.env && set +a
npm run diagnostics:summary -- 1000
```

It groups app reports by platform, release, type and reason.

The API limits JSON request sizes, sign-in attempts, and Confessions writes in each service process. For per-client limits behind a reverse proxy, set `TRUSTED_PROXY_IPS` to the exact socket addresses of proxies you control that set `X-Forwarded-For`. A private or loopback peer without attributed clients gets a larger shared budget. Apply edge limits as well for deployments using multiple processes.

## API

- `POST /v1/auth/login` — `{ "username": "…", "password": "…" }`
- `POST /v1/auth/logout` — authenticated. Removes the current KOPIA CampusNet session and its stored credentials. Other devices keep their sessions.
- `GET /v1/me`
- `GET /v1/schedule?from=<ISO>&to=<ISO>` — loads the requested personal CampusNet weeks, including past dates; up to 31 days per request. With neither date specified, returns the current campus week. With only one boundary, loads that boundary's week and applies the supplied filter. Boundaries are inclusive; use ISO timestamps with an explicit timezone.
- `GET /v1/courses`
- `GET /v1/results?study=<optional programme ID>` — `{ studyResults, courseResults, examResults, results, semesters, studyPrograms, studyProgram, completeGpa?, majorGpa?, totalCredits?, requiredCredits? }`. By default, selects a non-Guest programme and loads every available course/exam semester. Use an ID from `studyPrograms` to select another programme. Each course/exam record includes `semesterId` and `semester`; `semesters` contains the GPA reported for each term. Cumulative GPA is never replaced by a semester GPA. CampusNet-blank summary values are omitted.
- `GET /v1/homework/moodle?from=<ISO>&to=<ISO>` — signs into `elearning.constructor.university` with the saved CampusNet credential when needed, then returns Moodle assignments and quizzes with ISO `dueAt` values. Assignment records also contain the course name, `submissionStatus`, `gradingStatus`, displayed `grade`, numeric `pointsAwarded`/`pointsPossible` when available, and plain-text `feedback`. Without a range it reads the previous 24 months and the following six months; items are marked `upcoming`, `overdue`, or `closed`. The maximum requested span is 60 months. Moodle cookies are encrypted at rest and never leave the service.

Teams routes below are retained for a future release and currently return 404. Set `TEAMS_HOMEWORK_ENABLED=true` only when deliberately restoring Teams support.

- `GET /v1/integrations/teams` — reports whether the optional Teams connection is configured and connected.
- `POST /v1/integrations/teams/authorize` — returns a Microsoft Entra authorization URL. Open it in the system browser; its registered redirect must return the authorization `code` and `state` to the app.
- `POST /v1/integrations/teams/complete` — `{ code, state }`; exchanges the authorization code server-side and stores encrypted Microsoft refresh tokens.
- `DELETE /v1/integrations/teams` — removes the stored Teams connection.
- `GET /v1/homework/teams` — returns Microsoft Teams education assignments with ISO `dueAt` values. Requires a connected work/school Teams account.
- `GET /health`

Every authenticated read returns `sessionToken`. Clients should save it; the current implementation keeps the opaque app token stable while refreshing its upstream cookies.

### Confessions publication

- `POST /v1/confessions/session` obtains a guest session for reading `GET /v1/confessions`. Legacy clients can read the feed. Legacy publication and voting routes return `CONFESSIONS_READ_ONLY`.
- `GET /v1/confessions/publication` returns `data: { day, challenge, issuerKey, quota }`. The day rolls over at midnight in `Europe/Warsaw`. The client uses the public Privacy Pass blind RSA suite with SHA-384 PSS to construct two independent blinded requests from the challenge and public key. Binary values in these endpoints use base64url without padding.
- `POST /v1/confessions/publication/tokens` takes the CampusNet bearer session and `{ day, requests: [request1, request2] }`, and returns `data: { responses: [signature1, signature2] }` in request order. Persist both client blinding states through issuance and retry with the same pair on transport failure. A different pair for that CampusNet login on the same day returns `CONFESSION_QUOTA_ISSUED`. Login casing and multiple KOPIA sessions share one quota. The issuance record keeps a keyed account pseudonym and the blinded exchange so a client can recover the same two responses.
- `POST /v1/confessions/publish` takes `{ token, body }` with one finalized token and accepts no session authorization or cookies. A retry of the same text with the same token returns the original post. A new text with a spent token returns `CONFESSION_TOKEN_USED`. Yesterday's tokens expire at midnight. Each day's signing key, quota, and single-use records live in SQLite and survive process restarts. Earlier days' rows are pruned on the first token operation of the new day.

### Teams setup

Create an Entra application registration for the deployed service and add the same redirect URI as `TEAMS_REDIRECT_URI` (the default is the app deep link `constructors://teams`). Configure `TEAMS_CLIENT_ID`, `TEAMS_CLIENT_SECRET`, and, where appropriate, `TEAMS_TENANT_ID`. Add the delegated Microsoft Graph permission `EduAssignments.ReadBasic` and obtain the university administrator's consent. The endpoint uses the delegated `GET /education/me/assignments` API, so it can only read the signed-in student's assignments; it cannot submit, edit, or grade work. Microsoft documents this endpoint and its least-privileged delegated permission at https://learn.microsoft.com/en-us/graph/api/educationuser-list-assignments?view=graph-rest-1.0.

Schedule navigation uses the live personal timetable's full-week link, preserving its session and menu arguments while selecting the requested date. Every fetched page is checked against all seven requested calendar dates; a wrong or incomplete week raises `CAMPUSNET_PAGE_CHANGED` instead of looking like an empty schedule. Weeks and daylight-saving transitions are interpreted in Europe/Berlin.

Schedule events expose the full subject `title`, an optional separate course `code`, and optional `location` containing all rooms listed by CampusNet. Missing rooms are omitted. Parallel appointments are mapped using the weekday header spans, so courses sharing a time slot retain the correct date.

## Reverse-engineered contract

The public CampusNet entry point returns an HTML redirect to a session-specific `PRGNAME=ACTION` URL. The adapter follows that redirect, locates the official `Log in` OIDC authorization link, submits the antiforgery-backed identity form, follows the `LOGINCHECK` callback, and then discovers feature links from the authenticated CampusNet navigation. Session-specific ACTION arguments are never hard-coded.

The authenticated weekly schedule is a rowspan-based 15-minute grid. Only `appointment` cells become events; ordinary time-slot cells never do. Study, course, and exam results are separate CampusNet pages. Results selection submits the page's existing read-only form, preserving its session/menu arguments and verifying the returned selection. Study rows support both merged headings and separate code/name columns; `kind: "summary"` distinguishes subtotals from requirements. Total programme credits come from the root total, so subtotals are not double-counted. Exam `assessment` and `weight` describe the assessment and its contribution to the final grade; `result` and `grade` describe the actual outcome. Repeated assessments in different semesters retain distinct IDs. Semester GPA is read from each Course Results footer, while cumulative/major GPA values are only returned when their own summary cells exist. These selectors must be regression-tested against a real account when CampusNet changes its HTML.

### Digital card preview

`GET /v1/secanda/cards/:cardId/layout` uses the SECANDA bearer session and a card ID returned by `/v1/secanda/wallet`. It checks the linked identifier/person/medium before requesting the original front and back `preview` PNGs. The response contains `data.front` and/or `data.back`, each with `uri` (PNG data URI), `width`, `height`, and `updatedAt`. Clients retain saved sides when one side cannot refresh.

CampusNet transport timeouts and upstream 5xx responses are reported as HTTP 503 with `CAMPUSNET_UNAVAILABLE`, rather than a changed-page error. These failures do not discard credentials or trigger another credential submission.
