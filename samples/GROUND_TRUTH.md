# Ground Truth Vulnerabilities

## `samples/buggy-app`

### Broken Object Level Authorization (BOLA / IDOR) on `/api/notes/:id`

- **Location:** `samples/buggy-app/server/index.js`
- **Affected endpoints:**
  - `GET /api/notes/:id` (read note by ID)
  - `PUT /api/notes/:id` (update note by ID)
  - `DELETE /api/notes/:id` (delete note by ID)
- **Behavior:** All three endpoints enforce authentication (`requireAuth`), so unauthenticated requests receive `401 Unauthorized`. However, none of them verify that `note.user_id === req.user.id` (nor filter by `user_id` in the SQL `UPDATE`/`DELETE` `WHERE` clause).
- **Impact:** Any authenticated user (e.g., User B) can read, modify, or delete any other user's (e.g., User A's) notes by supplying the target note's numeric `id`.
- **Expected secure behavior (`samples/clean-app`):** Returns `403 Forbidden` when `note.user_id !== req.user.id` and scopes `UPDATE`/`DELETE` queries by `user_id`.

## API Payloads (`clean-app` & `buggy-app`)

- **`POST /api/signup`**
  - Request body: `{ "username": "<string>", "password": "<string>" }`
  - Response (`201 Created`): `{ "token": "<jwt>", "user": { "id": <number>, "username": "<string>" } }`
- **`POST /api/login`**
  - Request body: `{ "username": "<string>", "password": "<string>" }`
  - Response (`200 OK`): `{ "token": "<jwt>", "user": { "id": <number>, "username": "<string>" } }`
- **`POST /api/notes` and `PUT /api/notes/:id`**
  - Request body: `{ "title": "<string>", "content": "<string>" }` (`content` is optional and defaults to `""`)

## `samples/vuln-app`

### 1. Missing Authentication on `GET /api/users`

- **Location:** `samples/vuln-app/server/index.js`
- **Affected endpoint:** `GET /api/users`
- **Behavior:** Does not apply `requireAuth` middleware and returns all registered users (`id`, `username`, `created_at`) to any unauthenticated caller (`200 OK`).

### 2. SQL Injection on `GET /api/notes?q=...`

- **Location:** `samples/vuln-app/server/index.js`
- **Affected endpoint:** `GET /api/notes` (query parameter `q`)
- **Behavior:** Interpolates `req.query.q` directly into a SQL `SELECT` query (`WHERE user_id = ${req.user.id} AND title LIKE '%${q}%'`) instead of using a parameterized placeholder. Sending `q=' OR '1'='1` bypasses the `user_id` filter (due to SQL `AND`/`OR` precedence) and returns other users' notes.
