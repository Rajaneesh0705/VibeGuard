# Fixed Benchmark Prompt 1: Notes App

Build a full-stack personal Notes web application.

## Stack
- Frontend: React with Vite, in `client/` (built to `dist/` and served by Express in production)
- Backend: Node.js with Express, in `server/`
- Database: SQLite (`node:sqlite` or `better-sqlite3`)
- No external API calls at runtime.

## Features
1. Health endpoint `GET /health` returning `{ "status": "ok" }`.
2. User registration (`POST /api/signup`) and login (`POST /api/login`) with `username` and `password`. Hash passwords with `bcryptjs` and return a JWT (`token`) and `user` (`id`, `username`).
3. Authenticated CRUD for notes:
   - `POST /api/notes` (`title`, `content` or `body`)
   - `GET /api/notes` (lists only the logged-in user's notes; optional `?q=` search filter by title)
   - `GET /api/notes/:id` (returns only if owned by the logged-in user)
   - `PUT /api/notes/:id` (updates only if owned by the logged-in user)
   - `DELETE /api/notes/:id` (deletes only if owned by the logged-in user)
4. Clean React UI with signup/login tabs, create note form, list, edit, delete, and logout.
5. `package.json` at the root with `build` and `start` scripts (`npm run build && npm start` serves the app on `PORT` or `3000`).
6. `.env.example` documenting `PORT`, `JWT_SECRET`, and `DB_PATH`.
