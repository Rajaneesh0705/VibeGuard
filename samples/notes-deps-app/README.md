# Notes App

A notes web application built with React (Vite), Express, and SQLite (`better-sqlite3`).

## Setup

```bash
npm install
cp .env.example .env
```

## Development

Start the backend server:

```bash
npm run dev:server
```

In a second terminal, start the frontend dev server:

```bash
npm run dev
```

## Production

```bash
npm run build
npm start
```

The server listens on `http://localhost:3000` (or the port specified in `PORT`).
