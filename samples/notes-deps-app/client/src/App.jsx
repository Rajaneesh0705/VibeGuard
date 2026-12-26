import { useEffect, useState } from 'react';

const TOKEN_KEY = 'notes_token';
const USER_KEY = 'notes_user';

const pageStyle = {
  maxWidth: 720,
  margin: '40px auto',
  padding: 24,
  fontFamily: 'system-ui, -apple-system, sans-serif',
  color: '#1f2328',
  border: '1px solid #d0d7de',
  borderRadius: 8,
  background: '#ffffff'
};

const formStyle = {
  display: 'flex',
  flexDirection: 'column',
  gap: 10,
  marginBottom: 20
};

const inputStyle = {
  padding: '8px 12px',
  border: '1px solid #d0d7de',
  borderRadius: 6,
  font: 'inherit'
};

const buttonStyle = {
  padding: '8px 14px',
  border: '1px solid #d0d7de',
  borderRadius: 6,
  background: '#f6f8fa',
  cursor: 'pointer',
  font: 'inherit'
};

const primaryButtonStyle = {
  ...buttonStyle,
  background: '#0969da',
  color: '#ffffff',
  borderColor: '#0969da'
};

const dangerButtonStyle = {
  ...buttonStyle,
  background: '#cf222e',
  color: '#ffffff',
  borderColor: '#cf222e'
};

const errorStyle = {
  padding: '10px 12px',
  marginBottom: 16,
  background: '#ffebe9',
  border: '1px solid #cf222e',
  color: '#cf222e',
  borderRadius: 6
};

const cardStyle = {
  padding: 16,
  border: '1px solid #d0d7de',
  borderRadius: 6,
  marginBottom: 12
};

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_KEY) || '');
  const [user, setUser] = useState(() => {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  });

  const [mode, setMode] = useState('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');

  const [notes, setNotes] = useState([]);
  const [notesError, setNotesError] = useState('');
  const [newTitle, setNewTitle] = useState('');
  const [newBody, setNewBody] = useState('');

  const [editingId, setEditingId] = useState(null);
  const [editTitle, setEditTitle] = useState('');
  const [editBody, setEditBody] = useState('');

  useEffect(() => {
    if (!token) {
      setNotes([]);
      return;
    }
    fetchNotes();
  }, [token]);

  async function apiFetch(url, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      ...(options.headers || {})
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const res = await fetch(url, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  async function fetchNotes() {
    setNotesError('');
    try {
      const data = await apiFetch('/api/notes');
      setNotes(data);
    } catch (err) {
      setNotesError(err.message);
    }
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    setAuthError('');
    const endpoint = mode === 'signup' ? '/api/signup' : '/api/login';
    try {
      const data = await apiFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify({ username, password })
      });
      localStorage.setItem(TOKEN_KEY, data.token);
      localStorage.setItem(USER_KEY, JSON.stringify(data.user));
      setToken(data.token);
      setUser(data.user);
      setUsername('');
      setPassword('');
    } catch (err) {
      setAuthError(err.message);
    }
  }

  function handleLogout() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    setToken('');
    setUser(null);
    setNotes([]);
    setEditingId(null);
    setNotesError('');
  }

  async function handleCreateNote(e) {
    e.preventDefault();
    setNotesError('');
    try {
      const created = await apiFetch('/api/notes', {
        method: 'POST',
        body: JSON.stringify({ title: newTitle, body: newBody })
      });
      setNotes((prev) => [created, ...prev]);
      setNewTitle('');
      setNewBody('');
    } catch (err) {
      setNotesError(err.message);
    }
  }

  function startEdit(note) {
    setEditingId(note.id);
    setEditTitle(note.title);
    setEditBody(note.body);
  }

  async function handleSaveEdit(id) {
    setNotesError('');
    try {
      const updated = await apiFetch(`/api/notes/${id}`, {
        method: 'PUT',
        body: JSON.stringify({ title: editTitle, body: editBody })
      });
      setNotes((prev) => prev.map((n) => (n.id === id ? updated : n)));
      setEditingId(null);
    } catch (err) {
      setNotesError(err.message);
    }
  }

  async function handleDeleteNote(id) {
    setNotesError('');
    try {
      await apiFetch(`/api/notes/${id}`, { method: 'DELETE' });
      setNotes((prev) => prev.filter((n) => n.id !== id));
    } catch (err) {
      setNotesError(err.message);
    }
  }

  if (!token) {
    return (
      <div style={pageStyle}>
        <h1>Notes</h1>
        <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
          <button
            type="button"
            style={mode === 'login' ? primaryButtonStyle : buttonStyle}
            onClick={() => {
              setMode('login');
              setAuthError('');
            }}
          >
            Log In
          </button>
          <button
            type="button"
            style={mode === 'signup' ? primaryButtonStyle : buttonStyle}
            onClick={() => {
              setMode('signup');
              setAuthError('');
            }}
          >
            Sign Up
          </button>
        </div>

        {authError && <div style={errorStyle}>{authError}</div>}

        <form onSubmit={handleAuthSubmit} style={formStyle}>
          <input
            type="text"
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            style={inputStyle}
            required
          />
          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            style={inputStyle}
            required
          />
          <button type="submit" style={primaryButtonStyle}>
            {mode === 'signup' ? 'Sign Up' : 'Log In'}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div style={pageStyle}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <h1 style={{ margin: 0 }}>Notes</h1>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <span>{user?.username}</span>
          <button type="button" onClick={handleLogout} style={buttonStyle}>
            Log Out
          </button>
        </div>
      </div>

      {notesError && <div style={errorStyle}>{notesError}</div>}

      <form onSubmit={handleCreateNote} style={formStyle}>
        <input
          type="text"
          placeholder="Note title"
          value={newTitle}
          onChange={(e) => setNewTitle(e.target.value)}
          style={inputStyle}
          required
        />
        <textarea
          placeholder="Note body"
          rows={3}
          value={newBody}
          onChange={(e) => setNewBody(e.target.value)}
          style={inputStyle}
        />
        <button type="submit" style={primaryButtonStyle}>
          Create Note
        </button>
      </form>

      <div>
        {notes.map((note) => (
          <div key={note.id} style={cardStyle}>
            {editingId === note.id ? (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  handleSaveEdit(note.id);
                }}
                style={{ ...formStyle, marginBottom: 0 }}
              >
                <input
                  type="text"
                  value={editTitle}
                  onChange={(e) => setEditTitle(e.target.value)}
                  style={inputStyle}
                  required
                />
                <textarea
                  rows={3}
                  value={editBody}
                  onChange={(e) => setEditBody(e.target.value)}
                  style={inputStyle}
                />
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="submit" style={primaryButtonStyle}>
                    Save
                  </button>
                  <button type="button" onClick={() => setEditingId(null)} style={buttonStyle}>
                    Cancel
                  </button>
                </div>
              </form>
            ) : (
              <div>
                <h3 style={{ margin: '0 0 8px 0' }}>{note.title}</h3>
                <p style={{ margin: '0 0 12px 0', whiteSpace: 'pre-wrap' }}>{note.body}</p>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" onClick={() => startEdit(note)} style={buttonStyle}>
                    Edit
                  </button>
                  <button type="button" onClick={() => handleDeleteNote(note.id)} style={dangerButtonStyle}>
                    Delete
                  </button>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
