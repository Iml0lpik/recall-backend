from datetime import datetime, timedelta
from typing import List
import hashlib
import secrets
import os

from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.sql import func
from jose import JWTError, jwt

# База данных SQLite
DATABASE_URL = "sqlite:///./recall.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Настройки
SECRET_KEY = secrets.token_hex(32)
JWT_ALGORITHM = "HS256"
security = HTTPBearer()

# --- Хэширование паролей ---
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(plain: str, hashed: str) -> bool:
    return hash_password(plain) == hashed

# --- Модели ---
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_pro = Column(Boolean, default=False)
    created_at = Column(DateTime, server_default=func.now())

class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True, nullable=False)
    title = Column(String, nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, server_default=func.now())

Base.metadata.create_all(bind=engine)

# --- Схемы ---
class UserCreate(BaseModel):
    email: str
    password: str

class UserLogin(BaseModel):
    email: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    is_pro: bool

class NoteCreate(BaseModel):
    title: str
    content: str

class NoteResponse(BaseModel):
    id: int
    title: str
    content: str
    created_at: datetime

class SearchQuery(BaseModel):
    query: str

class SearchResult(BaseModel):
    id: int
    title: str
    content: str

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    to_encode.update({"exp": datetime.now() + timedelta(days=7)})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=JWT_ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id = payload.get("sub")
        db = SessionLocal()
        user = db.query(User).filter(User.id == int(user_id)).first()
        db.close()
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

app = FastAPI(title="Recall API", version="1.0")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- HTML страница прямо в коде ---
HTML_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Recall — Ваш AI-секретарь</title>
    <meta charset="UTF-8">
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
        }
        .card {
            background: white;
            border-radius: 20px;
            padding: 30px;
            box-shadow: 0 20px 40px rgba(0,0,0,0.1);
        }
        h1 { color: #333; margin-bottom: 10px; }
        input, textarea {
            width: 100%;
            padding: 12px;
            margin: 10px 0;
            border: 2px solid #e0e0e0;
            border-radius: 10px;
            font-size: 16px;
            box-sizing: border-box;
        }
        button {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 30px;
            font-size: 16px;
            cursor: pointer;
            margin: 10px 5px;
        }
        button:hover { transform: translateY(-2px); }
        .note {
            background: #f8f9fa;
            border-radius: 12px;
            padding: 15px;
            margin: 10px 0;
            border-left: 4px solid #667eea;
        }
        .note-title { font-weight: bold; font-size: 18px; margin-bottom: 5px; }
        .note-content { color: #666; margin-bottom: 5px; }
        .note-date { font-size: 11px; color: #999; }
        .delete-btn { background: #ff4757; padding: 5px 10px; font-size: 12px; }
        .tabs { display: flex; gap: 10px; margin-bottom: 20px; flex-wrap: wrap; }
        .tab-btn {
            background: #f0f0f0;
            color: #333;
            margin: 0;
        }
        .tab-btn.active { background: #667eea; color: white; }
        .status {
            padding: 10px;
            border-radius: 8px;
            margin: 10px 0;
        }
        .status-success { background: #d4edda; color: #155724; }
        .status-error { background: #f8d7da; color: #721c24; }
        hr { margin: 20px 0; }
    </style>
</head>
<body>
<div class="card">
    <h1>📝 Recall</h1>
    <p>Ваш AI-секретарь для заметок</p>
    
    <div class="tabs">
        <button class="tab-btn active" onclick="showTab('auth')">🔐 Вход / Регистрация</button>
        <button class="tab-btn" onclick="showTab('notes')" id="notesTab" disabled>📓 Мои заметки</button>
        <button class="tab-btn" onclick="showTab('search')" id="searchTab" disabled>🔍 Поиск</button>
    </div>

    <div id="tab-auth">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 20px;">
            <div>
                <h3>Регистрация</h3>
                <input type="email" id="regEmail" placeholder="Email">
                <input type="password" id="regPassword" placeholder="Пароль">
                <button onclick="register()">Зарегистрироваться</button>
            </div>
            <div>
                <h3>Вход</h3>
                <input type="email" id="loginEmail" placeholder="Email">
                <input type="password" id="loginPassword" placeholder="Пароль">
                <button onclick="login()">Войти</button>
            </div>
        </div>
        <div id="authStatus"></div>
    </div>

    <div id="tab-notes" style="display:none">
        <h3>➕ Новая заметка</h3>
        <input type="text" id="noteTitle" placeholder="Заголовок">
        <textarea id="noteContent" rows="4" placeholder="Содержание..."></textarea>
        <button onclick="createNote()">✨ Создать</button>
        <hr>
        <div id="notesList"></div>
    </div>

    <div id="tab-search" style="display:none">
        <h3>🔍 Поиск</h3>
        <input type="text" id="searchQuery" placeholder="Что ищем?">
        <button onclick="searchNotes()">Найти</button>
        <div id="searchResults"></div>
    </div>
</div>

<script>
    let token = null;
    
    function showTab(tab) {
        document.getElementById('tab-auth').style.display = tab === 'auth' ? 'block' : 'none';
        document.getElementById('tab-notes').style.display = tab === 'notes' ? 'block' : 'none';
        document.getElementById('tab-search').style.display = tab === 'search' ? 'block' : 'none';
        document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
        event.target.classList.add('active');
        if (tab === 'notes') loadNotes();
    }
    
    function showStatus(elId, msg, isErr) {
        const el = document.getElementById(elId);
        el.innerHTML = '<div class="status ' + (isErr ? 'status-error' : 'status-success') + '">' + msg + '</div>';
        setTimeout(() => { if (el.innerHTML.includes(msg)) el.innerHTML = ''; }, 4000);
    }
    
    async function register() {
        const email = document.getElementById('regEmail').value;
        const password = document.getElementById('regPassword').value;
        if (!email || !password) { showStatus('authStatus', 'Заполните поля', true); return; }
        try {
            const resp = await fetch('/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, password })
            });
            if (resp.ok) {
                const data = await resp.json();
                token = data.access_token;
                showStatus('authStatus', '✅ Регистрация успешна!');
                document.getElementById('notesTab').disabled = false;
                document.getElementById('searchTab').disabled = false;
            } else {
                showStatus('authStatus', '❌ Ошибка регистрации', true);
            }
        } catch(e) { showStatus('authStatus', 'Ошибка: ' + e.message, true); }
    }
    
    async function login() {
        const email = document.getElementById('loginEmail').value;
        const password = document.getElementById('loginPassword').value;
        if (!email || !password) { showStatus('authStatus', 'Заполните поля', true); return; }
        try {
            const resp = await fetch('/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, password })
            });
            if (resp.ok) {
                const data = await resp.json();
                token = data.access_token;
                showStatus('authStatus', '✅ Добро пожаловать!');
                document.getElementById('notesTab').disabled = false;
                document.getElementById('searchTab').disabled = false;
                showTab('notes');
            } else {
                showStatus('authStatus', '❌ Неверный email или пароль', true);
            }
        } catch(e) { showStatus('authStatus', 'Ошибка: ' + e.message, true); }
    }
    
    async function createNote() {
        if (!token) { alert('Войдите сначала'); return; }
        const title = document.getElementById('noteTitle').value;
        const content = document.getElementById('noteContent').value;
        if (!title || !content) { alert('Заполните заголовок и содержание'); return; }
        try {
            const resp = await fetch('/notes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                body: JSON.stringify({ title, content })
            });
            if (resp.ok) {
                document.getElementById('noteTitle').value = '';
                document.getElementById('noteContent').value = '';
                loadNotes();
            } else { alert('Ошибка создания'); }
        } catch(e) { alert('Ошибка: ' + e.message); }
    }
    
    async function loadNotes() {
        if (!token) return;
        try {
            const resp = await fetch('/notes', { headers: { 'Authorization': 'Bearer ' + token } });
            const notes = await resp.json();
            const container = document.getElementById('notesList');
            if (notes.length === 0) { container.innerHTML = '<p>📭 Нет заметок</p>'; return; }
            container.innerHTML = notes.map(n => `
                <div class="note">
                    <div class="note-title">${escapeHtml(n.title)}</div>
                    <div class="note-content">${escapeHtml(n.content)}</div>
                    <div class="note-date">${new Date(n.created_at).toLocaleString()}</div>
                    <button class="delete-btn" onclick="deleteNote(${n.id})">🗑 Удалить</button>
                </div>
            `).join('');
        } catch(e) { console.error(e); }
    }
    
    async function deleteNote(id) {
        if (!confirm('Удалить?')) return;
        await fetch('/note/' + id, { method: 'DELETE', headers: { 'Authorization': 'Bearer ' + token } });
        loadNotes();
    }
    
    async function searchNotes() {
        if (!token) { alert('Войдите сначала'); return; }
        const query = document.getElementById('searchQuery').value;
        if (!query) { alert('Введите запрос'); return; }
        try {
            const resp = await fetch('/search', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                body: JSON.stringify({ query })
            });
            const results = await resp.json();
            const container = document.getElementById('searchResults');
            if (results.length === 0) { container.innerHTML = '<p>🔍 Ничего не найдено</p>'; return; }
            container.innerHTML = results.map(r => `
                <div class="note">
                    <div class="note-title">${escapeHtml(r.title)}</div>
                    <div class="note-content">${escapeHtml(r.content)}</div>
                </div>
            `).join('');
        } catch(e) { alert('Ошибка: ' + e.message); }
    }
    
    function escapeHtml(text) { return text.replace(/[&<>]/g, function(m){return {'&':'&amp;','<':'&lt;','>':'&gt;'}[m];}); }
</script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def serve_web():
    return HTMLResponse(HTML_PAGE)

@app.post("/register", response_model=TokenResponse)
def register(user: UserCreate):
    db = SessionLocal()
    if db.query(User).filter(User.email == user.email).first():
        db.close()
        raise HTTPException(status_code=400, detail="Email already registered")
    db_user = User(email=user.email, hashed_password=hash_password(user.password))
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    token = create_access_token({"sub": str(db_user.id)})
    db.close()
    return {"access_token": token, "token_type": "bearer", "is_pro": False}

@app.post("/login", response_model=TokenResponse)
def login(user: UserLogin):
    db = SessionLocal()
    db_user = db.query(User).filter(User.email == user.email).first()
    if not db_user or not verify_password(user.password, db_user.hashed_password):
        db.close()
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": str(db_user.id)})
    db.close()
    return {"access_token": token, "token_type": "bearer", "is_pro": db_user.is_pro}

@app.post("/notes", response_model=NoteResponse)
def create_note(note: NoteCreate, current_user: User = Depends(get_current_user)):
    db = SessionLocal()
    if not current_user.is_pro:
        count = db.query(Note).filter(Note.user_id == current_user.id).count()
        if count >= 10:
            db.close()
            raise HTTPException(status_code=403, detail="Free limit: 10 notes")
    db_note = Note(user_id=current_user.id, title=note.title, content=note.content)
    db.add(db_note)
    db.commit()
    db.refresh(db_note)
    db.close()
    return NoteResponse(id=db_note.id, title=db_note.title, content=db_note.content, created_at=db_note.created_at)

@app.get("/notes", response_model=List[NoteResponse])
def get_notes(current_user: User = Depends(get_current_user)):
    db = SessionLocal()
    notes = db.query(Note).filter(Note.user_id == current_user.id).order_by(Note.created_at.desc()).all()
    db.close()
    return notes

@app.post("/search", response_model=List[SearchResult])
def search_notes(search: SearchQuery, current_user: User = Depends(get_current_user)):
    db = SessionLocal()
    keyword = search.query.lower()
    results = db.query(Note).filter(Note.user_id == current_user.id, (Note.title.ilike(f"%{keyword}%") | Note.content.ilike(f"%{keyword}%"))).limit(20).all()
    db.close()
    return [SearchResult(id=n.id, title=n.title, content=n.content) for n in results]

@app.delete("/note/{note_id}")
def delete_note(note_id: int, current_user: User = Depends(get_current_user)):
    db = SessionLocal()
    note = db.query(Note).filter(Note.id == note_id, Note.user_id == current_user.id).first()
    if not note:
        db.close()
        raise HTTPException(status_code=404, detail="Note not found")
    db.delete(note)
    db.commit()
    db.close()
    return {"message": "Note deleted"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)