import os
import secrets
import sqlite3
from typing import Optional, List, Dict

DB_PATH = os.environ.get("DB_PATH", "links.db")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT UNIQUE NOT NULL,
                target_url TEXT NOT NULL,
                name TEXT DEFAULT '',
                active INTEGER NOT NULL DEFAULT 1,
                clicks INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS clicks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                link_id INTEGER NOT NULL,
                ip TEXT,
                user_agent TEXT,
                referer TEXT,
                cloaked INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (link_id) REFERENCES links(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_clicks_link ON clicks(link_id);
            CREATE INDEX IF NOT EXISTS idx_clicks_created ON clicks(created_at);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'manager',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        conn.commit()
    finally:
        conn.close()


def initialize_default_settings() -> None:
    conn = get_conn()
    try:
        defaults = {
            "blacklist_ua": "\n".join([
                "tiktok", "bytedance", "bytespider",
                "telegrambot", "facebookexternalhit",
                "twitterbot", "slackbot", "discordbot",
                "whatsapp", "linkedinbot",
                "googlebot", "bingbot", "yandexbot",
            ]),
            "white_page_html": (
                '<!DOCTYPE html><html><head><meta charset="utf-8">'
                '<title>Информация</title></head>'
                '<body style="font-family:sans-serif;text-align:center;padding:50px;">'
                '<h1>Ссылка временно недоступна</h1>'
                '<p>Попробуйте позже.</p></body></html>'
            ),
            "redirect_type": "302",
        }
        for key, value in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        conn.commit()
    finally:
        conn.close()


def ensure_initial_admin() -> None:
    """Создаёт первого администратора, если пользователей ещё нет."""
    conn = get_conn()
    try:
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            from auth import hash_password  # ленивый импорт
            password = os.environ.get("ADMIN_PASSWORD")
            generated = False
            if not password:
                password = secrets.token_urlsafe(12)
                generated = True
            conn.execute(
                "INSERT INTO users (username, password_hash, role) "
                "VALUES (?, ?, 'admin')",
                ("admin", hash_password(password)),
            )
            conn.commit()
            if generated:
                print(
                    f"[init] Создан пользователь 'admin' со сгенерированным паролем: {password}\n"
                    f"[init] Смените его после первого входа!", flush=True,
                )
            else:
                print(
                    "[init] Создан пользователь 'admin' (пароль из ADMIN_PASSWORD)",
                    flush=True,
                )
    finally:
        conn.close()


# -------- Settings --------

def get_all_settings() -> Dict[str, str]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {row["key"]: row["value"] for row in rows}
    finally:
        conn.close()


def set_settings(data: Dict[str, str]) -> None:
    conn = get_conn()
    try:
        for key, value in data.items():
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
        conn.commit()
    finally:
        conn.close()


# -------- Links --------

def get_links() -> List[Dict]:
    conn = get_conn()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM links ORDER BY created_at DESC").fetchall()]
    finally:
        conn.close()


def get_link(link_id: int) -> Optional[Dict]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_link_by_slug(slug: str) -> Optional[Dict]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM links WHERE slug = ?", (slug,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_link(slug: str, target_url: str, name: str = "") -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO links (slug, target_url, name) VALUES (?, ?, ?)",
            (slug, target_url, name),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def update_link(link_id: int, slug: str, target_url: str, name: str, active: int) -> None:
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE links SET slug=?, target_url=?, name=?, active=? WHERE id=?",
            (slug, target_url, name, active, link_id),
        )
        conn.commit()
    finally:
        conn.close()


def delete_link(link_id: int) -> None:
    conn = get_conn()
    try:
        conn.execute("DELETE FROM links WHERE id = ?", (link_id,))
        conn.commit()
    finally:
        conn.close()


def increment_clicks(link_id: int) -> None:
    conn = get_conn()
    try:
        conn.execute("UPDATE links SET clicks = clicks + 1 WHERE id = ?", (link_id,))
        conn.commit()
    finally:
        conn.close()


# -------- Clicks --------

def log_click(link_id: int, ip: str, user_agent: str, referer: str, cloaked: bool) -> None:
    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO clicks (link_id, ip, user_agent, referer, cloaked) "
            "VALUES (?, ?, ?, ?, ?)",
            (link_id, ip, user_agent, referer, 1 if cloaked else 0),
        )
        conn.commit()
    finally:
        conn.close()


def get_clicks(link_id: Optional[int] = None, limit: int = 200) -> List[Dict]:
    conn = get_conn()
    try:
        base = ("SELECT c.*, l.slug, l.name FROM clicks c "
                "JOIN links l ON c.link_id = l.id ")
        if link_id:
            rows = conn.execute(
                base + "WHERE c.link_id = ? ORDER BY c.created_at DESC LIMIT ?",
                (link_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                base + "ORDER BY c.created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_stats() -> Dict[str, int]:
    conn = get_conn()
    try:
        total_links = conn.execute("SELECT COUNT(*) FROM links").fetchone()[0]
        total_clicks = conn.execute("SELECT COUNT(*) FROM clicks").fetchone()[0]
        cloaked = conn.execute("SELECT COUNT(*) FROM clicks WHERE cloaked = 1").fetchone()[0]
        return {
            "total_links": total_links,
            "total_clicks": total_clicks,
            "cloaked_clicks": cloaked,
            "real_clicks": total_clicks - cloaked,
        }
    finally:
        conn.close()


# -------- Users --------

def get_users() -> List[Dict]:
    conn = get_conn()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT id, username, role, active, created_at FROM users "
            "ORDER BY id ASC").fetchall()]
    finally:
        conn.close()


def get_user(user_id: int) -> Optional[Dict]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[Dict]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_user(username: str, password_hash: str, role: str) -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, password_hash, role),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def update_user(user_id: int, role: str, active: int) -> None:
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE users SET role = ?, active = ? WHERE id = ?",
            (role, active, user_id),
        )
        conn.commit()
    finally:
        conn.close()


def update_user_password(user_id: int, password_hash: str) -> None:
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (password_hash, user_id),
        )
        conn.commit()
    finally:
        conn.close()


def delete_user(user_id: int) -> None:
    conn = get_conn()
    try:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()


def count_active_admins() -> int:
    conn = get_conn()
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1"
        ).fetchone()[0]
    finally:
        conn.close()
