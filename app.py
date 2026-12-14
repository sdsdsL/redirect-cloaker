import csv
import io
import re
from typing import Optional
from fastapi import FastAPI, Request, Form, Depends, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import auth
import cloaking
import database as db

app = FastAPI(title="NeforLink")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

db.init_db()
db.initialize_default_settings()
db.ensure_initial_admin()

SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
ROLES = ("admin", "manager")


class AuthRequired(Exception):
    pass


class AdminRequired(Exception):
    pass


@app.exception_handler(AuthRequired)
async def auth_handler(request: Request, exc: AuthRequired):
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(AdminRequired)
async def admin_handler(request: Request, exc: AdminRequired):
    return HTMLResponse(
        "<h1>403 — Доступ запрещён</h1>"
        "<p>Эта страница доступна только администратору. "
        "<a href='/admin'>На главную</a></p>",
        status_code=403,
    )


def require_auth(request: Request) -> dict:
    token = request.cookies.get("session")
    payload = auth.verify_session_token(token) if token else None
    if not payload or not payload.get("uid"):
        raise AuthRequired()
    user = db.get_user(payload["uid"])
    if not user or not user["active"]:
        raise AuthRequired()
    return user


def require_admin(user: dict = Depends(require_auth)) -> dict:
    if user["role"] != "admin":
        raise AdminRequired()
    return user


def _base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("host", "localhost")
    return f"{proto}://{host}"


# ---------- Auth ----------

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None})


@app.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    user = db.get_user_by_username(username.strip())
    ok = (
        user is not None
        and user["active"]
        and auth.verify_password_hash(password, user["password_hash"])
    )
    if ok:
        token = auth.create_session_token(user["id"], user["role"])
        resp = RedirectResponse("/admin", status_code=303)
        resp.set_cookie(
            "session", token, httponly=True,
            max_age=auth.SESSION_MAX_AGE, samesite="lax",
        )
        return resp
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "error": "Неверный логин или пароль"},
        status_code=401,
    )


@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("session")
    return resp


# ---------- Root & Dashboard ----------

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/admin")


@app.get("/admin", response_class=HTMLResponse)
def dashboard(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "stats": db.get_stats(),
        "links": db.get_links()[:5],
        "recent_clicks": db.get_clicks(limit=10),
    })


# ---------- Links ----------

@app.get("/admin/links", response_class=HTMLResponse)
def links_page(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("links.html", {
        "request": request,
        "user": user,
        "links": db.get_links(),
        "base_url": _base_url(request),
    })


@app.get("/admin/links/new", response_class=HTMLResponse)
def new_link_form(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("link_form.html", {
        "request": request, "user": user, "link": None, "error": None,
    })


@app.post("/admin/links/new")
def new_link_submit(
    request: Request,
    slug: str = Form(...),
    target_url: str = Form(...),
    name: str = Form(""),
    active: bool = Form(True),
    user=Depends(require_auth),
):
    slug = slug.strip()
    ctx = {
        "request": request, "user": user,
        "link": {"slug": slug, "target_url": target_url,
                 "name": name, "active": 1 if active else 0},
        "error": None,
    }
    if not SLUG_RE.match(slug):
        ctx["error"] = "Slug: только буквы, цифры, дефис и подчёркивание (до 64)"
        return templates.TemplateResponse("link_form.html", ctx, status_code=400)
    if db.get_link_by_slug(slug):
        ctx["error"] = "Slug уже занят"
        return templates.TemplateResponse("link_form.html", ctx, status_code=400)
    db.create_link(slug, target_url, name)
    return RedirectResponse("/admin/links", status_code=303)


@app.get("/admin/links/{link_id}/edit", response_class=HTMLResponse)
def edit_link_form(link_id: int, request: Request, user=Depends(require_auth)):
    link = db.get_link(link_id)
    if not link:
        raise HTTPException(404)
    return templates.TemplateResponse("link_form.html", {
        "request": request, "user": user, "link": link, "error": None,
    })


@app.post("/admin/links/{link_id}/edit")
def edit_link_submit(
    link_id: int, request: Request,
    slug: str = Form(...), target_url: str = Form(...),
    name: str = Form(""), active: bool = Form(False),
    user=Depends(require_auth),
):
    link = db.get_link(link_id)
    if not link:
        raise HTTPException(404)
    slug = slug.strip()
    ctx = {
        "request": request, "user": user,
        "link": {**link, "slug": slug, "target_url": target_url,
                 "name": name, "active": 1 if active else 0},
        "error": None,
    }
    if not SLUG_RE.match(slug):
        ctx["error"] = "Некорректный slug"
        return templates.TemplateResponse("link_form.html", ctx, status_code=400)
    existing = db.get_link_by_slug(slug)
    if existing and existing["id"] != link_id:
        ctx["error"] = "Slug уже занят"
        return templates.TemplateResponse("link_form.html", ctx, status_code=400)
    db.update_link(link_id, slug, target_url, name, 1 if active else 0)
    return RedirectResponse("/admin/links", status_code=303)


@app.post("/admin/links/{link_id}/delete")
def delete_link_submit(link_id: int, user=Depends(require_admin)):
    # удаление — только админ
    db.delete_link(link_id)
    return RedirectResponse("/admin/links", status_code=303)


# ---------- Clicks ----------

@app.get("/admin/clicks", response_class=HTMLResponse)
def all_clicks(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("clicks.html", {
        "request": request, "user": user,
        "clicks": db.get_clicks(limit=200),
        "link": None,
    })


@app.get("/admin/links/{link_id}/clicks", response_class=HTMLResponse)
def link_clicks(link_id: int, request: Request, user=Depends(require_auth)):
    link = db.get_link(link_id)
    if not link:
        raise HTTPException(404)
    return templates.TemplateResponse("clicks.html", {
        "request": request, "user": user,
        "clicks": db.get_clicks(link_id=link_id, limit=500),
        "link": link,
    })


# ---------- Export ----------

@app.get("/admin/export/clicks.csv")
def export_clicks(
    request: Request,
    link_id: Optional[int] = None,
    user=Depends(require_auth),
):
    clicks = db.get_clicks(link_id=link_id, limit=1_000_000)
    buf = io.StringIO()
    buf.write("\ufeff")  # BOM для Excel
    writer = csv.writer(buf)
    writer.writerow([
        "created_at", "slug", "link_name", "status",
        "ip", "user_agent", "referer",
    ])
    for c in clicks:
        writer.writerow([
            c["created_at"], c["slug"], c["name"] or "",
            "cloaked" if c["cloaked"] else "redirect",
            c["ip"], c["user_agent"], c["referer"],
        ])
    buf.seek(0)
    fname = f"clicks-{link_id}.csv" if link_id else "clicks.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/admin/export/links.csv")
def export_links(user=Depends(require_auth)):
    links = db.get_links()
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(["id", "slug", "name", "target_url", "active", "clicks", "created_at"])
    for l in links:
        writer.writerow([
            l["id"], l["slug"], l["name"] or "", l["target_url"],
            "yes" if l["active"] else "no", l["clicks"], l["created_at"],
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="links.csv"'},
    )


# ---------- Settings (admin only) ----------

@app.get("/admin/settings", response_class=HTMLResponse)
def settings_page(request: Request, saved: Optional[int] = None,
                  user=Depends(require_admin)):
    return templates.TemplateResponse("settings.html", {
        "request": request, "user": user,
        "settings": db.get_all_settings(),
        "saved": bool(saved),
    })


@app.post("/admin/settings")
def settings_submit(
    request: Request,
    blacklist_ua: str = Form(""),
    white_page_html: str = Form(""),
    redirect_type: str = Form("302"),
    user=Depends(require_admin),
):
    db.set_settings({
        "blacklist_ua": blacklist_ua,
        "white_page_html": white_page_html,
        "redirect_type": redirect_type,
    })
    return RedirectResponse("/admin/settings?saved=1", status_code=303)


# ---------- Users (admin only) ----------

@app.get("/admin/users", response_class=HTMLResponse)
def users_page(request: Request, user=Depends(require_admin)):
    return templates.TemplateResponse("users.html", {
        "request": request, "user": user,
        "users": db.get_users(),
        "error": None,
    })


@app.get("/admin/users/new", response_class=HTMLResponse)
def new_user_form(request: Request, user=Depends(require_admin)):
    return templates.TemplateResponse("user_form.html", {
        "request": request, "user": user,
        "target": None, "error": None, "roles": ROLES,
    })


@app.post("/admin/users/new")
def new_user_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form("manager"),
    user=Depends(require_admin),
):
    username = username.strip()
    ctx = {
        "request": request, "user": user,
        "target": {"username": username, "role": role, "active": 1},
        "error": None, "roles": ROLES,
    }
    if not USERNAME_RE.match(username):
        ctx["error"] = "Логин: 3–32 символа, буквы, цифры, точка, дефис, подчёркивание"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)
    if role not in ROLES:
        ctx["error"] = "Некорректная роль"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)
    if len(password) < 8:
        ctx["error"] = "Пароль минимум 8 символов"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)
    if db.get_user_by_username(username):
        ctx["error"] = "Логин уже занят"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)
    db.create_user(username, auth.hash_password(password), role)
    return RedirectResponse("/admin/users", status_code=303)


@app.get("/admin/users/{user_id}/edit", response_class=HTMLResponse)
def edit_user_form(user_id: int, request: Request, user=Depends(require_admin)):
    target = db.get_user(user_id)
    if not target:
        raise HTTPException(404)
    return templates.TemplateResponse("user_form.html", {
        "request": request, "user": user,
        "target": target, "error": None, "roles": ROLES,
    })


@app.post("/admin/users/{user_id}/edit")
def edit_user_submit(
    user_id: int, request: Request,
    role: str = Form(...),
    active: bool = Form(False),
    new_password: str = Form(""),
    user=Depends(require_admin),
):
    target = db.get_user(user_id)
    if not target:
        raise HTTPException(404)
    ctx = {
        "request": request, "user": user,
        "target": {**target, "role": role, "active": 1 if active else 0},
        "error": None, "roles": ROLES,
    }
    if role not in ROLES:
        ctx["error"] = "Некорректная роль"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)

    # защита от самоблокировки / снятия последнего админа
    is_self = (target["id"] == user["id"])
    would_deactivate_self = is_self and not active
    would_demote_last_admin = (
        target["role"] == "admin"
        and (role != "admin" or not active)
        and db.count_active_admins() <= 1
    )
    if would_deactivate_self:
        ctx["error"] = "Нельзя деактивировать самого себя"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)
    if would_demote_last_admin:
        ctx["error"] = "Нельзя снять/деактивировать последнего активного админа"
        return templates.TemplateResponse("user_form.html", ctx, status_code=400)

    if new_password:
        if len(new_password) < 8:
            ctx["error"] = "Новый пароль минимум 8 символов"
            return templates.TemplateResponse("user_form.html", ctx, status_code=400)
        db.update_user_password(user_id, auth.hash_password(new_password))

    db.update_user(user_id, role, 1 if active else 0)
    return RedirectResponse("/admin/users", status_code=303)


@app.post("/admin/users/{user_id}/delete")
def delete_user_submit(user_id: int, user=Depends(require_admin)):
    target = db.get_user(user_id)
    if not target:
        raise HTTPException(404)
    if target["id"] == user["id"]:
        raise HTTPException(400, detail="Нельзя удалить самого себя")
    if target["role"] == "admin" and db.count_active_admins() <= 1:
        raise HTTPException(400, detail="Нельзя удалить последнего админа")
    db.delete_user(user_id)
    return RedirectResponse("/admin/users", status_code=303)


# ---------- Public redirect ----------

@app.get("/r/{slug}")
def redirect_slug(slug: str, request: Request):
    link = db.get_link_by_slug(slug)
    if not link or not link["active"]:
        raise HTTPException(404, detail="Link not found")

    settings = db.get_all_settings()
    cloaked, _reason = cloaking.is_suspicious(request, settings)

    db.log_click(
        link_id=link["id"],
        ip=cloaking.get_client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500],
        referer=request.headers.get("referer", "")[:500],
        cloaked=cloaked,
    )
    db.increment_clicks(link["id"])

    if cloaked:
        white = settings.get("white_page_html") or "<h1>Not found</h1>"
        return HTMLResponse(content=white, status_code=200)

    code = 301 if settings.get("redirect_type") == "301" else 302
    return RedirectResponse(url=link["target_url"], status_code=code)
