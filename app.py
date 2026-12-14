import re
from typing import Optional
from fastapi import FastAPI, Request, Form, Depends, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import auth
import cloaking
import database as db

app = FastAPI(title="Redirect Cloaker")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

db.init_db()
db.initialize_default_settings()

SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


class AuthRequired(Exception):
    pass


@app.exception_handler(AuthRequired)
async def auth_handler(request: Request, exc: AuthRequired):
    return RedirectResponse("/login", status_code=303)


def require_auth(request: Request) -> dict:
    token = request.cookies.get("session")
    payload = auth.verify_session_token(token) if token else None
    if not payload:
        raise AuthRequired()
    return payload


def _base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("host", "localhost")
    return f"{proto}://{host}"


# ---------- Auth ----------

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None})


@app.post("/login")
def login_submit(request: Request, password: str = Form(...)):
    if auth.verify_password(password):
        token = auth.create_session_token()
        resp = RedirectResponse("/admin", status_code=303)
        resp.set_cookie(
            "session", token, httponly=True,
            max_age=auth.SESSION_MAX_AGE, samesite="lax",
        )
        return resp
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "error": "Неверный пароль"},
        status_code=401,
    )


@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("session")
    return resp


# ---------- Admin ----------

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/admin")


@app.get("/admin", response_class=HTMLResponse)
def dashboard(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "stats": db.get_stats(),
        "links": db.get_links()[:5],
        "recent_clicks": db.get_clicks(limit=10),
    })


@app.get("/admin/links", response_class=HTMLResponse)
def links_page(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("links.html", {
        "request": request,
        "links": db.get_links(),
        "base_url": _base_url(request),
    })


@app.get("/admin/links/new", response_class=HTMLResponse)
def new_link_form(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("link_form.html", {
        "request": request, "link": None, "error": None,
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
        "request": request,
        "link": {"slug": slug, "target_url": target_url,
                 "name": name, "active": 1 if active else 0},
        "error": None,
    }
    if not SLUG_RE.match(slug):
        ctx["error"] = "Slug: только буквы, цифры, дефис и подчёркивание (до 64 символов)"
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
        "request": request, "link": link, "error": None,
    })


@app.post("/admin/links/{link_id}/edit")
def edit_link_submit(
    link_id: int,
    request: Request,
    slug: str = Form(...),
    target_url: str = Form(...),
    name: str = Form(""),
    active: bool = Form(False),
    user=Depends(require_auth),
):
    link = db.get_link(link_id)
    if not link:
        raise HTTPException(404)
    slug = slug.strip()
    ctx = {
        "request": request,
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
def delete_link_submit(link_id: int, user=Depends(require_auth)):
    db.delete_link(link_id)
    return RedirectResponse("/admin/links", status_code=303)


@app.get("/admin/links/{link_id}/clicks", response_class=HTMLResponse)
def link_clicks(link_id: int, request: Request, user=Depends(require_auth)):
    link = db.get_link(link_id)
    if not link:
        raise HTTPException(404)
    return templates.TemplateResponse("clicks.html", {
        "request": request,
        "clicks": db.get_clicks(link_id=link_id, limit=500),
        "link": link,
    })


@app.get("/admin/clicks", response_class=HTMLResponse)
def all_clicks(request: Request, user=Depends(require_auth)):
    return templates.TemplateResponse("clicks.html", {
        "request": request,
        "clicks": db.get_clicks(limit=200),
        "link": None,
    })


@app.get("/admin/settings", response_class=HTMLResponse)
def settings_page(
    request: Request,
    saved: Optional[int] = None,
    user=Depends(require_auth),
):
    return templates.TemplateResponse("settings.html", {
        "request": request,
        "settings": db.get_all_settings(),
        "saved": bool(saved),
    })


@app.post("/admin/settings")
def settings_submit(
    request: Request,
    blacklist_ua: str = Form(""),
    white_page_html: str = Form(""),
    redirect_type: str = Form("302"),
    user=Depends(require_auth),
):
    db.set_settings({
        "blacklist_ua": blacklist_ua,
        "white_page_html": white_page_html,
        "redirect_type": redirect_type,
    })
    return RedirectResponse("/admin/settings?saved=1", status_code=303)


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