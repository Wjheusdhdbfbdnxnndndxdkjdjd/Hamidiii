import os, re, secrets, unicodedata
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
load_dotenv()

from flask import (Blueprint, Flask, abort, flash, redirect, render_template,
                   request, send_file, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import (LoginManager, UserMixin, current_user, login_required,
                         login_user, logout_user)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
INSTANCE = BASE / "instance"
MEDIA = Path(os.environ.get("MEDIA_DIR", BASE / "media"))
POSTERS, VIDEOS, RECEIPTS = MEDIA / "posters", MEDIA / "videos", MEDIA / "receipts"
for _d in (INSTANCE, POSTERS, VIDEOS, RECEIPTS):
    _d.mkdir(parents=True, exist_ok=True)

ADMIN_PATH = re.sub(r"[^A-Za-z0-9_-]", "", os.environ.get("ADMIN_PATH", "panel")) or "panel"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "dev-secret"),
    SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL") or f"sqlite:///{INSTANCE / 'hamid.db'}",
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_MB", "1024")) * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    WTF_CSRF_TIME_LIMIT=3600,
    ADMIN_USERNAME=os.environ.get("ADMIN_USERNAME", "hamid"),
    ADMIN_PASSWORD_HASH=os.environ.get("ADMIN_PASSWORD_HASH", ""),
    ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD", "Hamid@1404"),
    ADMIN_HOURS=8,
    CARD_NUMBER=os.environ.get("CARD_NUMBER", ""),
    CARD_HOLDER=os.environ.get("CARD_HOLDER", "HAMID"),
    PRICE=int(os.environ.get("PRICE_TOMAN", "10000")),
    STREAM_MAX_AGE=4 * 3600,
    MEDIA=str(MEDIA),
)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "auth.login"
login_manager.login_message = "برای تماشای فیلم ابتدا وارد شوید."
login_manager.login_message_category = "warn"
csrf = CSRFProtect(app)
limiter = Limiter(key_func=get_remote_address, app=app, default_limits=[])


# ---------------- مدل‌ها ----------------

class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(16), default="pending", nullable=False)
    note = db.Column(db.String(255), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    approved_at = db.Column(db.DateTime)
    payments = db.relationship("Payment", backref="user", cascade="all, delete-orphan")

    def set_password(self, raw):
        self.password_hash = generate_password_hash(raw, method="pbkdf2:sha256:600000")

    def check_password(self, raw):
        return check_password_hash(self.password_hash, raw)

    @property
    def member(self):
        return self.status == "active"


class Category(db.Model):
    __tablename__ = "categories"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(40), unique=True, nullable=False)
    slug = db.Column(db.String(40), unique=True, nullable=False)
    movies = db.relationship("Movie", backref="category")


class Movie(db.Model):
    __tablename__ = "movies"
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    slug = db.Column(db.String(160), unique=True, nullable=False, index=True)
    description = db.Column(db.Text, default="")
    year = db.Column(db.Integer)
    duration = db.Column(db.Integer)
    quality = db.Column(db.String(8), default="HD")
    rating = db.Column(db.Float, default=0.0)
    category_id = db.Column(db.Integer, db.ForeignKey("categories.id"))
    poster = db.Column(db.String(64))
    video = db.Column(db.String(64))
    featured = db.Column(db.Boolean, default=False)
    published = db.Column(db.Boolean, default=True)
    views = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Payment(db.Model):
    __tablename__ = "payments"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    amount = db.Column(db.Integer, nullable=False)
    code = db.Column(db.String(40), unique=True, nullable=False)
    receipt = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(16), default="pending")
    admin_note = db.Column(db.String(255), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


# ---------------- کمکی‌ها ----------------

def slugify(text):
    t = unicodedata.normalize("NFKC", text).strip().lower()
    t = re.sub(r"[^\w\u0600-\u06FF\- ]+", "", t)
    t = re.sub(r"\s+", "-", t)
    return re.sub(r"-{2,}", "-", t).strip("-")[:90] or "film"


def unique_slug(text, skip=None):
    base = slugify(text)
    s, n = base, 2
    while True:
        q = Movie.query.filter_by(slug=s)
        if skip:
            q = q.filter(Movie.id != skip)
        if not q.first():
            return s
        s = f"{base}-{n}"
        n += 1


IMG_SIGS = [(b"\xff\xd8\xff", ".jpg"), (b"\x89PNG\r\n\x1a\n", ".png"),
            (b"GIF87a", ".gif"), (b"GIF89a", ".gif")]


def sniff(head):
    for sig, ext in IMG_SIGS:
        if head.startswith(sig):
            return ext
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return ".webp"
    if head[4:8] == b"ftyp":
        return ".mp4"
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return ".webm"
    return None


def store(file, folder, fallback, limit):
    head = file.stream.read(32)
    file.stream.seek(0)
    if not head:
        raise ValueError("فایل خالی است.")
    name = secrets.token_hex(16) + (sniff(head) or fallback)
    file.save(folder / name)
    if (folder / name).stat().st_size > limit:
        (folder / name).unlink(missing_ok=True)
        raise ValueError("حجم فایل زیاد است.")
    return name


def drop(folder, name):
    if name:
        (folder / name).unlink(missing_ok=True)


def ser():
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="stream")


def is_admin():
    if not session.get("admin"):
        return False
    ts = session.get("admin_ts")
    if not ts or datetime.utcnow() - datetime.fromisoformat(ts) > timedelta(hours=app.config["ADMIN_HOURS"]):
        session.pop("admin", None)
        return False
    session["admin_ts"] = datetime.utcnow().isoformat()
    return True


def admin_required(view):
    @wraps(view)
    def w(*a, **kw):
        if not is_admin():
            return redirect(url_for("admin.login", next=request.path))
        return view(*a, **kw)
    return w


def can_watch():
    return is_admin() or (current_user.is_authenticated and current_user.member)


@app.context_processor
def inject():
    return dict(cfg=app.config, admin_logged=is_admin(), cats=Category.query.order_by(Category.name).all())


# ---------------- صفحات عمومی ----------------

@app.get("/")
def index():
    pub = Movie.query.filter_by(published=True)
    hero = pub.filter_by(featured=True).order_by(Movie.created_at.desc()).first() \
        or pub.order_by(Movie.created_at.desc()).first()
    return render_template("index.html", hero=hero,
                           latest=pub.order_by(Movie.created_at.desc()).limit(14).all(),
                           popular=pub.order_by(Movie.views.desc()).limit(14).all())


@app.get("/search")
def search():
    q = (request.args.get("q") or "").strip()[:60]
    res = []
    if q:
        like = f"%{q}%"
        res = Movie.query.filter(Movie.published.is_(True),
                                 db.or_(Movie.title.ilike(like), Movie.description.ilike(like))).all()
    return render_template("listing.html", heading=f"نتایج «{q}»" if q else "جست‌وجو", movies=res)


@app.get("/c/<slug>")
def category(slug):
    c = Category.query.filter_by(slug=slug).first_or_404()
    return render_template("listing.html", heading=c.name,
                           movies=[m for m in c.movies if m.published])


@app.get("/m/<slug>")
def movie(slug):
    m = Movie.query.filter_by(slug=slug, published=True).first_or_404()
    m.views += 1
    db.session.commit()
    token = None
    if can_watch() and m.video:
        token = ser().dumps({"m": m.id, "u": "admin" if is_admin() else current_user.id})
    return render_template("movie.html", m=m, token=token, watch=can_watch(),
                           related=Movie.query.filter(Movie.published.is_(True), Movie.id != m.id,
                                                      Movie.category_id == m.category_id).limit(10).all())


@app.get("/poster/<name>")
def poster(name):
    p = POSTERS / name
    if not p.is_file():
        abort(404)
    return send_file(p, max_age=604800, conditional=True)


@app.get("/stream/<int:mid>")
def stream(mid):
    m = db.session.get(Movie, mid) or abort(404)
    if not m.video:
        abort(404)
    if is_admin():
        viewer = "admin"
    else:
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login", next=request.path))
        if not current_user.member:
            abort(403)
        viewer = current_user.id
    try:
        data = ser().loads(request.args.get("t", ""), max_age=app.config["STREAM_MAX_AGE"])
    except (BadSignature, SignatureExpired):
        abort(403)
    if data.get("m") != m.id or data.get("u") != viewer:
        abort(403)
    path = VIDEOS / m.video
    if not path.is_file():
        abort(404)
    return send_file(path, conditional=True, max_age=0)


# ---------------- حساب کاربری ----------------

auth = Blueprint("auth", __name__, url_prefix="/account")
USER_RE = re.compile(r"^[A-Za-z0-9_\u0600-\u06FF]{3,32}$")


@auth.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("auth.account"))
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        c = request.form.get("confirm") or ""
        if not USER_RE.match(u):
            flash("نام کاربری ۳ تا ۳۲ کاراکتر، فقط حرف/عدد.", "err")
        elif len(p) < 8:
            flash("رمز حداقل ۸ کاراکتر.", "err")
        elif p != c:
            flash("تکرار رمز یکسان نیست.", "err")
        elif User.query.filter_by(username=u).first():
            flash("این نام کاربری گرفته شده.", "err")
        else:
            user = User(username=u, status="pending")
            user.set_password(p)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            flash("حساب ساخته شد. رسید پرداخت را آپلود کن.", "ok")
            return redirect(url_for("auth.account"))
    return render_template("register.html")


@auth.route("/login", methods=["GET", "POST"])
@limiter.limit("8 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.account"))
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        user = User.query.filter_by(username=u).first()
        if user and user.check_password(p):
            login_user(user, remember=True)
            nxt = request.form.get("next") or ""
            return redirect(nxt if nxt.startswith("/") else url_for("auth.account"))
        flash("نام کاربری یا رمز اشتباه است.", "err")
    return render_template("login.html", nxt=request.args.get("next", ""))


@auth.get("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("index"))


@auth.get("/")
@login_required
def account():
    return render_template("account.html", payments=current_user.payments)


@auth.post("/pay")
@login_required
@limiter.limit("10 per hour", methods=["POST"])
def pay():
    if current_user.member:
        return redirect(url_for("auth.account"))
    code = (request.form.get("code") or "").strip()
    f = request.files.get("receipt")
    if not re.match(r"^[0-9A-Za-z\-]{4,40}$", code):
        flash("شماره پیگیری نامعتبر است.", "err")
    elif Payment.query.filter_by(code=code).first():
        flash("این کد پیگیری قبلاً ثبت شده.", "err")
    elif not f or not f.filename:
        flash("تصویر رسید را انتخاب کن.", "err")
    else:
        try:
            name = store(f, RECEIPTS, ".jpg", 5 * 1024 * 1024)
        except ValueError as e:
            flash(str(e), "err")
            return redirect(url_for("auth.account"))
        db.session.add(Payment(user_id=current_user.id, amount=app.config["PRICE"],
                               code=code, receipt=name))
        current_user.status = "pending"
        db.session.commit()
        flash("رسید ثبت شد؛ منتظر تأیید مدیر باش.", "ok")
    return redirect(url_for("auth.account"))


@auth.get("/receipt/<int:pid>")
@login_required
def receipt(pid):
    p = db.session.get(Payment, pid) or abort(404)
    if p.user_id != current_user.id:
        abort(403)
    return send_file(RECEIPTS / p.receipt)


app.register_blueprint(auth)


# ---------------- پنل مدیریت ----------------

admin = Blueprint("admin", __name__, url_prefix="/" + ADMIN_PATH)


@admin.route("/login", methods=["GET", "POST"])
@limiter.limit("6 per minute", methods=["POST"])
def login():
    if is_admin():
        return redirect(url_for("admin.dash"))
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        hashed = app.config["ADMIN_PASSWORD_HASH"]
        ok = check_password_hash(hashed, p) if hashed else p == app.config["ADMIN_PASSWORD"]
        if u == app.config["ADMIN_USERNAME"] and ok:
            session.clear()
            session["admin"] = True
            session["admin_ts"] = datetime.utcnow().isoformat()
            session.permanent = True
            nxt = request.form.get("next") or ""
            return redirect(nxt if nxt.startswith("/") else url_for("admin.dash"))
        flash("اطلاعات مدیر نادرست است.", "err")
    return render_template("admin/login.html", nxt=request.args.get("next", ""))


@admin.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("admin.login"))


@admin.get("/")
@admin_required
def dash():
    return render_template("admin/dash.html",
                           users=User.query.count(),
                           pending=User.query.filter_by(status="pending").count(),
                           active=User.query.filter_by(status="active").count(),
                           movies=Movie.query.count(),
                           pays=Payment.query.filter_by(status="pending").count())


@admin.get("/movies")
@admin_required
def movies():
    q = (request.args.get("q") or "").strip()
    query = Movie.query
    if q:
        query = query.filter(Movie.title.ilike(f"%{q}%"))
    return render_template("admin/movies.html", movies=query.order_by(Movie.created_at.desc()).all(), q=q)


@admin.route("/movies/new", methods=["GET", "POST"])
@admin_required
def movie_new():
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        if not title:
            flash("عنوان الزامی است.", "err")
            return render_template("admin/form.html", m=None)
        poster_f, video_f = request.files.get("poster"), request.files.get("video")
        try:
            poster_name = store(poster_f, POSTERS, ".jpg", 5 * 1024 * 1024) if poster_f and poster_f.filename else None
            video_name = store(video_f, VIDEOS, ".mp4", app.config["MAX_CONTENT_LENGTH"]) if video_f and video_f.filename else None
        except ValueError as e:
            flash(str(e), "err")
            return render_template("admin/form.html", m=None)
        m = Movie(title=title, slug=unique_slug(title),
                  description=(request.form.get("description") or "").strip(),
                  year=request.form.get("year") or None,
                  duration=request.form.get("duration") or None,
                  quality=request.form.get("quality") or "HD",
                  rating=float(request.form.get("rating") or 0),
                  category_id=request.form.get("category_id") or None,
                  poster=poster_name, video=video_name,
                  featured=bool(request.form.get("featured")),
                  published=bool(request.form.get("published")))
        db.session.add(m)
        db.session.commit()
        flash("فیلم اضافه شد.", "ok")
        return redirect(url_for("admin.movies"))
    return render_template("admin/form.html", m=None)


@admin.route("/movies/<int:mid>/edit", methods=["GET", "POST"])
@admin_required
def movie_edit(mid):
    m = db.session.get(Movie, mid) or abort(404)
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        if not title:
            flash("عنوان الزامی است.", "err")
            return render_template("admin/form.html", m=m)
        pf, vf = request.files.get("poster"), request.files.get("video")
        try:
            if pf and pf.filename:
                drop(POSTERS, m.poster)
                m.poster = store(pf, POSTERS, ".jpg", 5 * 1024 * 1024)
            if vf and vf.filename:
                drop(VIDEOS, m.video)
                m.video = store(vf, VIDEOS, ".mp4", app.config["MAX_CONTENT_LENGTH"])
        except ValueError as e:
            flash(str(e), "err")
            return render_template("admin/form.html", m=m)
        m.title = title
        m.slug = unique_slug(title, skip=m.id)
        m.description = (request.form.get("description") or "").strip()
        m.year = request.form.get("year") or None
        m.duration = request.form.get("duration") or None
        m.quality = request.form.get("quality") or "HD"
        m.rating = float(request.form.get("rating") or 0)
        m.category_id = request.form.get("category_id") or None
        m.featured = bool(request.form.get("featured"))
        m.published = bool(request.form.get("published"))
        db.session.commit()
        flash("ویرایش شد.", "ok")
        return redirect(url_for("admin.movies"))
    return render_template("admin/form.html", m=m)


@admin.post("/movies/<int:mid>/delete")
@admin_required
def movie_delete(mid):
    m = db.session.get(Movie, mid) or abort(404)
    drop(POSTERS, m.poster)
    drop(VIDEOS, m.video)
    db.session.delete(m)
    db.session.commit()
    flash("حذف شد.", "ok")
    return redirect(url_for("admin.movies"))


@admin.get("/members")
@admin_required
def members():
    st = request.args.get("status", "")
    q = (request.args.get("q") or "").strip()
    query = User.query
    if st in ("pending", "active", "rejected"):
        query = query.filter_by(status=st)
    if q:
        query = query.filter(User.username.ilike(f"%{q}%"))
    return render_template("admin/members.html", users=query.order_by(User.created_at.desc()).all(), st=st, q=q)


@admin.get("/members/<int:uid>")
@admin_required
def member(uid):
    return render_template("admin/member.html", u=db.session.get(User, uid) or abort(404))


@admin.post("/members/<int:uid>/status")
@admin_required
def member_status(uid):
    u = db.session.get(User, uid) or abort(404)
    s = request.form.get("status")
    if s in ("pending", "active", "rejected"):
        u.status = s
        u.note = (request.form.get("note") or "")[:255]
        if s == "active":
            u.approved_at = datetime.utcnow()
            for p in u.payments:
                p.status = "approved"
        db.session.commit()
        flash("وضعیت ذخیره شد.", "ok")
    return redirect(url_for("admin.member", uid=u.id))


@admin.get("/receipt/<int:pid>")
@admin_required
def receipt(pid):
    p = db.session.get(Payment, pid) or abort(404)
    return send_file(RECEIPTS / p.receipt)


@admin.post("/pay/<int:pid>/<action>")
@admin_required
def pay_review(pid, action):
    p = db.session.get(Payment, pid) or abort(404)
    p.status = "approved" if action == "approve" else "rejected"
    p.admin_note = (request.form.get("note") or "")[:255]
    p.user.status = "active" if action == "approve" else "rejected"
    if action == "approve":
        p.user.approved_at = datetime.utcnow()
    db.session.commit()
    flash("بررسی ثبت شد.", "ok")
    return redirect(url_for("admin.member", uid=p.user_id))


app.register_blueprint(admin)


# ---------------- خطاها و اجرا ----------------

@app.errorhandler(403)
def e403(e):
    return render_template("errors.html", code=403, msg="دسترسی مجاز نیست."), 403


@app.errorhandler(404)
def e404(e):
    return render_template("errors.html", code=404, msg="صفحه پیدا نشد."), 404


@app.errorhandler(413)
def e413(e):
    return render_template("errors.html", code=413, msg="حجم فایل بیش از حد مجاز."), 413


@app.errorhandler(429)
def e429(e):
    return render_template("errors.html", code=429, msg="تلاش زیاد؛ کمی صبر کن."), 429


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
