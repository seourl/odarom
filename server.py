# -*- coding: utf-8 -*-
# «Отдам даром» — сервер (Flask + SQLite). Один файл, зависимости: flask, pillow
#
# Запуск локально:    python server.py            -> http://localhost:8000
# На хостинге (WSGI): from server import app as application
#
# Почта для сброса пароля — впишите данные ящика прямо здесь ИЛИ задайте переменные окружения:
#   EMAIL_LOGIN, EMAIL_PASSWORD, EMAIL_HOST (по умолчанию smtp.yandex.ru), EMAIL_PORT (465)
# Для Яндекса: включите в почте «пароли приложений» и используйте его вместо обычного пароля.
# Список администраторов через запятую в переменной окружения ADMIN_EMAILS (первые зарегистрированный — админ автоматически).
import base64, hashlib, hmac, io, os, re, secrets, smtplib, sqlite3, time
from email.message import EmailMessage
from flask import Flask, request, jsonify, send_file, abort

BASE   = os.path.dirname(os.path.abspath(__file__))
DB     = os.path.join(BASE, 'odarom.db')
EMAIL_LOGIN = os.environ.get('EMAIL_LOGIN', '')       # <-- впишите почту-отправителя
EMAIL_PASSWORD = os.environ.get('EMAIL_PASSWORD', '') # <-- пароль приложения
EMAIL_HOST = os.environ.get('EMAIL_HOST', 'smtp.yandex.ru')
EMAIL_PORT = int(os.environ.get('EMAIL_PORT', '465'))
EMAIL_FROM = os.environ.get('EMAIL_FROM', EMAIL_LOGIN)
ADMIN_EMAILS = set(filter(None, os.environ.get('ADMIN_EMAILS', '').split(',')))

app = Flask(__name__, static_folder=None)
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024

# ---------- ключи ----------
def _keyfile(name):
    if not os.path.exists(name):
        with open(name, 'wb') as f:
            f.write(secrets.token_bytes(32))
        try: os.chmod(name, 0o600)
        except OSError: pass
    with open(name, 'rb') as f:
        return f.read()
SECRET    = _keyfile(os.path.join(BASE, 'secret.key'))   # подписи капчи и кодов
PHONE_KEY = _keyfile(os.path.join(BASE, 'phone.key'))    # шифрование телефонов

# ---------- база ----------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL, salt TEXT NOT NULL, city TEXT DEFAULT '', contact TEXT DEFAULT '',
  phone_enc TEXT DEFAULT '', is_admin INTEGER DEFAULT 0, created INTEGER);
CREATE TABLE IF NOT EXISTS tokens(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER, exp INTEGER);
CREATE TABLE IF NOT EXISTS items(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
  title TEXT, descr TEXT, category TEXT, mode TEXT, city TEXT, contact TEXT,
  district TEXT, addr TEXT, lat REAL, lng REAL, created INTEGER);
CREATE TABLE IF NOT EXISTS photos(
  id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, name TEXT UNIQUE, data BLOB);
CREATE TABLE IF NOT EXISTS chat(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, text TEXT NOT NULL, created INTEGER);
CREATE TABLE IF NOT EXISTS resets(
  email TEXT, code_hash TEXT, exp INTEGER);
CREATE INDEX IF NOT EXISTS ix_items_created ON items(created DESC);
CREATE INDEX IF NOT EXISTS ix_chat_id ON chat(id);
"""
def db():
    c = sqlite3.connect(DB, timeout=20)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA journal_mode=WAL')
    c.execute('PRAGMA busy_timeout=15000')
    return c
_d = db(); _d.executescript(SCHEMA); _d.commit(); _d.close()

# ---------- утилиты ----------
def _xor(key, nonce, data):
    out, ctr = bytearray(), 0
    while len(out) < len(data):
        out.extend(hmac.new(key, nonce + ctr.to_bytes(8, 'big'), hashlib.sha256).digest()); ctr += 1
    return bytes(a ^ b for a, b in zip(out, data))

def enc_phone(s):
    if not s: return ''
    nonce = secrets.token_bytes(8)
    return base64.b64encode(nonce + _xor(PHONE_KEY, nonce, s.encode())).decode()

def dec_phone(b):
    if not b: return ''
    try:
        raw = base64.b64decode(b)
        return _xor(PHONE_KEY, raw[:8], raw[8:]).decode()
    except Exception:
        return ''

def pbkdf2(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 120_000).hex()

def new_salt(): return secrets.token_hex(16)

def cap_issue():
    a, b = 2 + secrets.randbelow(9), 2 + secrets.randbelow(9)
    msg = ('%d|%d' % (a + b, int(time.time()) + 600)).encode()
    tok = base64.urlsafe_b64encode(msg + b'|' + hmac.new(SECRET, msg, hashlib.sha256).digest()).decode()
    return {'q': '%d + %d' % (a, b), 'token': tok}

def cap_check(token, answer):
    try:
        raw = base64.urlsafe_b64decode(token.encode())
        msg, sig = raw.rsplit(b'|', 1)
        if not hmac.compare_digest(hmac.new(SECRET, msg, hashlib.sha256).digest(), sig): return False
        ans, exp = msg.decode().split('|')
        if int(exp) < time.time(): return False
        return str(answer).strip() == ans
    except Exception:
        return False

_RATES = {}
def rate(key, limit, window):
    now = time.time()
    lst = [t for t in _RATES.get(key, ()) if t > now - window]
    if len(lst) >= limit: return False
    lst.append(now); _RATES[key] = lst; return True

def ip(): return request.headers.get('X-Forwarded-For', request.remote_addr or '?').split(',')[0].strip()

def user_by_token(tok):
    if not tok: return None
    h = hashlib.sha256(tok.encode()).hexdigest()
    d = db()
    r = d.execute("SELECT u.*, u.id AS uid FROM users u JOIN tokens t ON t.user_id=u.id WHERE t.token_hash=? AND t.exp>?",
                  (h, int(time.time()))).fetchone()
    d.close()
    return r

def user_json(r):
    if not r: return None
    return {'id': r['id'], 'name': r['name'], 'email': r['email'], 'city': r['city'],
            'contact': r['contact'], 'phone': dec_phone(r['phone_enc']), 'is_admin': bool(r['is_admin'])}

def item_json(it, author):
    return {'id': it['id'], 'user_id': it['user_id'], 'user': author, 'title': it['title'], 'desc': it['descr'],
            'category': it['category'], 'mode': it['mode'], 'city': it['city'], 'contact': it['contact'],
            'district': it['district'], 'addr': it['addr'], 'lat': it['lat'], 'lng': it['lng'], 'created': it['created']}

def issue_token(uid):
    tok = secrets.token_urlsafe(32)
    d = db()
    d.execute('INSERT INTO tokens(token_hash,user_id,created,exp) VALUES(?,?,?,?)',
              (hashlib.sha256(tok.encode()).hexdigest(), uid, int(time.time()), int(time.time()) + 30 * 86400))
    d.commit(); d.close()
    return tok

def bad(msg, code=400): return jsonify({'error': msg}), code

def need_user():
    return user_by_token(request.headers.get('Authorization', '').replace('Bearer ', '').strip())

# ---------- статика и служебное ----------
@app.get('/api/health')
def health(): return jsonify({'ok': True})

@app.get('/api/captcha')
def captcha():
    if not rate('cap:' + ip(), 30, 60): return bad('Слишком часто', 429)
    return jsonify(cap_issue())

def _find(*names):
    for n in names:
        p = os.path.join(BASE, n)
        if os.path.exists(p): return p
    return None

@app.get('/')
@app.get('/odarom.html')
def root():
    p = _find('odarom.html', 'odarom-v13.html', 'odarom-v12.html', 'odarom-v11.html')
    if p: return send_file(p)
    import glob as _g
    c = sorted(_g.glob(os.path.join(BASE, 'odarom-v*.html')))
    return send_file(c[-1]) if c else abort(404)

@app.get('/sw.js')
def sw():
    p = _find('odarom-sw.js', 'odarom-sw-v13.js', 'odarom-sw-v12.js')
    return send_file(p, mimetype='application/javascript') if p else abort(404)

@app.get('/manifest.json')
def manifest(): return send_file(os.path.join(BASE, 'manifest.json'), mimetype='application/manifest+json')

@app.get('/favicon.ico')
def fav():
    try: return send_file(os.path.join(BASE, 'icons', 'icon-192.png'))
    except Exception: abort(404)

@app.get('/icons/<path:p>')
def icon(p):
    return send_file(os.path.join(BASE, 'icons', p))

@app.get('/photo/<name>')
def photo(name):
    d = db()
    r = d.execute('SELECT data FROM photos WHERE name=?', (name,)).fetchone()
    d.close()
    if not r: abort(404)
    resp = send_file(io.BytesIO(r['data']), mimetype='image/jpeg', conditional=False)
    resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    return resp

@app.get('/privacy-policy.html')
def privacy():
    p = os.path.join(BASE, 'privacy-policy.html')
    if os.path.exists(p): return send_file(p)
    abort(404)

@app.after_request
def hdrs(resp):
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com; "
        "img-src 'self' data: blob: https://*.basemaps.cartocdn.com https://tile.openstreetmap.org; "
        "connect-src 'self' https://*.basemaps.cartocdn.com https://tile.openstreetmap.org https://nominatim.openstreetmap.org; "
        "font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'")
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['X-Frame-Options'] = 'DENY'
    return resp

# ---------- регистрация и вход ----------
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]{2,}$')

def _back(uid):
    d = db(); r = d.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone(); d.close(); return r

@app.post('/api/register')
def register():
    j = request.get_json(silent=True) or {}
    name, email, pw = (j.get('name') or '').strip(), (j.get('email') or '').strip().lower(), j.get('pass') or ''
    city, contact, phone = (j.get('city') or '').strip(), (j.get('contact') or '').strip(), (j.get('phone') or '').strip()
    if not (2 <= len(name) <= 40): return bad('Имя: от 2 до 40 символов')
    if not EMAIL_RE.match(email): return bad('Похоже, почта написана с ошибкой')
    if len(pw) < 4: return bad('Пароль: от 4 символов')
    if len(city) > 60 or len(contact) > 100 or len(phone) > 20: return bad('Слишком длинные данные')
    if not cap_check(j.get('capToken') or '', j.get('capAnswer') or ''): return bad('Неверный ответ на проверку')
    if not rate('reg:' + ip(), 10, 3600): return bad('Слишком много попыток, попробуйте позже', 429)
    salt = new_salt()
    d = db()
    first = not d.execute('SELECT 1 FROM users LIMIT 1').fetchone()
    try:
        cur = d.execute('INSERT INTO users(name,email,pass_hash,salt,city,contact,phone_enc,is_admin,created) VALUES(?,?,?,?,?,?,?,?,?)',
                        (name, email, pbkdf2(pw, salt), salt, city, contact, enc_phone(phone),
                         1 if (first or email in ADMIN_EMAILS) else 0, int(time.time())))
        uid = cur.lastrowid; d.commit()
    except sqlite3.IntegrityError:
        d.close(); return bad('Такая почта уже зарегистрирована', 409)
    d.close()
    return jsonify({'token': issue_token(uid), 'user': user_json(_back(uid))})

@app.post('/api/login')
def login():
    j = request.get_json(silent=True) or {}
    email, pw = (j.get('email') or '').strip().lower(), j.get('pass') or ''
    if not rate('log:' + ip(), 10, 3600): return bad('Слишком много попыток, подождите час', 429)
    d = db()
    r = d.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
    ok = r and hmac.compare_digest(pbkdf2(pw, r['salt']), r['pass_hash'])
    d.close()
    if not ok: return bad('Неверная почта или пароль', 401)
    return jsonify({'token': issue_token(r['id']), 'user': user_json(r)})

@app.get('/api/me')
def me():
    r = need_user()
    if not r: return bad('Войдите заново', 401)
    return jsonify(user_json(r))

@app.post('/api/logout')
def logout():
    tok = request.headers.get('Authorization', '').replace('Bearer ', '').strip()
    if tok:
        d = db(); d.execute('DELETE FROM tokens WHERE token_hash=?', (hashlib.sha256(tok.encode()).hexdigest(),)); d.commit(); d.close()
    return jsonify({'ok': True})

# ---------- смена и восстановление пароля ----------
@app.post('/api/passwd')
def passwd():
    r = need_user()
    if not r: return bad('Войдите заново', 401)
    j = request.get_json(silent=True) or {}
    cur, nxt = j.get('current') or '', j.get('next') or ''
    if len(nxt) < 4: return bad('Новый пароль: от 4 символов')
    if not hmac.compare_digest(pbkdf2(cur, r['salt']), r['pass_hash']): return bad('Текущий пароль неверен', 403)
    tok_now = hashlib.sha256(request.headers.get('Authorization', '').replace('Bearer ', '').strip().encode()).hexdigest()
    d = db()
    d.execute('UPDATE users SET pass_hash=?, salt=? WHERE id=?', (pbkdf2(nxt, new_salt()), new_salt(), r['id']))
    d.execute('DELETE FROM tokens WHERE user_id=? AND token_hash<>?', (r['id'], tok_now))
    d.commit(); d.close()
    return jsonify({'ok': True})

def send_code(to, code):
    if not (EMAIL_LOGIN and EMAIL_PASSWORD):
        raise RuntimeError('Почтовая отправка не настроена: впишите EMAIL_LOGIN и EMAIL_PASSWORD в начале server.py')
    m = EmailMessage()
    m['From'], m['To'], m['Subject'] = EMAIL_FROM, to, '«Отдам даром» — код восстановления'
    m.set_content('Ваш код: %s\n\nДействует 15 минут.\nЕсли это были не вы — просто проигнорируйте письмо.' % code)
    with smtplib.SMTP_SSL(EMAIL_HOST, EMAIL_PORT, timeout=20) as s:
        s.login(EMAIL_LOGIN, EMAIL_PASSWORD); s.send_message(m)

@app.post('/api/reset-req')
def reset_req():
    j = request.get_json(silent=True) or {}
    email = (j.get('email') or '').strip().lower()
    if not EMAIL_RE.match(email): return bad('Укажите почту')
    if not rate('rst:' + ip(), 5, 3600): return bad('Слишком часто, попробуйте позже', 429)
    d = db()
    if not d.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
        d.close(); return jsonify({'ok': True})  # не раскрываем, есть ли аккаунт
    code = '%06d' % secrets.randbelow(1000000)
    d.execute('DELETE FROM resets WHERE email=?', (email,))
    d.execute('INSERT INTO resets(email,code_hash,exp) VALUES(?,?,?)',
              (email, hashlib.sha256((code + SECRET.hex()).encode()).hexdigest(), int(time.time()) + 900))
    d.commit(); d.close()
    try: send_code(email, code)
    except Exception as e: return bad(str(e), 503)
    return jsonify({'ok': True})

@app.post('/api/reset-confirm')
def reset_confirm():
    j = request.get_json(silent=True) or {}
    email, code, pw = (j.get('email') or '').strip().lower(), (j.get('code') or '').strip(), j.get('pass') or ''
    if len(pw) < 4: return bad('Новый пароль: от 4 символов')
    if not rate('rstc:' + ip(), 10, 3600): return bad('Слишком часто', 429)
    d = db()
    r = d.execute('SELECT * FROM resets WHERE email=?', (email,)).fetchone()
    if not r or r['exp'] < time.time() or not hmac.compare_digest(hashlib.sha256((code + SECRET.hex()).encode()).hexdigest(), r['code_hash']):
        d.close(); return bad('Код неверен или устарел', 403)
    u = d.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
    if not u: d.close(); return bad('Аккаунт не найден', 404)
    d.execute('UPDATE users SET pass_hash=?, salt=? WHERE id=?', (pbkdf2(pw, new_salt()), new_salt(), u['id']))
    d.execute('DELETE FROM tokens WHERE user_id=?', (u['id'],))
    d.execute('DELETE FROM resets WHERE email=?', (email,))
    d.commit(); d.close()
    return jsonify({'ok': True})

# ---------- объявления ----------
def _f(v):
    try: return float(v)
    except (TypeError, ValueError): return None

def uuid_name(): return secrets.token_hex(12) + '.jpg'

@app.get('/api/items')
def items():
    d = db()
    rows = d.execute('SELECT i.*, u.name AS uname FROM items i JOIN users u ON u.id=i.user_id ORDER BY i.created DESC LIMIT 500').fetchall()
    d.close()
    return jsonify([item_json(it, it['uname']) for it in rows])

@app.post('/api/items')
def add_item():
    r = need_user()
    if not r: return bad('Войдите заново', 401)
    if not rate('add:' + str(r['id']), 20, 3600): return bad('Слишком много объявлений за час', 429)
    f = request.form
    title = (f.get('title') or '').strip()[:120]
    if len(title) < 2: return bad('Напишите, что отдаёте')
    lat, lng = _f(f.get('lat')), _f(f.get('lng'))
    if lat is not None and not (-90 < lat < 90): lat = None
    if lng is not None and not (-180 < lng < 180): lng = None
    vals = dict(user_id=r['id'], title=title, descr=(f.get('desc') or '').strip()[:2000],
                category=(f.get('category') or 'other')[:30], mode=(f.get('mode') or 'free')[:20],
                city=(f.get('city') or 'Челябинск').strip()[:60], contact=(f.get('contact') or '').strip()[:100],
                district=(f.get('district') or '').strip()[:60], addr=(f.get('addr') or '').strip()[:120],
                lat=lat, lng=lng, created=int(time.time() * 1000))
    from PIL import Image, ImageOps
    d = db()
    cur = d.execute('INSERT INTO items(user_id,title,descr,category,mode,city,contact,district,addr,lat,lng,created) VALUES(:user_id,:title,:descr,:category,:mode,:city,:contact,:district,:addr,:lat,:lng,:created)', vals)
    iid = cur.lastrowid
    for fs in request.files.getlist('photos')[:6]:
        try:
            im = ImageOps.exif_transpose(Image.open(fs.stream)).convert('RGB')
            w, h = im.size
            if max(w, h) > 1280:
                k = 1280 / max(w, h); im = im.resize((max(1, int(w * k)), max(1, int(h * k))))
            buf = io.BytesIO(); im.save(buf, 'JPEG', quality=82, optimize=True)
            d.execute('INSERT INTO photos(item_id,name,data) VALUES(?,?,?)', (iid, uuid_name(), buf.getvalue()))
        except Exception:
            continue
    d.commit()
    author = r['name']
    row = d.execute('SELECT i.*, u.name AS uname FROM items i JOIN users u ON u.id=i.user_id WHERE i.id=?', (iid,)).fetchone()
    d.close()
    return jsonify(item_json(row, author))

@app.delete('/api/items/<int:iid>')
def del_item(iid):
    r = need_user()
    if not r: return bad('Войдите заново', 401)
    d = db()
    it = d.execute('SELECT * FROM items WHERE id=?', (iid,)).fetchone()
    if not it: d.close(); return bad('Не найдено', 404)
    if it['user_id'] != r['id'] and not r['is_admin']: d.close(); return bad('Это не ваше объявление', 403)
    d.execute('DELETE FROM items WHERE id=?', (iid,))
    d.execute('DELETE FROM photos WHERE item_id=?', (iid,))
    d.commit(); d.close()
    return jsonify({'ok': True})

@app.get('/api/items/<int:iid>/phone')
def item_phone(iid):
    r = need_user()
    if not r: return bad('Войдите заново', 401)
    if not rate('tel:' + str(r['id']), 30, 3600): return bad('Слишком часто', 429)
    d = db()
    it = d.execute('SELECT user_id FROM items WHERE id=?', (iid,)).fetchone()
    if not it: d.close(); return bad('Не найдено', 404)
    u = d.execute('SELECT phone_enc FROM users WHERE id=?', (it['user_id'],)).fetchone()
    d.close()
    ph = dec_phone(u['phone_enc'])
    if not ph: return bad('Автор не указал телефон — напишите через контакт в объявлении', 404)
    return jsonify({'phone': ph})

# ---------- чат ----------
@app.get('/api/chat')
def chat_get():
    after = request.args.get('after', type=int) or 0
    d = db()
    rows = d.execute('SELECT c.id, c.user_id, u.name AS uname, c.text, c.created FROM chat c JOIN users u ON u.id=c.user_id WHERE c.id>? ORDER BY c.id DESC LIMIT 100', (after,)).fetchall()
    d.close()
    return jsonify({'msgs': [{'id': m['id'], 'user_id': m['user_id'], 'user': m['uname'], 'text': m['text'], 'created': m['created']} for m in reversed(rows)]})

@app.post('/api/chat')
def chat_post():
    r = need_user()
    if not r: return bad('Войдите, чтобы писать в чат', 401)
    if not rate('chat:' + str(r['id']), 30, 600): return bad('Слишком часто', 429)
    text = ((request.get_json(silent=True) or {}).get('text') or '').strip()[:500]
    if not text: return bad('Пустое сообщение')
    now = int(time.time() * 1000)
    d = db()
    cur = d.execute('INSERT INTO chat(user_id,text,created) VALUES(?,?,?)', (r['id'], text, now))
    mid = cur.lastrowid
    d.commit(); d.close()
    return jsonify({'msg': {'id': mid, 'user_id': r['id'], 'user': r['name'], 'text': text, 'created': now}})

@app.delete('/api/chat/<int:mid>')
def chat_del(mid):
    r = need_user()
    if not r: return bad('Войдите заново', 401)
    d = db()
    m = d.execute('SELECT user_id FROM chat WHERE id=?', (mid,)).fetchone()
    if not m: d.close(); return bad('Не найдено', 404)
    if m['user_id'] != r['id'] and not r['is_admin']: d.close(); return bad('Это не ваше сообщение', 403)
    d.execute('DELETE FROM chat WHERE id=?', (mid,)); d.commit(); d.close()
    return jsonify({'ok': True})

# ---------- админ ----------
@app.get('/api/admin/users')
def admin_users():
    r = need_user()
    if not r or not r['is_admin']: return bad('Только администратор', 403)
    d = db()
    rows = d.execute('SELECT u.*, (SELECT COUNT(*) FROM items i WHERE i.user_id=u.id) AS n FROM users u ORDER BY u.id').fetchall()
    d.close()
    return jsonify({'users': [{'id': u['id'], 'name': u['name'], 'email': u['email'], 'is_admin': bool(u['is_admin']), 'items': u['n']} for u in rows]})

@app.delete('/api/admin/users/<int:uid>')
def admin_del_user(uid):
    r = need_user()
    if not r or not r['is_admin']: return bad('Только администратор', 403)
    if uid == r['id']: return bad('Себя удалить нельзя')
    d = db()
    t = d.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not t: d.close(); return bad('Не найдено', 404)
    if t['is_admin']: d.close(); return bad('Аккаунты администраторов удалять нельзя')
    d.execute('DELETE FROM photos WHERE item_id IN (SELECT id FROM items WHERE user_id=?)', (uid,))
    d.execute('DELETE FROM items WHERE user_id=?', (uid,))
    d.execute('DELETE FROM chat WHERE user_id=?', (uid,))
    d.execute('DELETE FROM tokens WHERE user_id=?', (uid,))
    d.execute('DELETE FROM users WHERE id=?', (uid,))
    d.commit(); d.close()
    return jsonify({'ok': True})

if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.environ.get('PORT', '8000')))
