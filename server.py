"""FTCL server: SQLite state, administrator sessions, optimistic revision checks.
Run: set FTCL_ADMIN_PASSWORD (12+ chars), then python server.py.
For public deployment put behind HTTPS reverse proxy and set FTCL_SECURE_COOKIE=1.
"""
import os, json, sqlite3, secrets, hmac, hashlib, time, threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parent
DB=Path(os.environ.get('FTCL_DB',str(ROOT/'ftcl.sqlite3')))
PASSWORD=os.environ.get('FTCL_ADMIN_PASSWORD','')
if len(PASSWORD)<12: raise SystemExit('Set FTCL_ADMIN_PASSWORD to a strong password of at least 12 characters.')
SALT=secrets.token_bytes(32)
HASH=hashlib.pbkdf2_hmac('sha256',PASSWORD.encode(),SALT,300000)
del PASSWORD
SECURE=os.environ.get('FTCL_SECURE_COOKIE')=='1'
SESSIONS={}; ATTEMPTS={}; LOCK=threading.Lock(); TTL=8*3600; LIMIT=12*1024*1024
with sqlite3.connect(DB) as c:
    c.execute('CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, data TEXT)')
    c.execute('INSERT OR IGNORE INTO state VALUES (1,0,NULL)')

def valid(d):
    if not isinstance(d,dict): return False
    try:
        for k in ('clubs','players','transfers','news','rumors','seasons','audit','clubHistory'):
            if k in ('clubs','players','transfers') or k in d:
                if not isinstance(d[k],list) or len(d[k])>50000 or any(not isinstance(x,dict) for x in d[k]):return False
        for k in ('clubs','players','transfers','news','rumors','seasons'):
            rows=d.get(k,[]); ids=[x.get('id') for x in rows]
            if any(type(x) is not int or x<=0 for x in ids) or len(set(ids))!=len(ids):return False
        clubs={x['id'] for x in d['clubs']}|{0}; players={x['id'] for x in d['players']}
        def number(x):return type(x) in (int,float) and 0<=x<=1e12
        def term_ok(p):
            if p is None:return True
            if not isinstance(p,dict):return False
            n=p.get('contractSeasons');loan=p.get('loan')
            return (n is None or type(n) is int and 1<=n<=9007199254740991) and (loan is None or term_ok(loan))
        for p in d['players']:
            if not term_ok(p):return False
            if p.get('club') not in clubs or not number(p.get('value')) or not isinstance(p.get('history'),list) or not all(number(x) for x in p['history']):return False
        for t in d['transfers']:
            if not term_ok(t.get('before')) or not term_ok(t.get('after')):return False
            if t.get('player') not in players or t.get('from') not in clubs or t.get('to') not in clubs or not number(t.get('fee')):return False
        return True
    except (TypeError,KeyError,ValueError):return False

class Handler(BaseHTTPRequestHandler):
    server_version='FTCL/0.3.5'
    def respond(self,status,payload,ctype='application/json; charset=utf-8',cookie=None):
        data=payload if isinstance(payload,bytes) else json.dumps(payload,ensure_ascii=False,allow_nan=False).encode()
        self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers();self.wfile.write(data)
    def token(self):
        try:
            c=SimpleCookie();c.load(self.headers.get('Cookie',''));return c['ftcl_session'].value if 'ftcl_session' in c else ''
        except Exception:return ''
    def auth(self):
        with LOCK:return SESSIONS.get(self.token(),0)>time.time()
    def cookie(self,t,age):return f'ftcl_session={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}'+('; Secure' if SECURE else '')
    def read_json(self):
        if self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError('JSON required')
        size=int(self.headers.get('Content-Length','0'))
        if not 0<size<=LIMIT:raise ValueError('Bad request size')
        return json.loads(self.rfile.read(size),parse_constant=lambda x: (_ for _ in ()).throw(ValueError('Invalid number')))
    def do_GET(self):
        p=urlsplit(self.path).path
        if p in ('/','/index.html'):return self.respond(200,(ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        if p=='/api/state':
            with sqlite3.connect(DB) as c:rev,data=c.execute('SELECT revision,data FROM state WHERE id=1').fetchone()
            return self.respond(200,{'revision':rev,'data':json.loads(data) if data else None,'authorized':self.auth()})
        self.respond(404,{'error':'Not found'})
    def do_POST(self):
        p=urlsplit(self.path).path
        try:d=self.read_json()
        except (ValueError,TypeError):return self.respond(400,{'error':'Bad JSON'})
        if p=='/api/login':
            now=time.time();ip=self.client_address[0];pw=d.get('password','') if isinstance(d,dict) else ''
            if not isinstance(pw,str) or len(pw)>1024:return self.respond(400,{'error':'Invalid password'})
            with LOCK:
                times=[x for x in ATTEMPTS.get(ip,[]) if now-x<300]
                if len(times)>=8:return self.respond(429,{'error':'Rate limit'})
                ATTEMPTS[ip]=times+[now]
            good=hmac.compare_digest(HASH,hashlib.pbkdf2_hmac('sha256',pw.encode(),SALT,300000))
            if not good:return self.respond(401,{'error':'Unauthorized'})
            t=secrets.token_urlsafe(32)
            with LOCK:
                for k,v in list(SESSIONS.items()):
                    if v<=now:SESSIONS.pop(k,None)
                SESSIONS.pop(self.token(),None);SESSIONS[t]=now+TTL;ATTEMPTS.pop(ip,None)
            return self.respond(200,{'ok':True},cookie=self.cookie(t,TTL))
        if p=='/api/logout':
            with LOCK:SESSIONS.pop(self.token(),None)
            return self.respond(200,{'ok':True},cookie=self.cookie('',0))
        self.respond(404,{'error':'Not found'})
    def do_PUT(self):
        if urlsplit(self.path).path!='/api/state':return self.respond(404,{'error':'Not found'})
        if not self.auth():return self.respond(401,{'error':'Unauthorized'})
        try:
            j=self.read_json();rev=j['revision'];data=j['data']
            if type(rev) is not int or not valid(data):raise ValueError('Invalid state')
            raw=json.dumps(data,ensure_ascii=False,allow_nan=False)
        except (ValueError,KeyError,TypeError):return self.respond(400,{'error':'Invalid state'})
        with sqlite3.connect(DB,timeout=10) as c:
            cur=c.execute('UPDATE state SET revision=revision+1,data=? WHERE id=1 AND revision=?',(raw,rev))
            if cur.rowcount!=1:return self.respond(409,{'error':'Revision conflict'})
        return self.respond(200,{'revision':rev+1})

if __name__=='__main__':
    host=os.environ.get('FTCL_HOST','127.0.0.1');port=int(os.environ.get('PORT','8000'))
    print(f'FTCL: http://{host}:{port}',flush=True)
    ThreadingHTTPServer((host,port),Handler).serve_forever()
