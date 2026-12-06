from flask import Flask, request, redirect, render_template_string, abort, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from io import BytesIO
import sqlite3, os, secrets, hmac
from datetime import date
from decimal import Decimal, ROUND_HALF_UP
app=Flask(__name__)
app.secret_key=os.environ.get('SECRET_KEY',secrets.token_hex(32))
DB=os.environ.get('PROVIDENCE_DB_PATH',os.path.join(os.path.dirname(__file__),'providence.db'))
os.makedirs(os.path.dirname(os.path.abspath(DB)),exist_ok=True)
def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
with db() as c:
 c.executescript('''CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, year INTEGER, address TEXT NOT NULL,hcp TEXT,scope TEXT,employee TEXT,due TEXT,status TEXT DEFAULT 'New',approval TEXT DEFAULT 'Pending',budget INTEGER,rate INTEGER,markup TEXT,billed INTEGER DEFAULT 0,qb TEXT DEFAULT ''); CREATE TABLE IF NOT EXISTS purchases(id INTEGER PRIMARY KEY,job INTEGER REFERENCES jobs(id),day TEXT,employee TEXT,store TEXT,amount INTEGER,receipt TEXT,card TEXT,reconciled INTEGER DEFAULT 0); CREATE TABLE IF NOT EXISTS labor(id INTEGER PRIMARY KEY,job INTEGER REFERENCES jobs(id),day TEXT,employee TEXT,hours TEXT);''')
with db() as c:
 c.executescript("""CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password TEXT NOT NULL,role TEXT NOT NULL); CREATE TABLE IF NOT EXISTS receipt_files(purchase INTEGER PRIMARY KEY REFERENCES purchases(id),data BLOB NOT NULL,mime TEXT NOT NULL);""")
 if 'active' not in [r['name'] for r in c.execute('PRAGMA table_info(users)')]: c.execute('ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1')
 c.execute("CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY,job INTEGER REFERENCES jobs(id),actor TEXT,amount INTEGER,reason TEXT,state TEXT DEFAULT 'Pending',at TEXT DEFAULT CURRENT_TIMESTAMP)")
 password=os.environ.get('PROVIDENCE_ADMIN_PASSWORD')
 if password:
  c.execute("INSERT OR IGNORE INTO users(username,password,role) VALUES(?,?,'admin')",('admin',generate_password_hash(password)))
  if os.environ.get('PROVIDENCE_RESET_ADMIN')=='1':
   c.execute("UPDATE users SET password=?,role='admin',active=1 WHERE username='admin'",(generate_password_hash(password),))
 c.execute("UPDATE users SET active=0 WHERE username IN ('office','maintenance')")

with db() as c:
 if 'authorized_on' not in [r['name'] for r in c.execute('PRAGMA table_info(jobs)')]: c.execute('ALTER TABLE jobs ADD COLUMN authorized_on TEXT')
 c.execute('CREATE TABLE IF NOT EXISTS approval_log(id INTEGER PRIMARY KEY,job INTEGER,at TEXT,actor TEXT,decision TEXT,budget INTEGER)')
with db() as c:
 c.execute("CREATE UNIQUE INDEX IF NOT EXISTS unique_hcp_job ON jobs(lower(trim(hcp))) WHERE trim(hcp)<>''")
app.config.update(MAX_CONTENT_LENGTH=12*1024*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY')=='1')
def cents(s):
 if not s.strip(): return None
 d=Decimal(s); assert d.is_finite() and d>=0; return int((d*100).quantize(Decimal('1'),rounding=ROUND_HALF_UP))
def num(s):
 if not s.strip(): return None
 d=Decimal(s); assert d.is_finite() and d>=0; return str(d)
def money(v): return '—' if v is None else f'${v/100:,.2f}'
def po(j): return f"PR-{j['year']}-{j['id']:04d}"
app.jinja_env.globals.update(money=money,po=po)
statuses=['New','Scheduled','In progress','On hold','Completed','Closed','Canceled']
@app.before_request
def protect():
 if request.endpoint=='hcp_event': return
 from flask import session
 if request.method=='POST' and not hmac.compare_digest(request.form.get('csrf',''),session.get('csrf','!')): abort(400)
 if 'csrf' not in session: session['csrf']=secrets.token_hex(24)
 if request.endpoint=='login': return
 if not session.get('role'): return redirect('/login')
 with db() as c: u=c.execute('SELECT * FROM users WHERE username=? AND active=1',(session.get('username'),)).fetchone()
 if not u: session.clear(); return redirect('/login')
 session['role']=u['role']
 if session['role']=='maintenance' and request.endpoint not in ('submit_receipt','logout','request_budget'): abort(403)
@app.post('/integrations/housecall-pro')
def hcp_event():
 from flask import jsonify
 token=os.environ.get('HCP_WEBHOOK_TOKEN','')
 if not token: abort(503)
 if not hmac.compare_digest(request.headers.get('Authorization','').encode(),('Bearer '+token).encode()): abort(401)
 data=request.get_json(silent=True)
 if not isinstance(data,dict): abort(400)
 event=data.get('event')
 def field(key,limit=500):
  value=data.get(key,'')
  if not isinstance(value,str) or len(value)>limit: abort(400)
  return value.strip()
 hcp=field('job_id',200); address=field('address'); scope=field('scope',4000); employee=field('employee'); due=field('due',10)
 if not hcp or event not in ('scheduled','finished'): abort(400)
 if due:
  try: date.fromisoformat(due)
  except ValueError: abort(400)
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  j=c.execute('SELECT * FROM jobs WHERE lower(trim(hcp))=lower(trim(?))',(hcp,)).fetchone()
  created=False
  if not j:
   if not address: abort(400,'Address required for new job')
   cur=c.execute('INSERT INTO jobs(year,address,hcp,scope,employee,due,status,approval) VALUES(?,?,?,?,?,?,?,?)',(date.today().year,address,hcp,scope or 'Review job scope',employee,due,'Completed' if event=='finished' else 'Scheduled','Pending'))
   j=c.execute('SELECT * FROM jobs WHERE id=?',(cur.lastrowid,)).fetchone(); created=True
  elif j['status'] not in ('Closed','Canceled'):
   status='Completed' if event=='finished' else ('Scheduled' if j['status'] in ('New','Scheduled') else j['status'])
   c.execute('UPDATE jobs SET status=?,due=CASE WHEN ?<>\'\' THEN ? ELSE due END WHERE id=?',(status,due,due,j['id']))
   j=c.execute('SELECT * FROM jobs WHERE id=?',(j['id'],)).fetchone()
  return jsonify(po=po(j),created=created,status=j['status'],approval=j['approval']),201 if created else 200

@app.route('/login',methods=['GET','POST'])
def login():
 if request.method=='POST':
  with db() as c: u=c.execute('SELECT * FROM users WHERE username=?',(request.form.get('username',''),)).fetchone()
  if not u or not u['active'] or not check_password_hash(u['password'],request.form.get('password','')): abort(403,'Invalid credentials')
  session.clear(); session.update(role=u['role'],username=u['username'],csrf=secrets.token_hex(24))
  return redirect('/receipts/new' if u['role']=='maintenance' else '/')
 return page('Sign in','<section><form method="post">'+CS+'<label>Username<input name="username" required></label><label>Password<input type="password" name="password" required></label><button>Sign in</button></form></section>')
@app.post('/logout')
def logout():
 session.clear(); return redirect('/login')
@app.route('/receipts/new',methods=['GET','POST'])
def submit_receipt():
 with db() as c:
  if request.method=='POST':
   f=request.form; upload=request.files.get('photo'); data=upload.read() if upload else b''
   mime='image/jpeg' if data.startswith(b'\xff\xd8\xff') else 'image/png' if data.startswith(b'\x89PNG\r\n\x1a\n') else 'application/pdf' if data.startswith(b'%PDF-') else None
   try:
    amount=cents(f['amount']); assert amount and f['store'].strip() and mime and len(data)<=10*1024*1024
    assert date.fromisoformat(f['day'])<=date.today(); assert len(f['card'])==4 and f['card'].isdigit()
    j=c.execute("SELECT * FROM jobs WHERE id=? AND status NOT IN ('Closed','Canceled') AND approval='Approved' AND authorized_on IS NOT NULL AND budget IS NOT NULL",(f['job'],)).fetchone(); assert j and f['day']>=j['authorized_on'][:10]
    if session['role']=='maintenance' and j['employee']!=session['username']: abort(403)
   except (ValueError,ArithmeticError,AssertionError): abort(400,'Invalid receipt or PO. Use JPEG, PNG or PDF up to 10 MB.')
   cur=c.execute('INSERT INTO purchases(job,day,employee,store,amount,receipt,card) VALUES(?,?,?,?,?,?,?)',(j['id'],f['day'],session['username'],f['store'],amount,'Uploaded receipt',f['card']))
   c.execute('INSERT INTO receipt_files VALUES(?,?,?)',(cur.lastrowid,data,mime))
   return redirect('/receipts/new?submitted=1')
  jobs=c.execute("SELECT jobs.*, COALESCE((SELECT SUM(amount) FROM purchases WHERE job=jobs.id),0) AS spent FROM jobs WHERE status NOT IN ('Closed','Canceled') AND approval='Approved' AND authorized_on IS NOT NULL AND budget IS NOT NULL ORDER BY id DESC").fetchall()
  if session['role']=='maintenance': jobs=[j for j in jobs if j['employee']==session['username']]
  return page('Submit receipt',RECEIPT,jobs=jobs,submitted=request.args.get('submitted')=='1',today=date.today().isoformat())
@app.get('/receipt/<int:id>')
def receipt_file(id):
 with db() as c: r=c.execute('SELECT * FROM receipt_files WHERE purchase=?',(id,)).fetchone()
 if not r: abort(404)
 response=send_file(BytesIO(r['data']),mimetype=r['mime'],as_attachment=True,download_name='receipt-'+str(id)+{'image/jpeg':'.jpg','image/png':'.png','application/pdf':'.pdf'}[r['mime']]); response.headers['X-Content-Type-Options']='nosniff'; response.headers['Cache-Control']='no-store'; return response

@app.route('/',methods=['GET','POST'])
def home():
 with db() as c:
  if request.method=='POST':
   f=request.form
   try:
    assert f['address'].strip() and f['scope'].strip() and f['hcp'].strip()
    existing=c.execute('SELECT id FROM jobs WHERE lower(trim(hcp))=lower(trim(?))',(f['hcp'],)).fetchone()
    if existing: return redirect('/job/'+str(existing['id']))
    cur=c.execute('INSERT INTO jobs(year,address,hcp,scope,employee,due,budget,rate,markup) VALUES(?,?,?,?,?,?,?,?,?)',(date.today().year,f['address'],f['hcp'],f['scope'],f['employee'],f['due'],None,cents(f['rate']),num(f['markup'])))
   except sqlite3.IntegrityError: abort(409,'A PO already exists for this Housecall Pro job. Search for the existing PO.')
   except (ValueError,ArithmeticError,AssertionError): abort(400,'Invalid job values')
   return redirect('/job/'+str(cur.lastrowid))
  rows=c.execute('SELECT * FROM jobs ORDER BY id DESC').fetchall(); q=request.args.get('q','').lower(); shown=[j for j in rows if q in (po(j)+' '+j['address']+' '+j['hcp']+' '+j['employee']).lower()]; active=[j for j in rows if j['status'] not in ('Closed','Canceled')]; overdue=sum(bool(j['due'] and j['due']<date.today().isoformat()) for j in active)
  return page('Dashboard',HOME,rows=shown,active=len(active),overdue=overdue,q=q)
@app.route('/job/<int:id>',methods=['GET','POST'])
def job(id):
 with db() as c:
  if request.method=='POST': c.execute('BEGIN IMMEDIATE')
  j=c.execute('SELECT * FROM jobs WHERE id=?',(id,)).fetchone()
  if not j: abort(404)
  if request.method=='POST':
   f=request.form
   try:
    action=f['action']
    if j['status']=='Closed' and not (action=='update' and session['role']=='admin'): abort(403,'Only administrators may reopen closed POs.')
    if action=='assign':
     c.execute('UPDATE jobs SET employee=? WHERE id=?',(f['employee'].strip(),id))
     return redirect('/job/'+str(id))
    if action=='purchase':
     assert j['approval']=='Approved' and j['authorized_on'] and j['status'] not in ('Closed','Canceled') and j['authorized_on'][:10]<=f['day']<=date.today().isoformat()
     assert f['store'].strip() and cents(f['amount']) is not None and (not f['card'] or (len(f['card'])==4 and f['card'].isdigit()))
     c.execute('INSERT INTO purchases(job,day,employee,store,amount,receipt,card) VALUES(?,?,?,?,?,?,?)',(id,f['day'],f['employee'],f['store'],cents(f['amount']),f['receipt'],f['card']))
    elif action=='labor':
     assert f['employee'].strip() and Decimal(num(f['hours']))>0
     c.execute('INSERT INTO labor(job,day,employee,hours) VALUES(?,?,?,?)',(id,f['day'],f['employee'],num(f['hours'])))
    elif action=='reconcile': c.execute('UPDATE purchases SET reconciled=1 WHERE id=? AND job=? AND receipt<>\'\'',(f['purchase'],id))
    elif action=='update':
     f=f.to_dict()
     if session['role']!='admin':
      if 'approval' in f and f['approval']!=j['approval']: abort(403,'Administrator approval required')
      if 'budget' in f and cents(f['budget'])!=j['budget']: abort(403,'Administrator approval required')
      f['approval']=j['approval']; f['budget']='' if j['budget'] is None else str(Decimal(j['budget'])/100)
     assert f['status'] in statuses and f['approval'] in ['Pending','Approved','Not required','Denied']
     if f['approval']=='Approved': assert cents(f['budget']) is not None and cents(f['budget'])>0
     if f['status']=='Closed':
      missing=[]
      if f['approval'] not in ['Approved','Not required']: missing.append('purchase authorization')
      for key,label in [('billed','owner billed'),('qb','QuickBooks reference'),('rate','hourly rate'),('markup','markup')]:
       if not f.get(key,'').strip(): missing.append(label)
      if c.execute("SELECT 1 FROM purchases WHERE job=? AND (receipt='' OR reconciled=0)",(id,)).fetchone(): missing.append('receipts and reconciliation')
      if missing: abort(400,'Cannot close: '+', '.join(missing))
     if f['approval']!=j['approval'] or cents(f['budget'])!=j['budget'] or (f['approval']=='Approved' and not j['authorized_on']):
      from datetime import datetime, timezone
      stamp=datetime.now(timezone.utc).isoformat()
      c.execute('INSERT INTO approval_log(job,at,actor,decision,budget) VALUES(?,?,?,?,?)',(id,stamp,session['username'],f['approval'],cents(f['budget'])))
      c.execute('UPDATE jobs SET authorized_on=? WHERE id=?',( (j['authorized_on'] or date.today().isoformat()) if f['approval']=='Approved' else None,id))
     c.execute('UPDATE jobs SET status=?,approval=?,budget=?,rate=?,markup=?,billed=?,qb=? WHERE id=?',(f['status'],f['approval'],cents(f['budget']),cents(f['rate']),num(f['markup']),int(bool(f.get('billed'))),f['qb'],id))
    else: abort(400)
   except (ValueError,ArithmeticError,AssertionError,TypeError): abort(400,'Invalid values or closing requirements not met. Use Back to review.')
   return redirect('/job/'+str(id))
  p=c.execute('SELECT * FROM purchases WHERE job=?',(id,)).fetchall(); l=c.execute('SELECT * FROM labor WHERE job=?',(id,)).fetchall(); spent=sum(x['amount'] for x in p); hours=sum((Decimal(x['hours']) for x in l),Decimal(0)); bill=None if j['rate'] is None or j['markup'] is None else int((hours*j['rate']+spent*(1+Decimal(j['markup'])/100)).quantize(Decimal('1'),rounding=ROUND_HALF_UP)); return page(po(j),DETAIL,j=j,p=p,l=l,spent=spent,hours=hours,bill=bill,statuses=statuses,history=c.execute('SELECT * FROM approval_log WHERE job=? ORDER BY id DESC',(id,)).fetchall(),requests=c.execute('SELECT * FROM requests WHERE job=? ORDER BY id DESC',(id,)).fetchall())
BASE='''<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{title}} | Providence</title><style>*{box-sizing:border-box}body{margin:0;background:#f5f4ef;color:#25352e;font:16px system-ui}header{background:#294137;color:white;padding:20px}main{max-width:1050px;margin:auto;padding:20px}section{background:white;border:1px solid #ddd;border-radius:12px;padding:20px;margin:16px 0}a{color:#294137}header a{color:white}input,select,textarea,button{font:inherit;padding:10px;border:1px solid #aaa;border-radius:6px;width:100%;margin:5px 0 12px}button{background:#294137;color:white;cursor:pointer}label{display:block;font-size:14px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #ddd}.scroll{overflow:auto}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}.metric{font-size:28px;font-weight:bold}small{color:#65736a}input[type=checkbox]{width:auto}</style><header><a href="{{'/receipts/new' if session.role=='maintenance' else '/'}}">PROVIDENCE / Operations</a>{% if session.role %}<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{session.csrf}}"><button>Sign out</button></form>{% endif %}</header><main><h1>{{title}}</h1>{% if session.role=="admin" %}<p><a href="/users">User management</a> · <a href="/approvals">Approval center</a></p>{% endif %}BODY</main>'''
def page(title,body,**kw): return render_template_string(BASE.replace('BODY',body),title=title,**kw)
CS='<input type="hidden" name="csrf" value="{{session.csrf}}">'
HOME='''<div class="grid"><section>Active jobs<div class="metric">{{active}}</div></section><section>Overdue<div class="metric">{{overdue}}</div></section></div><section><h2>Purchase orders</h2><form><input name="q" value="{{q}}" placeholder="Search PO, property, employee or Housecall Pro"><button>Search</button></form><div class="scroll"><table><tr><th>PO</th><th>Property</th><th>Status</th><th>Due</th></tr>{% for j in rows %}<tr><td><a href="/job/{{j.id}}">{{po(j)}}</a></td><td>{{j.address}}</td><td>{{j.status}}</td><td>{{j.due}}</td></tr>{% endfor %}</table></div></section><section><h2>Create purchase order</h2><form method="post">'''+CS+'''<label>Property address<input name="address" required></label><label>Housecall Pro job reference<input name="hcp" required></label><label>Scope<textarea name="scope" required></textarea></label><div class="grid"><label>Assigned employee<input name="employee"></label><label>Due date<input type="date" name="due"></label><label>Hourly owner rate ($)<input name="rate" type="number" min="0" step=".01"></label><label>Material markup (%)<input name="markup" type="number" min="0" step=".01"></label></div><button>Create PO</button></form></section>'''
DETAIL='''<p>{{j.address}} · Housecall Pro: {{j.hcp or 'Not linked'}} · {{j.employee}}</p><p>{{j.scope}}</p><p>Purchase authorization: {{j.approval}} · {{j.authorized_on or "Not authorized"}} · Limit {{money(j.budget)}}</p><div class="grid"><section>Materials<div class="metric">{{money(spent)}}</div></section><section>Remaining authorization<div class="metric">{{money(j.budget-spent if j.budget is not none else none)}}</div></section><section>Labor hours<div class="metric">{{hours}}</div></section><section>Calculated owner charge<div class="metric">{{money(bill)}}</div><small>Before taxes and fees</small></section></div>{% if j.budget is not none and spent>j.budget %}<p style="color:#a22">Material budget exceeded.</p>{% endif %}<section><h2>Status and billing</h2><form method="post">'''+CS+'''<input type="hidden" name="action" value="update"><div class="grid"><label>Job status<select name="status">{% for s in statuses %}<option {% if s==j.status %}selected{% endif %}>{{s}}</option>{% endfor %}</select></label>{% if session.role=='admin' %}<label>Approval<select name="approval">{% for s in ['Pending','Approved','Not required','Denied'] %}<option {% if s==j.approval %}selected{% endif %}>{{s}}</option>{% endfor %}</select></label><label>Material budget<input name="budget" type="number" step=".01" min="0" value="{{j.budget/100 if j.budget is not none else ''}}"></label>{% endif %}<label>Hourly rate<input name="rate" type="number" step=".01" min="0" value="{{j.rate/100 if j.rate is not none else ''}}"></label><label>Markup %<input name="markup" type="number" step=".01" min="0" value="{{j.markup or ''}}"></label><label>QuickBooks reference<input name="qb" value="{{j.qb}}"></label></div><label><input type="checkbox" name="billed" {% if j.billed %}checked{% endif %}> Owner billed</label><button>Save status</button></form></section><section><h2>Card purchases</h2><div class="scroll"><table><tr><th>Store</th><th>Amount</th><th>Receipt</th><th>Reconciliation</th></tr>{% for x in p %}<tr><td>{{x.store}}<br><small>{{x.day}} {{x.employee}}</small></td><td>{{money(x.amount)}}</td><td>{{x.receipt or 'Missing'}} {% if x.receipt=='Uploaded receipt' %}<a href='/receipt/{{x.id}}'>Download</a>{% endif %}</td><td>{% if x.reconciled %}Matched{% elif x.receipt %}<form method="post">'''+CS+'''<input type="hidden" name="action" value="reconcile"><input type="hidden" name="purchase" value="{{x.id}}"><button>Mark matched</button></form>{% else %}Pending{% endif %}</td></tr>{% endfor %}</table></div><form method="post">'''+CS+'''<input type="hidden" name="action" value="purchase"><div class="grid"><label>Date<input type="date" name="day" required></label><label>Employee<input name="employee" required></label><label>Store<input name="store" required></label><label>Amount<input type="number" step=".01" min="0" name="amount" required></label><label>Card last four<input name="card" maxlength="4" pattern="[0-9]{4}"></label><label>Receipt reference<input name="receipt"></label></div><button>Add purchase</button></form></section><section><h2>Labor</h2><table><tr><th>Date</th><th>Employee</th><th>Billable hours</th></tr>{% for x in l %}<tr><td>{{x.day}}</td><td>{{x.employee}}</td><td>{{x.hours}}</td></tr>{% endfor %}</table><form method="post">'''+CS+'''<input type="hidden" name="action" value="labor"><div class="grid"><label>Date<input type="date" name="day" required></label><label>Employee<input name="employee" required></label><label>Billable hours<input type="number" name="hours" min=".01" step=".01" required></label></div><button>Add labor</button></form></section>'''
RECEIPT='''{% if submitted %}<section>Receipt submitted successfully. Office review pending.</section>{% endif %}<section><form method="post" enctype="multipart/form-data">'''+CS+'''<p>Only approved, open POs are listed. Obtain authorization before purchasing. Submit actual receipts even if spending exceeds the limit so office can investigate.</p><label>Purchase order<select name="job" required><option value="">Choose PO</option>{% for j in jobs %}<option value="{{j.id}}">{{po(j)}} — {{j.address}} — remaining {{money(j.budget-j.spent)}}</option>{% endfor %}</select></label><p>Submitting as {{session.username}}</p><label>Purchase date<input type="date" name="day" value="{{today}}" required></label><label>Store<input name="store" required></label><label>Total amount ($)<input type="number" name="amount" min=".01" step=".01" required></label><label>Card last four digits<input name="card" inputmode="numeric" pattern="[0-9]{4}" maxlength="4" required></label><label>Receipt photo or PDF<input type="file" name="photo" accept="image/jpeg,image/png,application/pdf" required></label><button>Submit receipt</button></form></section>'''
@app.route('/users',methods=['GET','POST'])
def users():
 if session['role']!='admin': abort(403)
 with db() as c:
  if request.method=='POST':
   f=request.form; name=f.get('username','').strip().lower(); role=f.get('role'); password=f.get('password','')
   if not name or len(name)>80 or name in ('office','maintenance') or name==session['username']: abort(400,'Invalid or protected account')
   if f.get('action')=='disable': c.execute('UPDATE users SET active=0 WHERE username=?',(name,))
   else:
    if role not in ('admin','office','maintenance') or len(password)<12: abort(400,'Choose a role and password of at least 12 characters')
    c.execute('INSERT INTO users(username,password,role,active) VALUES(?,?,?,1) ON CONFLICT(username) DO UPDATE SET password=excluded.password,role=excluded.role,active=1',(name,generate_password_hash(password),role))
   return redirect('/users')
  return page('User management', '<section>{% for u in users %}<p>{{u.username}} · {{u.role}} · {{"Active" if u.active else "Disabled"}}</p>{% endfor %}</section><section><form method="post">'+CS+'<label>Username<input name="username" required></label><label>Role<select name="role"><option>maintenance</option><option>office</option><option>admin</option></select></label><label>Temporary password<input type="password" name="password"></label><button name="action" value="save">Create or reset account</button><button name="action" value="disable">Deactivate account</button></form></section>',users=c.execute('SELECT username,role,active FROM users').fetchall())
@app.get('/approvals')
def approvals():
 if session['role']!='admin': abort(403)
 with db() as c:
  return page('Approval center','<section>{% for j in jobs %}<p><a href="/job/{{j.id}}">{{po(j)}} · {{j.address}}</a> · {{j.approval}}</p>{% else %}<p>No pending approvals.</p>{% endfor %}</section><section><h2>Budget requests</h2>{% for r in requests %}<p><a href="/job/{{r.job}}">Job {{r.job}}</a> · {{money(r.amount)}} total · {{r.reason}} · {{r.actor}}</p>{% endfor %}</section>',jobs=c.execute("SELECT * FROM jobs WHERE approval='Pending' AND status NOT IN ('Closed','Canceled')").fetchall(),requests=c.execute("SELECT * FROM requests WHERE state='Pending'").fetchall())
@app.post('/budget-request')
def request_budget():
 with db() as c:
  f=request.form; j=c.execute('SELECT * FROM jobs WHERE id=?',(f.get('job'),)).fetchone()
  if not j or j['status'] in ('Closed','Canceled'): abort(400,'Job unavailable')
  if session['role']=='maintenance' and j['employee']!=session['username']: abort(403)
  try: amount=cents(f.get('amount','')); assert amount and amount>(j['budget'] or 0) and f.get('reason','').strip()
  except (AssertionError,ArithmeticError,ValueError): abort(400,'Enter a higher total limit and reason')
  c.execute('INSERT INTO requests(job,actor,amount,reason) VALUES(?,?,?,?)',(j['id'],session['username'],amount,f['reason']))
 return redirect('/receipts/new' if session['role']=='maintenance' else '/job/'+str(j['id']))
@app.post('/requests/<int:id>/resolve')
def resolve_request(id):
 if session['role']!='admin': abort(403)
 with db() as c:
  c.execute('BEGIN IMMEDIATE'); r=c.execute('SELECT * FROM requests WHERE id=? AND state=\'Pending\'',(id,)).fetchone()
  if not r: abort(404)
  j=c.execute('SELECT * FROM jobs WHERE id=?',(r['job'],)).fetchone()
  if request.form.get('decision')=='approve':
   if j['status'] in ('Closed','Canceled') or r['amount']<=(j['budget'] or 0): abort(400,'Request no longer valid')
   c.execute("UPDATE jobs SET budget=?,approval='Approved',authorized_on=COALESCE(authorized_on,?) WHERE id=?",(r['amount'],date.today().isoformat(),j['id']))
   c.execute("INSERT INTO approval_log(job,at,actor,decision,budget) VALUES(?,CURRENT_TIMESTAMP,?,'Approved request',?)",(j['id'],session['username'],r['amount']))
   state='Approved'
  elif request.form.get('decision')=='deny': state='Denied'
  else: abort(400)
  c.execute('UPDATE requests SET state=? WHERE id=?',(state,id))
 return redirect('/job/'+str(j['id']))
@app.errorhandler(400)
@app.errorhandler(403)
def friendly_error(e):
 return page('Action not completed','<section><p>{{message}}</p><a href="{{back}}">Return to dashboard</a></section>',message=e.description,back='/receipts/new' if session.get('role')=='maintenance' else '/'),e.code
DETAIL += '''<section><h2>Assignment</h2><form method="post">'''+CS+'''<input type="hidden" name="action" value="assign"><label>Maintenance username<input name="employee" value="{{j.employee}}"></label><button>Save assignment</button></form></section><section><h2>Spending authorization history</h2>{% for h in history %}<p>{{h.at}} · {{h.actor}} · {{h.decision}} · {{money(h.budget)}}</p>{% else %}<p>No approval history.</p>{% endfor %}</section><section><h2>Budget requests</h2>{% for r in requests %}<p>{{r.actor}} · {{money(r.amount)}} total · {{r.reason}} · {{r.state}}</p>{% if session.role=='admin' and r.state=='Pending' %}<form method="post" action="/requests/{{r.id}}/resolve">'''+CS+'''<button name="decision" value="approve">Approve requested total</button><button name="decision" value="deny">Deny request</button></form>{% endif %}{% endfor %}<form method="post" action="/budget-request">'''+CS+'''<input type="hidden" name="job" value="{{j.id}}"><label>Requested total limit ($)<input name="amount" type="number" step=".01" required></label><label>Reason<input name="reason" required></label><button>Request budget</button></form></section><section><h2>Closing checklist</h2><p>{{'✓' if j.approval in ['Approved','Not required'] else '○'}} Authorization</p><p>{{'✓' if j.billed else '○'}} Owner billed</p><p>{{'✓' if j.qb else '○'}} QuickBooks reference</p><p>{{'✓' if j.rate is not none and j.markup is not none else '○'}} Rate and markup</p>{% for x in p %}<p>{{'✓' if x.receipt and x.reconciled else '○'}} {{x.store}} receipt and match</p>{% endfor %}</section>'''
RECEIPT += '''<section><h2>Request budget increase</h2><form method="post" action="/budget-request">'''+CS+'''<label>PO<select name="job">{% for j in jobs %}<option value="{{j.id}}">{{po(j)}} · {{j.address}}</option>{% endfor %}</select></label><label>Requested total ($)<input name="amount" type="number" step=".01" required></label><label>Reason<input name="reason" required></label><button>Request increase</button></form></section>'''
if __name__=='__main__': app.run(host='127.0.0.1',port=5000,debug=False)
