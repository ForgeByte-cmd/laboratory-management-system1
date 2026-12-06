'use strict';
// Laboratory Management System - backend (Node.js built-ins only: http, crypto, node:sqlite). No npm packages.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
process.removeAllListeners('warning');
const {DatabaseSync}=require('node:sqlite');
const PORT=process.env.PORT||3000;
const db=new DatabaseSync(process.env.DB_FILE||path.join(__dirname,'lab.db'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,role TEXT NOT NULL,hash TEXT NOT NULL,active INTEGER DEFAULT 1,pid TEXT,age INTEGER,gender TEXT,phone TEXT);
CREATE TABLE IF NOT EXISTS tests(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,sample TEXT NOT NULL,lo REAL,hi REAL,unit TEXT,price REAL,tat INTEGER,active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,pid INTEGER,did INTEGER,tests TEXT,date TEXT,prio TEXT,made_by INTEGER,total REAL,paid REAL DEFAULT 0,sample_id TEXT UNIQUE,sample_status TEXT,tech INTEGER,collected TEXT,res TEXT DEFAULT '{}',ver_by INTEGER,ver_at TEXT,rep_id TEXT,rep_at TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS payments(no TEXT PRIMARY KEY,req TEXT,amt REAL,mode TEXT,at TEXT);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT,to_id INTEGER,msg TEXT,at TEXT,read INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT,who TEXT,a TEXT,d TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v);`);
const all=(s,...p)=>db.prepare(s).all(...p),one=(s,...p)=>db.prepare(s).get(...p),run=(s,...p)=>db.prepare(s).run(...p);
const nxt=k=>{run('INSERT INTO meta(k,v) VALUES(?,1) ON CONFLICT(k) DO UPDATE SET v=v+1',k);return +one('SELECT v FROM meta WHERE k=?',k).v};
let SECRET=one("SELECT v FROM meta WHERE k='secret'")?.v;if(!SECRET){SECRET=crypto.randomBytes(32).toString('hex');run("INSERT INTO meta(k,v) VALUES('secret',?)",SECRET)}
const now=()=>new Date().toLocaleString('en-IN'),today=()=>new Date().toISOString().slice(0,10);
// ---- security helpers
const hp=(p,s=crypto.randomBytes(16).toString('hex'))=>s+':'+crypto.scryptSync(p,s,32).toString('hex');
const vp=(p,h)=>{const[s,x]=h.split(':');return crypto.timingSafeEqual(Buffer.from(hp(p,s).split(':')[1],'hex'),Buffer.from(x,'hex'))};
const mac=b=>crypto.createHmac('sha256',SECRET).update(b).digest('base64url');
const sign=o=>{const b=Buffer.from(JSON.stringify(o)).toString('base64url');return b+'.'+mac(b)};
const verTok=t=>{try{const[b,s]=String(t).split('.');if(s!==mac(b))return null;const o=JSON.parse(Buffer.from(b,'base64url'));return o.exp>Date.now()?o:null}catch{return null}};
class E extends Error{constructor(m,c=400){super(m);this.c=c}}
const log=(who,a,d)=>run('INSERT INTO audit(at,who,a,d) VALUES(?,?,?,?)',now(),who,a,d);
const notify=(to,msg)=>{if(to)run('INSERT INTO notes(to_id,msg,at) VALUES(?,?,?)',to,msg,now())};
const ROLES=['admin','doctor','patient','receptionist','technician'];
const str=(v,n,max=100)=>{v=String(v??'').trim();if(!v||v.length>max)throw new E(n+' is required (max '+max+' characters)');return v};
const email=v=>{v=str(v,'Email').toLowerCase();if(!/^\S+@\S+\.\S+$/.test(v))throw new E('Enter a valid email');return v};
const pw=v=>{if(String(v||'').length<8)throw new E('Password must be at least 8 characters');return String(v)};
const age=v=>{v=+v;if(!(v>0&&v<121))throw new E('Enter a valid age');return v};
function mkUser(name,em,role,pass,x={}){if(one('SELECT id FROM users WHERE email=?',em))throw new E('Email already registered');
  const pid=role=='patient'?'P'+String(nxt('seq_p')).padStart(3,'0'):null;
  const r=run('INSERT INTO users(name,email,role,hash,pid,age,gender,phone) VALUES(?,?,?,?,?,?,?,?)',name,em,role,hp(pass),pid,x.age??null,x.gender??null,x.phone??null);return Number(r.lastInsertRowid)}
function mkReq(pid,did,ts,date,prio,by){const tt=ts.map(i=>one('SELECT * FROM tests WHERE id=?',i)),n=nxt('seq_r'),s=nxt('seq_s');
  const id='REQ-'+(1000+n),sid='SMP-'+new Date().getFullYear()+'-'+String(s).padStart(4,'0');
  run('INSERT INTO requests(id,pid,did,tests,date,prio,made_by,total,sample_id,sample_status,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)',id,pid,did,JSON.stringify(ts),date,prio,by,tt.reduce((s,t)=>s+t.price,0),sid,'Pending Collection',now());return id}
function seed(){if(one('SELECT COUNT(*) c FROM users').c)return;
  [['Anita Admin','admin@lab.com','admin','Admin@123'],['Dr. Ravi Kumar','doctor@lab.com','doctor','Doctor@123'],['Rita Receptionist','reception@lab.com','receptionist','Recep@123'],['Tarun Technician','tech@lab.com','technician','Tech@123'],['Priya Patient','patient@lab.com','patient','Patient@123']].forEach(([n,e,r,p])=>mkUser(n,e,r,p,r=='patient'?{age:34,gender:'Female',phone:'9876500001'}:{}));
  [['Hemoglobin','Blood (EDTA)',13,17,'g/dL',200,4],['Fasting Blood Glucose','Blood (Serum)',70,100,'mg/dL',150,4],['Total Cholesterol','Blood (Serum)',0,200,'mg/dL',350,6],['TSH','Blood (Serum)',0.4,4,'µIU/mL',450,24],['Platelet Count','Blood (EDTA)',150,450,'10³/µL',250,6],['Urine pH','Urine',4.5,8,'pH',100,2]].forEach(t=>run('INSERT INTO tests(name,sample,lo,hi,unit,price,tat) VALUES(?,?,?,?,?,?,?)',...t));
  const a=mkReq(5,2,[1,2],today(),'Normal',3);run("UPDATE requests SET sample_status='Completed',tech=4,collected=?,res=?,ver_by=2,ver_at=?,rep_id='RPT-1',rep_at=?,paid=350 WHERE id=?",now(),'{"1":"14.2","2":"112"}',now(),now(),a);
  run('INSERT INTO payments VALUES(?,?,?,?,?)','RC-'+nxt('seq_pay'),a,350,'Cash',now());nxt('seq_rp');mkReq(5,2,[3,4],today(),'High',2);log('system','Seed','Demo data created')}
seed();
// ---- data access with role-based visibility (server-side privacy rules)
const mapR=r=>({id:r.id,pid:r.pid,did:r.did,tests:JSON.parse(r.tests),date:r.date,prio:r.prio,by:r.made_by,total:r.total,paid:r.paid,pay:all('SELECT no,amt,mode,at FROM payments WHERE req=?',r.id),sample:{id:r.sample_id,status:r.sample_status,tech:r.tech,collected:r.collected},res:JSON.parse(r.res),ver:r.ver_by?{by:r.ver_by,at:r.ver_at}:null,rep:r.rep_id?{id:r.rep_id,at:r.rep_at}:null,created:r.created});
const canSee=(u,r)=>({admin:1,receptionist:1,doctor:r.did==u.id,patient:r.pid==u.id,technician:!r.sample.tech||r.sample.tech==u.id}[u.role]);
const getReq=(u,id)=>{const row=one('SELECT * FROM requests WHERE id=?',String(id));if(!row)throw new E('Request not found',404);const r=mapR(row);if(!canSee(u,r))throw new E('Not authorized',403);return r};
const need=(u,...r)=>{if(!r.includes(u.role))throw new E('Not authorized for this action',403)};
function state(u){const rs=all('SELECT * FROM requests ORDER BY rowid').map(mapR).filter(r=>canSee(u,r)),ref=new Set([u.id]);
  rs.forEach(r=>[r.pid,r.did,r.by,r.sample.tech,r.ver?.by].forEach(x=>x&&ref.add(x)));
  const full=['admin','receptionist'].includes(u.role),cols='id,name,role,pid,age,gender,phone,active'+(full?',email':'');
  const users=all(`SELECT ${cols} FROM users`).filter(x=>full||ref.has(x.id)||(u.role!='patient'&&x.role=='patient'&&u.role!='technician')||x.role=='doctor').map(x=>full||ref.has(x.id)?x:{id:x.id,name:x.name,role:x.role,pid:x.pid,active:x.active});
  return{me:{...one(`SELECT ${cols},email FROM users WHERE id=?`,u.id)},users,tests:all('SELECT * FROM tests'),reqs:rs,notes:all('SELECT to_id "to",msg,at,read FROM notes WHERE to_id=? ORDER BY id',u.id).map(n=>({...n,read:!!n.read})),audit:u.role=='admin'?all('SELECT at,who,a,d FROM audit ORDER BY id DESC LIMIT 500').reverse():[]}}
// ---- actions (each enforces its own role check and validation)
const A={
createRequest(u,p){need(u,'admin','receptionist','doctor','patient');
  const pid=u.role=='patient'?u.id:+p.pid;if(!one("SELECT id FROM users WHERE id=? AND role='patient' AND active=1",pid))throw new E('Select a valid patient');
  const did=u.role=='doctor'?u.id:(p.did?+p.did:null);if(did&&!one("SELECT id FROM users WHERE id=? AND role='doctor' AND active=1",did))throw new E('Invalid doctor');
  const ts=[...new Set((Array.isArray(p.tests)?p.tests:[]).map(Number))];if(!ts.length||ts.some(i=>!one('SELECT id FROM tests WHERE id=? AND active=1',i)))throw new E('Select at least one valid, active test');
  if(!/^\d{4}-\d\d-\d\d$/.test(p.date||'')||p.date<today())throw new E('Date cannot be in the past');
  if(!['Normal','High','Urgent'].includes(p.prio))throw new E('Invalid priority');
  const id=mkReq(pid,did,ts,p.date,p.prio,u.id),r=getReq(u,id),m=`Booking ${id} created for ${p.date}. Sample ID ${r.sample.id}. Total ₹${r.total}`;
  notify(pid,m);notify(did,m);log(u.email,'Test request created',`${id} sample ${r.sample.id}`);return{msg:m}},
assign(u,p){need(u,'admin','receptionist','technician');const r=getReq(u,p.id),t=p.tech?+p.tech:null;
  if(u.role=='technician'){if(t!=u.id||r.sample.tech)throw new E('Not allowed',403)}else if(t&&!one("SELECT id FROM users WHERE id=? AND role='technician' AND active=1",t))throw new E('Invalid technician');
  run('UPDATE requests SET tech=? WHERE id=?',t,r.id);notify(t,`Sample ${r.sample.id} assigned to you`);log(u.email,'Technician assigned',`${r.sample.id} -> ${t||'none'}`);return{}},
advance(u,p){need(u,'technician');const r=getReq(u,p.id),n={'Pending Collection':'Collected',Collected:'Processing'}[r.sample.status];
  if(r.sample.tech!=u.id)throw new E('Not your sample',403);if(!n)throw new E('Sample cannot move forward from here');
  run('UPDATE requests SET sample_status=?,collected=COALESCE(?,collected) WHERE id=?',n,n=='Collected'?now():null,r.id);
  const m=`Sample ${r.sample.id} is now ${n}`;notify(r.pid,m);notify(r.did,m);log(u.email,'Sample status updated',`${r.sample.id} -> ${n}`);return{msg:m}},
saveResults(u,p){need(u,'admin','technician');const r=getReq(u,p.id);if(u.role=='technician'&&r.sample.tech!=u.id)throw new E('Not your sample',403);
  if(r.rep)throw new E('Report already released');if(!['Processing','Completed'].includes(r.sample.status))throw new E('Samples must be Processing before result entry');
  const v={};for(const i of r.tests){const x=String(p.values?.[i]??'').trim();if(x===''||isNaN(x))throw new E('Enter a valid numeric value for every test');v[i]=x}
  run("UPDATE requests SET res=?,sample_status='Completed' WHERE id=?",JSON.stringify(v),r.id);log(u.email,'Result entry',`${r.id} (${r.sample.id})`);return{msg:'Results saved. Awaiting verification.'}},
verify(u,p){need(u,'admin','doctor');const r=getReq(u,p.id);if(u.role=='doctor'&&r.did!=u.id)throw new E('Not your patient',403);
  if(r.rep)throw new E('Already released');if(r.sample.status!='Completed'||r.tests.some(i=>r.res[i]==null))throw new E('Results incomplete: cannot release');
  const rid='RPT-'+nxt('seq_rp');run('UPDATE requests SET ver_by=?,ver_at=?,rep_id=?,rep_at=? WHERE id=?',u.id,now(),rid,now(),r.id);
  const m=`Report ${rid} for ${r.id} is now available`;notify(r.pid,m);notify(r.did,m);log(u.email,'Report generated',`${rid} for ${r.id}`);return{msg:m}},
pay(u,p){need(u,'admin','receptionist');const r=getReq(u,p.id),a=+p.amt;if(!(a>0)||a>r.total-r.paid)throw new E('Amount must be between 1 and the outstanding balance');
  if(!['Cash','Card','UPI'].includes(p.mode))throw new E('Invalid payment mode');
  run('INSERT INTO payments VALUES(?,?,?,?,?)','RC-'+nxt('seq_pay'),r.id,a,p.mode,now());run('UPDATE requests SET paid=paid+? WHERE id=?',a,r.id);
  notify(r.pid,`Payment of ₹${a} received for ${r.id}`);log(u.email,'Payment recorded',`${r.id} ₹${a}`);return{}},
registerPatient(u,p){need(u,'admin','receptionist');const id=mkUser(str(p.name,'Name'),email(p.email),'patient',pw(p.password),{age:age(p.age),gender:String(p.gender||'').slice(0,10),phone:String(p.phone||'').slice(0,20)});
  log(u.email,'Patient registered',one('SELECT pid FROM users WHERE id=?',id).pid);return{msg:'Patient registered'}},
saveProfile(u,p){const id=+p.id,t=one('SELECT * FROM users WHERE id=?',id);if(!t)throw new E('Not found',404);
  if(!(['admin','receptionist'].includes(u.role)||u.id==id))throw new E('Not authorized',403);
  run('UPDATE users SET name=?,phone=?,age=?,gender=? WHERE id=?',str(p.name,'Name'),String(p.phone||'').slice(0,20),age(p.age),String(p.gender||'').slice(0,10),id);log(u.email,'Profile updated',t.email);return{}},
saveTest(u,p){need(u,'admin');const t={name:str(p.name,'Name'),sample:str(p.sample,'Sample type'),unit:str(p.unit,'Unit',20),lo:parseFloat(p.lo),hi:parseFloat(p.hi),price:+p.price,tat:+p.tat};
  if(isNaN(t.lo)||isNaN(t.hi)||t.lo>t.hi||!(t.price>=0)||!(t.tat>0))throw new E('Fill all fields with valid values');
  if(p.id){if(!one('SELECT id FROM tests WHERE id=?',+p.id))throw new E('Test not found',404);run('UPDATE tests SET name=?,sample=?,lo=?,hi=?,unit=?,price=?,tat=? WHERE id=?',t.name,t.sample,t.lo,t.hi,t.unit,t.price,t.tat,+p.id)}
  else run('INSERT INTO tests(name,sample,lo,hi,unit,price,tat) VALUES(?,?,?,?,?,?,?)',t.name,t.sample,t.lo,t.hi,t.unit,t.price,t.tat);log(u.email,p.id?'Test edited':'Test added',t.name);return{}},
toggleTest(u,p){need(u,'admin');const t=one('SELECT * FROM tests WHERE id=?',+p.id);if(!t)throw new E('Test not found',404);run('UPDATE tests SET active=? WHERE id=?',t.active?0:1,t.id);log(u.email,'Test '+(t.active?'deactivated':'activated'),t.name);return{}},
addUser(u,p){need(u,'admin');if(!ROLES.includes(p.role))throw new E('Invalid role');mkUser(str(p.name,'Name'),email(p.email),p.role,pw(p.password));log(u.email,'User created',p.email);return{}},
setRole(u,p){need(u,'admin');const t=one('SELECT * FROM users WHERE id=?',+p.id);if(!t||t.id==u.id||!ROLES.includes(p.role))throw new E('Cannot change this role');
  if(p.role=='patient'&&!t.pid)run('UPDATE users SET pid=? WHERE id=?','P'+String(nxt('seq_p')).padStart(3,'0'),t.id);run('UPDATE users SET role=? WHERE id=?',p.role,t.id);log(u.email,'Role changed',`${t.email} -> ${p.role}`);return{}},
toggleUser(u,p){need(u,'admin');const t=one('SELECT * FROM users WHERE id=?',+p.id);if(!t||t.id==u.id)throw new E('Cannot change this user');run('UPDATE users SET active=? WHERE id=?',t.active?0:1,t.id);log(u.email,'User '+(t.active?'deactivated':'activated'),t.email);return{}},
readNotes(u){run('UPDATE notes SET read=1 WHERE to_id=?',u.id);return{}}};
// ---- HTTP server
const fails=new Map(),readBody=req=>new Promise((ok,no)=>{let b='';req.on('data',c=>{b+=c;if(b.length>1e5){no(new E('Body too large',413));req.destroy()}});req.on('end',()=>{try{ok(b?JSON.parse(b):{})}catch{no(new E('Invalid JSON'))}})});
const send=(res,c,o,h={})=>{res.writeHead(c,{'Content-Type':'application/json','X-Content-Type-Options':'nosniff','Cache-Control':'no-store',...h});res.end(JSON.stringify(o))};
const authUser=req=>{const o=verTok((req.headers.authorization||'').replace(/^Bearer /,''));const u=o&&one('SELECT * FROM users WHERE id=? AND active=1',o.id);if(!u)throw new E('Please log in',401);return u};
const server=http.createServer(async(req,res)=>{try{const url=new URL(req.url,'http://x'),route=url.pathname;
  if(!route.startsWith('/api/')){if(route=='/'||route=='/index.html'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY'});return res.end(fs.readFileSync(path.join(__dirname,'public','index.html')))}res.writeHead(404);return res.end('Not found')}
  const body=req.method=='POST'?await readBody(req):{};
  if(route=='/api/login'&&req.method=='POST'){const em=String(body.email||'').trim().toLowerCase(),k=em+'|'+req.socket.remoteAddress,f=fails.get(k)||{n:0,t:Date.now()};
    if(f.n>=5&&Date.now()-f.t<6e5)throw new E('Too many failed attempts. Try again in 10 minutes.',429);
    const u=one('SELECT * FROM users WHERE email=?',em);if(!u||!vp(String(body.password||''),u.hash)){fails.set(k,{n:f.n+1,t:Date.now()});throw new E('Invalid email or password',401)}
    if(!u.active)throw new E('Account is deactivated',403);fails.delete(k);log(u.email,'Login','');return send(res,200,{token:sign({id:u.id,exp:Date.now()+8*36e5})})}
  if(route=='/api/register'&&req.method=='POST'){const id=mkUser(str(body.name,'Name'),email(body.email),'patient',pw(body.password),{age:age(body.age),gender:String(body.gender||'').slice(0,10),phone:String(body.phone||'').slice(0,20)});
    log(body.email,'Patient registered (self)','');return send(res,200,{token:sign({id,exp:Date.now()+8*36e5})})}
  const u=authUser(req);
  if(route=='/api/state'&&req.method=='GET')return send(res,200,state(u));
  if(route=='/api/logout'&&req.method=='POST'){log(u.email,'Logout','');return send(res,200,{})}
  if(route=='/api/action'&&req.method=='POST'){if(!Object.hasOwn(A,body.a))throw new E('Unknown action',404);db.exec('BEGIN');try{const o=A[body.a](u,body);db.exec('COMMIT');return send(res,200,o)}catch(e){db.exec('ROLLBACK');throw e}}
  throw new E('Not found',404)}catch(e){if(!(e instanceof E))console.error(e);send(res,e.c||500,{error:e instanceof E?e.message:'Server error'})}});
if(require.main===module)server.listen(PORT,()=>console.log(`Laboratory Management System running at http://localhost:${PORT}`));
module.exports=server;
