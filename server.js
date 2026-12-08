require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "kazakh-mine.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 nickname TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'player',
 permissions TEXT NOT NULL DEFAULT '[]',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS complaints (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 nickname TEXT NOT NULL,
 category TEXT NOT NULL,
 message TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Жаңа',
 admin_reply TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS news (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const defaults = {
 server_ip: "play.kazakhmine.kz",
 server_port: "19132",
 server_edition: "Bedrock / Java — нақты нұсқасын әкімші өзгертеді",
 welcome_title: "KAZAKH MINE серверіне қош келдің!",
 welcome_text: "Достарыңмен бірге ойна, дамы және өз тарихыңды жаса.",
 rules: `🇰🇿 ҚАЗАҚ МАЙН | ТОП ЕРЕЖЕЛЕРІ
🤝 Бір-біріңді құрметтеңдер.
🚫 Балағат сөздерге тыйым салынады.
📢 Реклама жасауға РҰҚСАТ ЕТІЛМЕЙДІ.
⚔️ Қорлауға және кемсітуге болмайды.
🎮 Спам жасауға болмайды.
👑 Әкімшілікке құрмет көрсетіңдер.
🚫 Чит пен баг пайдалануға тыйым салынады.
⚠️ Ереже бұзғандар бан алады.`,
 admins: "Бас әкімші\nӘкімші"
};
const insertSetting = db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)");
for (const [k,v] of Object.entries(defaults)) insertSetting.run(k,v);
const getSetting = db.prepare("SELECT value FROM settings WHERE key=?");
const setSetting = db.prepare("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value");
const setting = key => getSetting.get(key)?.value ?? "";

app.set("view engine", "ejs");
app.locals.process = { env: { OWNER_SETUP_KEY: process.env.OWNER_SETUP_KEY || "" } };
app.set("views", path.join(__dirname, "views"));
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(session({
 secret: process.env.SESSION_SECRET || "CHANGE-ME-before-deploy-please-9d4f2c8a",
 resave: false,
 saveUninitialized: false,
 store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
 cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 30*24*60*60*1000 }
}));
app.use((req,res,next) => {
 res.locals.user = req.session.user || null;
 res.locals.path = req.path;
 res.locals.flash = req.session.flash || null;
 delete req.session.flash;
 res.locals.settings = Object.fromEntries(Object.keys(defaults).map(k => [k, setting(k)]));
 next();
});
const authLimit = rateLimit({ windowMs: 15*60*1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const clean = s => String(s ?? "").trim();
const flash = (req,msg,type="success") => { req.session.flash={msg,type}; };
const loggedIn = (req,res,next) => req.session.user ? next() : (flash(req,"Алдымен аккаунтыңа кір.","error"),res.redirect("/login"));
const can = (user, permission) => user && (user.role === "owner" || (JSON.parse(user.permissions || "[]").includes(permission)));
const requirePermission = permission => (req,res,next) => {
 if (can(req.session.user, permission)) return next();
 return res.status(403).render("message",{title:"Рұқсат жоқ",message:"Бұл бөлімді ашуға құқығың жоқ."});
};
const isValidNick = n => /^[A-Za-z0-9_]{3,16}$/.test(n);
app.use((req,res,next) => {
 if (req.session.user) {
  const u=db.prepare("SELECT id,nickname,role,permissions FROM users WHERE id=?").get(req.session.user.id);
  if (u) req.session.user=u; else req.session.user=null;
 }
 next();
});

app.get("/", (req,res)=>res.render("home"));
app.get("/rules",(req,res)=>res.render("rules"));
app.get("/admins",(req,res)=>{
 const admins=db.prepare("SELECT nickname,role FROM users WHERE role IN ('owner','admin','moderator') ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,nickname").all();
 res.render("admins",{admins});
});
app.get("/news",(req,res)=>res.render("news",{items:db.prepare("SELECT * FROM news ORDER BY id DESC LIMIT 30").all()}));
app.get("/register",(req,res)=>res.render("auth",{mode:"register"}));
app.post("/register",authLimit,(req,res)=>{
 const nickname=clean(req.body.nickname), password=String(req.body.password||""), confirm=String(req.body.confirm||"");
 if(!isValidNick(nickname)) { flash(req,"Ник 3–16 таңбадан тұруы керек. Тек латын әріптері, сан және _ қолданылады.","error"); return res.redirect("/register"); }
 if(password.length<8 || password.length>72) { flash(req,"Құпиясөз кемінде 8 таңба болуы керек.","error"); return res.redirect("/register"); }
 if(password!==confirm) { flash(req,"Құпиясөздер сәйкес емес.","error"); return res.redirect("/register"); }
 if(db.prepare("SELECT id FROM users WHERE nickname=? COLLATE NOCASE").get(nickname)) { flash(req,"Бұл ник тіркелген.","error"); return res.redirect("/register"); }
 const count=db.prepare("SELECT COUNT(*) n FROM users").get().n;
 if(count===0 && process.env.OWNER_SETUP_KEY && clean(req.body.setupKey)!==process.env.OWNER_SETUP_KEY) { flash(req,"Бірінші аккаунтқа арналған setup key қате.","error"); return res.redirect("/register"); }
 const role=count===0?"owner":"player";
 const info=db.prepare("INSERT INTO users(nickname,password_hash,role,permissions) VALUES(?,?,?,'[]')").run(nickname,bcrypt.hashSync(password,12),role);
 req.session.regenerate(err=>{ if(err) return res.status(500).send("Session қатесі"); req.session.user={id:Number(info.lastInsertRowid),nickname,role,permissions:"[]"}; flash(req,role==="owner"?"Аккаунт ашылды. Сен — басты әкімшісің!":"Аккаунт сәтті ашылды."); res.redirect("/"); });
});
app.get("/login",(req,res)=>res.render("auth",{mode:"login"}));
app.post("/login",authLimit,(req,res)=>{
 const nickname=clean(req.body.nickname), password=String(req.body.password||"");
 const user=db.prepare("SELECT * FROM users WHERE nickname=? COLLATE NOCASE").get(nickname);
 if(!user || !bcrypt.compareSync(password,user.password_hash)) { flash(req,"Ник немесе құпиясөз қате.","error"); return res.redirect("/login"); }
 req.session.regenerate(err=>{ if(err) return res.status(500).send("Session қатесі"); req.session.user={id:user.id,nickname:user.nickname,role:user.role,permissions:user.permissions}; res.redirect("/"); });
});
app.post("/logout",loggedIn,(req,res)=>req.session.destroy(()=>res.redirect("/")));

app.get("/complaint",(req,res)=>res.render("complaint"));
app.post("/complaint",authLimit,loggedIn,(req,res)=>{
 const category=clean(req.body.category), message=clean(req.body.message);
 if(!["Ойыншы","Әкімші","Басқа"].includes(category) || message.length<10 || message.length>2000) { flash(req,"Шағымды тексер: мәтін 10–2000 таңба болуы керек.","error"); return res.redirect("/complaint"); }
 db.prepare("INSERT INTO complaints(nickname,category,message) VALUES(?,?,?)").run(req.session.user.nickname,category,message);
 flash(req,"Шағым қабылданды. Әкімшілік оны қарайды."); res.redirect("/complaint");
});

app.get("/profile",loggedIn,(req,res)=>res.render("profile"));
app.get("/admin",loggedIn,requirePermission("dashboard"),(req,res)=>{
 const counts={users:db.prepare("SELECT COUNT(*) n FROM users").get().n, complaints:db.prepare("SELECT COUNT(*) n FROM complaints WHERE status='Жаңа'").get().n, news:db.prepare("SELECT COUNT(*) n FROM news").get().n};
 res.render("admin",{canSettings:can(req.session.user,"settings"),canComplaints:can(req.session.user,"complaints"),canNews:can(req.session.user,"news"),canUsers:can(req.session.user,"users"),counts,users:db.prepare("SELECT id,nickname,role,permissions,created_at FROM users ORDER BY id").all(),complaints:db.prepare("SELECT * FROM complaints ORDER BY CASE status WHEN 'Жаңа' THEN 0 ELSE 1 END,id DESC").all(),news:db.prepare("SELECT * FROM news ORDER BY id DESC").all()});
});
app.post("/admin/settings",loggedIn,requirePermission("settings"),(req,res)=>{
 for(const k of ["server_ip","server_port","server_edition","welcome_title","welcome_text","rules","admins"]) {
  const v=clean(req.body[k]);
  if(v.length>5000) { flash(req,"Мәтін тым ұзын.","error"); return res.redirect("/admin"); }
  if(k==="server_port" && (!/^\d{1,5}$/.test(v) || Number(v)<1 || Number(v)>65535)) { flash(req,"Порт 1–65535 аралығында болуы керек.","error"); return res.redirect("/admin"); }
  setSetting.run(k,v);
 }
 flash(req,"Сайт мәліметтері жаңартылды."); res.redirect("/admin");
});
app.post("/admin/complaint/:id",loggedIn,requirePermission("complaints"),(req,res)=>{
 const status=clean(req.body.status), reply=clean(req.body.reply);
 if(!["Жаңа","Қаралуда","Шешілді","Қабылданбады"].includes(status) || reply.length>2000) return res.redirect("/admin");
 db.prepare("UPDATE complaints SET status=?,admin_reply=? WHERE id=?").run(status,reply,Number(req.params.id));
 flash(req,"Шағым жаңартылды."); res.redirect("/admin#complaints");
});
app.post("/admin/news",loggedIn,requirePermission("news"),(req,res)=>{
 const title=clean(req.body.title), body=clean(req.body.body);
 if(title.length<3||title.length>120||body.length<3||body.length>3000){flash(req,"Жаңалық мәтінін тексер.","error");return res.redirect("/admin#news");}
 db.prepare("INSERT INTO news(title,body) VALUES(?,?)").run(title,body); flash(req,"Жаңалық жарияланды."); res.redirect("/admin#news");
});
app.post("/admin/news/:id/delete",loggedIn,requirePermission("news"),(req,res)=>{
 db.prepare("DELETE FROM news WHERE id=?").run(Number(req.params.id)); flash(req,"Жаңалық өшірілді."); res.redirect("/admin#news");
});
const allowedPermissions=["dashboard","settings","complaints","news","users"];
app.post("/admin/users/:id/permissions",loggedIn,requirePermission("users"),(req,res)=>{
 const target=db.prepare("SELECT * FROM users WHERE id=?").get(Number(req.params.id));
 if(!target || target.role==="owner" || target.id===req.session.user.id) {flash(req,"Бұл аккаунттың рұқсатын өзгертуге болмайды.","error");return res.redirect("/admin#users");}
 const role=["player","moderator","admin"].includes(req.body.role)?req.body.role:"player";
 const perms=allowedPermissions.filter(p=>req.body.permissions?.includes?.(p));
 const finalPerms=role==="player"?[]:perms;
 db.prepare("UPDATE users SET role=?,permissions=? WHERE id=?").run(role,JSON.stringify(finalPerms),target.id);
 flash(req,"Қол жеткізу құқықтары жаңартылды."); res.redirect("/admin#users");
});
app.post("/admin/users/:id/delete",loggedIn,requirePermission("users"),(req,res)=>{
 const target=db.prepare("SELECT * FROM users WHERE id=?").get(Number(req.params.id));
 if(!target || target.role==="owner" || target.id===req.session.user.id) {flash(req,"Бұл аккаунтты өшіруге болмайды.","error");return res.redirect("/admin#users");}
 db.prepare("DELETE FROM users WHERE id=?").run(target.id); flash(req,"Аккаунт өшірілді."); res.redirect("/admin#users");
});
app.get("/health",(req,res)=>res.json({ok:true,service:"KAZAKH Mine"}));
app.use((req,res)=>res.status(404).render("message",{title:"404",message:"Бұл бет табылмады."}));
app.listen(PORT,()=>console.log(`KAZAKH Mine: http://localhost:${PORT}`));
