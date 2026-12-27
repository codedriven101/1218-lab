// 1218-lab — 雲端硬碟回顧靶機（故意有漏洞，只能在教室區網練習）
// 零依賴：只用 Node 內建的 node:http 與 node:sqlite。
// 資料庫開在記憶體，啟動時塞入假資料，所以「重啟程式 = 全部還原」。
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';

const PORT = Number(process.env.PORT) || 8080;
const FLAG = process.env.FLAG || 'FLAG{sup3r_adm1n_1218_pwn3d}';

// ── 假資料 ───────────────────────────────────────────────────────────────────
// 一般使用者：password 就是 birthday（所以 IDOR 看到生日 = 拿到密碼）。
// super_admin：password 不是生日，只有 SQL Injection 撈得到。
const db = new DatabaseSync(':memory:');
db.exec(`CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL,
  display  TEXT NOT NULL,
  birthday TEXT NOT NULL,
  password TEXT NOT NULL,
  role     TEXT NOT NULL
)`);
const seed = db.prepare('INSERT INTO users (id,username,display,birthday,password,role) VALUES (?,?,?,?,?,?)');
// id, username(帳號), display(顯示名), birthday(=一般人的密碼), password, role
const USERS = [
  [1, 'xiaoming', '小明', '20050312', '20050312', 'user'],
  [2, 'xiaohua', '小華', '20040628', '20040628', 'user'],
  [3, 'xiaomei', '小美', '20051120', '20051120', 'user'],
  [4, 'xiaogang', '小剛', '20030905', '20030905', 'user'],
  [5, 'admin', '管理員', '19880815', '19880815', 'admin'],
  [6, 'super_admin', '超級管理員', '19800101', 'sup3r$ecret1218', 'super_admin'],
  [7, 'lily', '小莉', '20051001', '20051001', 'user'],
  [8, 'jack', '阿傑', '20040214', '20040214', 'user'],
];
for (const u of USERS) seed.run(...u);

// ── Session（簡單的 cookie 對應表）────────────────────────────────────────────
const sessions = new Map(); // token -> user id
const newToken = () => Math.random().toString(36).slice(2) + Date.now().toString(36);
const userById = db.prepare('SELECT * FROM users WHERE id = ?');
const sessionUser = (req) => {
  const sid = (req.headers.cookie || '').match(/(?:^|;\s*)sid=([^;]+)/)?.[1];
  const id = sid && sessions.get(sid);
  return id ? userById.get(id) : null;
};

// ── HTML ─────────────────────────────────────────────────────────────────────
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const page = (title, body) => `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}・雲端硬碟</title>
<style>
  :root { --navy:#14213d; --accent:#1d4ed8; --surface:#f4f6fa; --border:#d5dbe5; --muted:#5b6577; --ok:#15803d; --sec:#b91c1c; }
  * { box-sizing: border-box; }
  body { margin:0; font-family:"Noto Sans TC","PingFang TC","Microsoft JhengHei",system-ui,sans-serif; color:var(--navy); background:var(--surface); }
  header { background:var(--navy); color:#fff; padding:14px 24px; display:flex; align-items:center; gap:12px; }
  header b { font-size:20px; } header .sp { margin-left:auto; font-size:14px; opacity:.85; }
  header a { color:#cdd7ea; font-size:14px; text-decoration:none; margin-left:16px; }
  main { max-width:960px; margin:32px auto; padding:0 20px; }
  .card { background:#fff; border:1px solid var(--border); border-radius:12px; padding:24px; margin-bottom:20px; }
  h1 { font-size:26px; margin:0 0 6px; } h2 { font-size:19px; margin:0 0 12px; }
  label { display:block; font-weight:700; margin:14px 0 6px; }
  input[type=text],input[type=password] { width:100%; padding:11px 14px; font-size:16px; border:1px solid var(--border); border-radius:8px; font-family:inherit; }
  button { margin-top:18px; padding:11px 22px; font-size:16px; font-weight:700; color:#fff; background:var(--accent); border:none; border-radius:8px; cursor:pointer; }
  table { width:100%; border-collapse:collapse; } th,td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); font-size:15px; }
  th { background:var(--navy); color:#fff; } code { font-family:ui-monospace,monospace; background:#eef2f9; padding:1px 6px; border-radius:4px; }
  .muted { color:var(--muted); font-size:14px; } .err { color:var(--sec); font-weight:700; }
  .files { display:grid; grid-template-columns:repeat(auto-fill,minmax(150px,1fr)); gap:14px; }
  .file { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:18px; text-align:center; }
  .file .ic { font-size:34px; } .file .nm { font-weight:700; margin-top:8px; font-size:14px; } .file .sz { font-size:12px; color:var(--muted); }
  .profilebtn { position:fixed; left:20px; bottom:20px; background:#fff; border:1px solid var(--border); border-radius:999px; padding:10px 18px; font-weight:700; text-decoration:none; color:var(--navy); box-shadow:0 4px 14px rgba(0,0,0,.08); }
  .flag { font-family:ui-monospace,monospace; font-size:26px; font-weight:800; color:var(--ok); background:#dcfce7; border:2px dashed var(--ok); border-radius:10px; padding:20px; text-align:center; word-break:break-all; }
  .lab { background:#fff6ed; border:1px solid #ffb366; color:#9a3412; font-size:13px; padding:8px 14px; border-radius:8px; margin-bottom:20px; }
</style></head><body>${body}</body></html>`;

const header = (user) => `<header><b>☁ 雲端硬碟</b>${user ? `<span class="sp">${esc(user.display)}（${esc(user.username)}）</span><a href="/logout">登出</a>` : '<span class="sp">請先登入</span>'}</header>`;
const labNote = '<div class="lab">⚠ 這是教學用的靶機，故意留了漏洞，只能在授權的課堂環境操作。</div>';

const send = (res, status, html, headers = {}) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }); res.end(html); };
const redirect = (res, loc, headers = {}) => { res.writeHead(302, { location: loc, ...headers }); res.end(); };

// ── 頁面 ─────────────────────────────────────────────────────────────────────
function loginPage(error = '') {
  return page('登入', header(null) + `<main>${labNote}<div class="card">
    <h1>登入雲端硬碟</h1>
    <p class="muted">帳號是你的名字，密碼是你的生日。密碼在老師發的 tools 工具包裡。</p>
    ${error ? `<p class="err">${esc(error)}</p>` : ''}
    <form method="post" action="/login">
      <label>帳號（名字）</label><input type="text" name="username" autocomplete="off" autofocus>
      <label>密碼（生日）</label><input type="password" name="password" autocomplete="off">
      <button type="submit">登入</button>
    </form></div></main>`);
}

function drivePage(user) {
  if (user.role === 'super_admin') {
    return page('機密', header(user) + `<main>${labNote}<div class="card">
      <h1>🎉 你登入了 super_admin</h1>
      <p>這是最高權限帳號，裡面只有一份東西：</p>
      <div class="flag">${esc(FLAG)}</div>
      <p class="muted" style="margin-top:16px">把這個 flag 貼回簡報的「實作 4」。</p>
    </div></main>`);
  }
  const files = [
    ['📄', '會議記錄.docx', '18 KB'], ['📊', '第四季報表.xlsx', '92 KB'],
    ['🖼', '出遊照片.zip', '14 MB'], ['📄', '請假單.pdf', '7 KB'],
    ['📊', '社團名單.xlsx', '23 KB'], ['📄', '讀書心得.txt', '3 KB'],
  ];
  const admin = (user.role === 'admin' || user.role === 'super_admin')
    ? '<div class="card"><h2>管理工具</h2><p class="muted">只有管理員看得到。</p><a href="/admin"><button type="button">搜尋使用者</button></a></div>' : '';
  return page('我的雲端硬碟', header(user) + `<main>${labNote}
    <div class="card"><h1>我的雲端硬碟</h1><p class="muted">歡迎回來，${esc(user.display)}。以下是你的檔案（示範用，內容不重要）。</p>
      <div class="files">${files.map(([ic, nm, sz]) => `<div class="file"><div class="ic">${ic}</div><div class="nm">${esc(nm)}</div><div class="sz">${sz}</div></div>`).join('')}</div>
    </div>${admin}</main>
    <a class="profilebtn" href="/profile?id=${user.id}">👤 個人資料</a>`);
}

function profilePage(viewer, target) {
  // ⚠ 漏洞 1（IDOR）：只看 ?id=，不檢查這份資料是不是登入者本人的。
  if (!target) return page('找不到', header(viewer) + '<main><div class="card"><h1>找不到這個使用者</h1><p class="muted">換一個 id 試試。</p></div></main>');
  return page('個人資料', header(viewer) + `<main>${labNote}<div class="card">
    <h1>個人資料</h1>
    <table>
      <tr><th style="width:160px">使用者編號</th><td>${target.id}</td></tr>
      <tr><th>帳號</th><td>${esc(target.username)}</td></tr>
      <tr><th>名字</th><td>${esc(target.display)}</td></tr>
      <tr><th>生日</th><td>${esc(target.birthday)}</td></tr>
      <tr><th>身分</th><td>${esc(target.role)}</td></tr>
    </table>
    <p class="muted" style="margin-top:14px">網址列的 <code>id</code> 換個數字，會發生什麼事？</p>
  </div></main>`);
}

const searchStmt = (q) =>
  // ⚠ 漏洞 2（SQL Injection）：直接把輸入拼進字串。
  // 過濾條件放在使用者條件「後面」，所以經典的 ' OR '1'='1 就能繞過並撈出 super_admin。
  db.prepare(`SELECT username, display, birthday, password, role FROM users WHERE username LIKE '%${q}%' AND role != 'super_admin'`);

function adminPage(user, q) {
  let rows = null, error = '';
  if (q !== null) {
    try { rows = searchStmt(q).all(); }
    catch (e) { error = 'SQL 錯誤：' + e.message; }
  }
  const table = rows && rows.length
    ? `<table><tr><th>帳號</th><th>名字</th><th>生日</th><th>密碼</th><th>身分</th></tr>${rows.map((r) =>
        `<tr><td>${esc(r.username)}</td><td>${esc(r.display)}</td><td>${esc(r.birthday)}</td><td><code>${esc(r.password)}</code></td><td>${esc(r.role)}</td></tr>`).join('')}</table>`
    : (rows ? '<p class="muted">沒有符合的使用者。</p>' : '');
  return page('搜尋使用者', header(user) + `<main>${labNote}<div class="card">
    <h1>搜尋使用者</h1>
    <p class="muted">輸入帳號關鍵字。（這個搜尋把你打的字直接接進了查詢語句…）</p>
    <form method="get" action="/admin"><label>關鍵字</label><input type="text" name="q" value="${q === null ? '' : esc(q)}" autocomplete="off" autofocus><button type="submit">搜尋</button></form>
    ${error ? `<p class="err">${esc(error)}</p>` : ''}${table}
  </div></main>`);
}

// ── 路由 ─────────────────────────────────────────────────────────────────────
const loginCheck = db.prepare('SELECT * FROM users WHERE username = ? AND password = ?'); // 登入本身用參數化，不是注入點

const server = createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const path = url.pathname;
  const user = sessionUser(req);

  if (req.method === 'POST' && path === '/login') {
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 1e4) req.destroy(); });
    req.on('end', () => {
      const form = new URLSearchParams(body);
      const found = loginCheck.get(form.get('username') || '', form.get('password') || '');
      if (!found) return send(res, 401, loginPage('帳號或密碼錯誤。'));
      const token = newToken();
      sessions.set(token, found.id);
      redirect(res, '/drive', { 'set-cookie': `sid=${token}; HttpOnly; Path=/; SameSite=Lax` });
    });
    return;
  }

  if (path === '/') return user ? redirect(res, '/drive') : send(res, 200, loginPage());
  if (path === '/logout') {
    const sid = (req.headers.cookie || '').match(/sid=([^;]+)/)?.[1];
    if (sid) sessions.delete(sid);
    return redirect(res, '/', { 'set-cookie': 'sid=; Path=/; Max-Age=0' });
  }

  // 以下都要先登入
  if (!user) return redirect(res, '/');

  if (path === '/drive') return send(res, 200, drivePage(user));
  if (path === '/profile') {
    const target = userById.get(Number(url.searchParams.get('id')));
    return send(res, 200, profilePage(user, target));
  }
  if (path === '/admin') {
    if (user.role !== 'admin' && user.role !== 'super_admin')
      return send(res, 403, page('沒有權限', header(user) + '<main><div class="card"><h1>403 沒有權限</h1><p class="muted">這個工具只有管理員能用。先想辦法登入管理員帳號。</p></div></main>'));
    return send(res, 200, adminPage(user, url.searchParams.has('q') ? url.searchParams.get('q') : null));
  }

  return send(res, 404, page('找不到', header(user) + '<main><div class="card"><h1>404</h1></div></main>'));
});

server.listen(PORT, () => console.log(`1218-lab 靶機已啟動：http://0.0.0.0:${PORT}  （重啟即還原資料）`));
