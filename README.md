# 1218-lab — 雲端硬碟回顧靶機

一台**故意有漏洞**的「雲端硬碟」網站，給資安入門課的學生把早上學的 nmap → IDOR → SQL Injection 串成一條攻擊鏈，最後拿到 flag 交回簡報的「實作 4」。

> ⚠ 這是教學靶機，只能架在授權的課堂環境（教室區網）。不要放到公開網路上。

## 怎麼跑（Docker）

```bash
docker compose up -d        # 啟動，監聽 8080
docker compose restart      # 重開 = 資料全部還原（全班共用、有人打壞時用）
docker compose down         # 關閉
```

啟動後在同一台電腦開 <http://localhost:8080> 檢查；學生則連 `http://<你筆電的區網 IP>:8080`。

資料庫開在記憶體、每次啟動重新塞入，所以**不會被學生永久改壞，重啟即還原**。

不想用 Docker 也行（需要 Node 24+，用到內建的 `node:sqlite`）：

```bash
node server.js
```

## 自測

對執行中的靶機跑完整攻擊鏈，每一關都會 assert：

```bash
node test-chain.mjs                     # 預設打 localhost:8080
BASE=http://192.168.x.x:8080 node test-chain.mjs
```

## 攻擊鏈（老師參考，學生不要給）

| 關 | 學生做的事 | 漏洞 |
|----|-----------|------|
| 1 | nmap 掃到你筆電的 8080 | — |
| 2 | 用「名字 + 生日」登入 `xiaoming` | — |
| 3 | 左下「個人資料」→ `/profile?id=1` | — |
| 4 | 改網址 `id`，看到別人的名字 + 生日 | **IDOR** |
| 5 | 翻到 `admin`（id=5）的生日 → 登入 admin | — |
| 6 | admin 的「搜尋使用者」打單引號 | — |
| 7 | `' OR '1'='1` 撈出 super_admin 的帳密 | **SQL Injection** |
| 8 | 登入 super_admin → 看到 flag | — |

漏洞位置都在 `server.js` 裡標了 `⚠ 漏洞`。

## 帳號密碼（放進 tools 工具包發給學生的，只有起始帳號）

學生**只需要**起始帳號；其餘要靠攻擊鏈自己挖出來。

| 帳號 | 密碼（生日） | 身分 | 學生怎麼拿到 |
|------|-------------|------|-------------|
| `xiaoming` | `20050312` | user | **放進 tools 包發給學生** |
| `admin` | `19880815` | admin | 第 4 關 IDOR 挖到 |
| `super_admin` | `sup3r$ecret1218` | super_admin | 第 7 關 SQLi 挖到（它的生日 19800101 不是密碼） |

其他 `xiaohua / xiaomei / xiaogang / lily / jack` 是干擾用的一般帳號。

**flag**：`FLAG{sup3r_adm1n_1218_pwn3d}`　（可用環境變數 `FLAG` 換掉，見 `docker-compose.yml`）

## 上課前務必做

- **用防火牆只開 8080**。學生掃的是你整台筆電，別讓其他服務（SSH、列印）一起暴露。
- 確認學生的裝置和你筆電在同一個區網、連得到 `8080`。
