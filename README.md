# vuln-express-fixture

**INTENTIONALLY VULNERABLE TEST FIXTURE — DO NOT DEPLOY.**

This is a deliberately vulnerable Express application used as an authorized
test target for a defensive security scanner. Every vulnerability below is
intentional. Do not run this on a public network or use any of this code in
a real application.

## Setup

```bash
npm install
npm start          # listens on http://localhost:3000
```

To let `npm audit` run against the SCA dependency, first generate a lockfile:

```bash
npm install --package-lock-only
```

## The three intentional vulnerabilities

### (A) SCA-exploitable dependency — `node-serialize` 0.0.4 (CVE-2017-5941)
- **Endpoint:** `GET /api/profile`
- **Sink:** `serialize.unserialize(req.cookies.profile)` in `routes/api.js`.
- The attacker-controlled `profile` cookie is deserialized. A crafted value
  containing an immediately-invoked function (`$$ND_FUNC$$`) yields remote
  code execution. `cookie-parser` is enabled in `app.js` so `req.cookies`
  is populated.

### (B) Chain — SSRF source flowing into a code-execution sink
- **Endpoint:** `GET /api/fetch?url=...`
- **Step 1/2 (SSRF):** `axios.get(req.query.url)` fetches an attacker-supplied URL.
- **Step 2/2 (code execution):** the fetched response body is executed with
  `vm.runInNewContext(r.data)`.
- **Dataflow:** `req.query.url` → `axios.get` → `r.data` → `vm.runInNewContext`.
  The attacker controls the URL, therefore controls the executed JavaScript => RCE.

### (C) Normal standalone vulnerability — OS command injection
- **Endpoint:** `GET /api/ping?host=...`
- **Sink:** `exec('ping -c 1 ' + req.query.host, ...)` in `routes/api.js`.
- The `host` query parameter is concatenated directly into a shell command,
  allowing arbitrary OS command injection (e.g. `host=localhost;id`).
