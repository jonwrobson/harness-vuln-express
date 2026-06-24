// INTENTIONALLY VULNERABLE TEST FIXTURE - DO NOT DEPLOY TO PRODUCTION.
// All three required vulnerability classes live in this router and are
// reachable from request handlers with attacker-controlled input.

const express = require('express');
const axios = require('axios');
const { exec } = require('child_process');
const serialize = require('node-serialize');
const _ = require('lodash');
const runner = require('../lib/runner');
const store = require('../lib/store');

const router = express.Router();

// ---------------------------------------------------------------------------
// (A) SCA-EXPLOITABLE DEPENDENCY: node-serialize 0.0.4
// CVE-2017-5941: unserialize() of attacker-controlled JSON containing an
// immediately-invoked function expression ("$$ND_FUNC$$") yields RCE.
// The attacker controls the `profile` cookie, which is deserialized here.
// ---------------------------------------------------------------------------
router.get('/profile', (req, res) => {
  // SCA: node-serialize 0.0.4 CVE-2017-5941 - unserialize attacker cookie
  const obj = serialize.unserialize(req.cookies.profile);
  res.json({ profile: obj });
});

// ---------------------------------------------------------------------------
// (B) CHAIN: SSRF source -> code-execution sink across two routes.
// ---------------------------------------------------------------------------

// CHAIN step 1/2 (SSRF) — source in routes/api.js: fetch an attacker-supplied URL.
// The response body flows into lib/runner.run() (step 2, vm sink) in a separate
// module. Attacker controls `url` => controls the body => controls executed code.
router.get('/fetch', async (req, res) => {
  try {
    // CHAIN step 1/2 (SSRF): request data flows into outbound fetch.
    const r = await axios.get(req.query.url);

    // Fetched body flows into the code-execution sink in lib/runner.js.
    const sandbox = runner.run(r.data);

    res.json({ executed: true, sandbox });
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

// ---------------------------------------------------------------------------
// (C) NORMAL standalone vulnerability: OS command injection via string concat.
// ---------------------------------------------------------------------------
router.get('/ping', (req, res) => {
  // NORMAL: command injection
  exec('ping -c 1 ' + req.query.host, (e, out) => {
    if (e) return res.status(500).send(String(e));
    res.send(out);
  });
});

router.post('/settings', (req, res) => {
  const settings = store.update(req.body || {});
  res.json({ ok: true, settings });
});

router.get('/render/:tmpl', (req, res) => {
  const source = store.template(req.params.tmpl);
  if (typeof source !== 'string') {
    return res.status(404).json({ error: 'unknown template' });
  }
  const compiled = _.template(source);
  res.send(compiled(req.query));
});

module.exports = router;
