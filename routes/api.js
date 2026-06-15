// INTENTIONALLY VULNERABLE TEST FIXTURE - DO NOT DEPLOY TO PRODUCTION.
// All three required vulnerability classes live in this router and are
// reachable from request handlers with attacker-controlled input.

const express = require('express');
const axios = require('axios');
const vm = require('vm');
const { exec } = require('child_process');
const serialize = require('node-serialize');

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

// CHAIN step 1/2 (SSRF): fetch an attacker-supplied URL. The response body
// is handed to /run (or directly executed below) so attacker-controlled
// content reaches the vm sink. Attacker controls `url` => controls the body.
router.get('/fetch', async (req, res) => {
  try {
    // CHAIN step 1/2 (SSRF): request data flows into outbound fetch.
    const r = await axios.get(req.query.url);

    // CHAIN step 2/2 (code execution -> RCE): the fetched body (derived from
    // attacker-controlled `url`) is executed as JavaScript in the Node vm.
    // Dataflow: req.query.url -> axios.get -> r.data -> vm.runInNewContext.
    const sandbox = {};
    vm.runInNewContext(r.data, sandbox);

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

module.exports = router;
