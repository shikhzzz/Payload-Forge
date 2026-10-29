/*
 * DELIBERATELY VULNERABLE Node.js app  —  CVE-2017-5941 demo target
 * -----------------------------------------------------------------
 * Calls node-serialize .unserialize() on an attacker-controlled cookie, which
 * allows remote code execution. This exists ONLY as a target for the Payload
 * Forge framework in an isolated lab. DO NOT expose it to any real network.
 *
 * Run (on the machine you want to be the victim — e.g. Kali or the target VM):
 *     npm install
 *     node server.js
 * Then from Payload Forge select "Node.js Deserialization RCE" with the app's
 * host as the target and port 3000.
 *
 * Author: Shikha S | Internship project — Phase 2
 */
var express = require('express');
var cookieParser = require('cookie-parser');
var serialize = require('node-serialize');

var app = express();
app.use(cookieParser());

// serve static files from this dir so the exploit can read back rce_proof.txt
app.use(express.static(__dirname));

app.get('/', function (req, res) {
  if (req.cookies && req.cookies.profile) {
    var str = Buffer.from(req.cookies.profile, 'base64').toString();
    // *** VULNERABLE LINE: untrusted input passed to unserialize() ***
    var obj = serialize.unserialize(str);
    res.send('Welcome back, ' + (obj.username || 'guest'));
  } else {
    var seed = Buffer.from('{"username":"guest"}').toString('base64');
    res.cookie('profile', seed);
    res.send('Hello — a profile cookie has been set. Refresh to be greeted.');
  }
});

var PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', function () {
  console.log('[vulnerable-node-app] listening on 0.0.0.0:' + PORT +
              '  (CVE-2017-5941 node-serialize RCE target — lab only)');
});
