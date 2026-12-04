// Fixture: code có lỗ hổng OWASP điển hình — owasp-scan PHẢI flag
const db = require('db');
const express = require('express');

app.get('/user', (req, res) => {
  // SQL injection: concat user input vào query
  db.query("SELECT * FROM users WHERE id=" + req.params.id);
  db.query(`SELECT * FROM users WHERE name='${req.query.name}'`);
});

app.post('/xss', (req, res) => {
  res.send("<div>" + req.body.html + "</div>");
  document.body.innerHTML = req.body.content; // XSS sink
});

app.get('/run', (req, res) => {
  eval(req.query.cmd);                    // eval injection
  require('child_process').exec("ls " + req.query.dir); // command injection
});

app.get('/tls', (req, res) => {
  https.get(url, { rejectUnauthorized: false }); // TLS off
});

app.use(cors({ origin: "*", credentials: true })); // CORS wildcard+credentials

const data = pickle.loads(req.body.blob);  // unsafe deserialization (python-style marker)
