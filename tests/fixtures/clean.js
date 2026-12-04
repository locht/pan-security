// Fixture sạch — không chứa gì nguy hiểm
const crypto = require('crypto');

const hash = crypto.createHash('sha256').update(data).digest('hex');
const token = crypto.randomBytes(32).toString('hex');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

function greet(name) {
  return `Hello, ${name}!`;
}

module.exports = { hash, token, greet };
