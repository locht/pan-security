// Fixture crypto — chứa pattern yếu để verify crypto-inventory
const crypto = require('crypto');

// YẾU: MD5
const hash = crypto.createHash('md5').update(data).digest('hex');

// YẾU: SHA1
const sig = crypto.createHash('sha1').update(data).digest('hex');

// YẾU: Math.random làm token
const token = Math.random().toString(36).substring(7);

// CỔ ĐIỂN: RSA-1024
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });

// CỔ ĐIỂN: ECDH P-256 (PQC candidate)
const ecdh = crypto.createECDH('prime256v1');

// OK: AES-256-GCM
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

// PQC (giả định): ML-KEM
// const kem = new MLKEM768();
