const crypto = require('crypto');
const forge = require('node-forge');

class CryptographicService {
  constructor() {
    this.aesKey = crypto.scryptSync(process.env.AES_SECRET || 'aes-master-key', 'salt', 32);
    this.desKey = crypto.scryptSync(process.env.DES_SECRET || 'des-master-key', 'salt', 8);
    this.rc4Key = crypto.scryptSync(process.env.RC4_SECRET || 'rc4-master-key', 'salt', 16);
  }

  encryptTier1(text) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', this.aesKey, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return { iv: iv.toString('hex'), data: encrypted, cipher: 'AES-256-CBC' };
  }

  decryptTier1(encryptedData, ivHex) {
    const iv = Buffer.from(ivHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-cbc', this.aesKey, iv);
    let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  encryptTier2(text) {
    const iv = crypto.randomBytes(8);
    const cipher = crypto.createCipheriv('des-cbc', this.desKey, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return { iv: iv.toString('hex'), data: encrypted, cipher: 'DES-CBC' };
  }

  decryptTier2(encryptedData, ivHex) {
    const iv = Buffer.from(ivHex, 'hex');
    const decipher = crypto.createDecipheriv('des-cbc', this.desKey, iv);
    let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  encryptTier3(text) {
    const cipher = crypto.createCipheriv('rc4', this.rc4Key, '');
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return { data: encrypted, cipher: 'RC4' };
  }

  decryptTier3(encryptedData) {
    const decipher = crypto.createDecipheriv('rc4', this.rc4Key, '');
    let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  generateUserKeys() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    return { publicKey, privateKey };
  }

  generateSigningCertificate({ name, username, email }) {
    const commonName = name || username || 'Document Signer';
    const contactEmail = email || `${username || 'signer'}@campus.local`;
    const passphrase = crypto.randomBytes(16).toString('hex');

    const keys = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate();

    cert.publicKey = keys.publicKey;
    cert.serialNumber = crypto.randomBytes(8).toString('hex');
    cert.validity.notBefore = new Date();
    cert.validity.notAfter = new Date();
    cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 5);

    const attrs = [
      { name: 'commonName', value: commonName },
      { name: 'emailAddress', value: contactEmail },
      { shortName: 'OU', value: username || commonName }
    ];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
      { name: 'basicConstraints', cA: false },
      {
        name: 'keyUsage',
        digitalSignature: true,
        nonRepudiation: true,
        keyEncipherment: true
      }
    ]);

    cert.sign(keys.privateKey, forge.md.sha256.create());

    const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
      keys.privateKey,
      [cert],
      passphrase,
      { algorithm: '3des' }
    );
    const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
    const p12Buffer = Buffer.from(p12Der, 'binary');

    return {
      publicCertificate: forge.pki.certificateToPem(cert),
      signingPrivateKey: forge.pki.privateKeyToPem(keys.privateKey),
      p12Base64: p12Buffer.toString('base64'),
      p12Passphrase: passphrase
    };
  }

  encryptSymmetricKeyForRecipient(symmetricKeyHex, ivHex, recipientPublicKeyPem) {
    const combinedPayload = JSON.stringify({ key: symmetricKeyHex, iv: ivHex });
    const buffer = Buffer.from(combinedPayload, 'utf8');
    const encryptedKey = crypto.publicEncrypt(
      {
        key: recipientPublicKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256'
      },
      buffer
    );
    return encryptedKey.toString('base64');
  }

  decryptSymmetricKeyWithPrivate(encryptedKeyBase64, userPrivateKeyPem) {
    const buffer = Buffer.from(encryptedKeyBase64, 'base64');
    const decryptedBuffer = crypto.privateDecrypt(
      {
        key: userPrivateKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256'
      },
      buffer
    );
    return JSON.parse(decryptedBuffer.toString('utf8'));
  }
}

module.exports = CryptographicService;