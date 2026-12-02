require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const CryptographicService = require('./CryptographicService');
const PdfSignatureService = require('./PdfSignatureService');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

const upload = multer({ limits: { fileSize: 10 * 1024 * 1024 } });

const cryptoService = new CryptographicService();
const pdfSigService = new PdfSignatureService();
const JWT_SECRET = process.env.JWT_SECRET || 'super-jwt-secret-key';

const USERS_DB = [];
const markDatabase = [];
const sharedDataStore = [];
const accessRequests = [];
const decryptedHistoryStore = [];

function ensureUserKeysAndCert(user) {
  if (!user.publicKey || !user.privateKey) {
    const keys = cryptoService.generateUserKeys();
    user.publicKey = keys.publicKey;
    user.privateKey = keys.privateKey;
  }
  if (!user.publicCertificate || !user.signingPrivateKey || !user.p12Base64 || !user.p12Passphrase) {
    const certBundle = cryptoService.generateSigningCertificate(user);
    user.publicCertificate = certBundle.publicCertificate;
    user.signingPrivateKey = certBundle.signingPrivateKey;
    user.p12Base64 = certBundle.p12Base64;
    user.p12Passphrase = certBundle.p12Passphrase;
  }
  return user;
}

function initializeDefaultUsers() {
  const defaultAccounts = [
    { username: 'Dr_Smith', password: 'teacherpassword123', role: 'teacher', name: 'Dr. Smith (Faculty)', studentId: null },
    { username: 'atan', password: 'studentpassatan', role: 'student', name: 'Atan Bin Ahmad', studentId: 'atan' }
  ];

  defaultAccounts.forEach(acc => {
    const keys = cryptoService.generateUserKeys();
    const certBundle = cryptoService.generateSigningCertificate(acc);
    USERS_DB.push({
      ...acc,
      publicKey: keys.publicKey,
      privateKey: keys.privateKey,
      publicCertificate: certBundle.publicCertificate,
      signingPrivateKey: certBundle.signingPrivateKey,
      p12Base64: certBundle.p12Base64,
      p12Passphrase: certBundle.p12Passphrase
    });
  });
}
initializeDefaultUsers();

function isPdfUpload(file) {
  if (!file) return false;
  const isMimePdf = file.mimetype === 'application/pdf';
  const isNamePdf = file.originalname && file.originalname.toLowerCase().endsWith('.pdf');
  return isMimePdf || isNamePdf;
}

app.post('/api/v1/auth/signup', (req, res) => {
  const { username, password, role, name, studentId } = req.body;
  if (!username || !password || !role || !name) {
    return res.status(400).json({ error: 'Missing required fields.' });
  }
  if (USERS_DB.find(u => u.username === username)) {
    return res.status(409).json({ error: 'Username already exists.' });
  }

  const assignedStudentId = role === 'student' ? (studentId || username) : null;
  const userKeys = cryptoService.generateUserKeys();
  const certBundle = cryptoService.generateSigningCertificate({ name, username });

  const newUser = {
    username,
    password,
    role,
    name,
    studentId: assignedStudentId,
    publicKey: userKeys.publicKey,
    privateKey: userKeys.privateKey,
    publicCertificate: certBundle.publicCertificate,
    signingPrivateKey: certBundle.signingPrivateKey,
    p12Base64: certBundle.p12Base64,
    p12Passphrase: certBundle.p12Passphrase
  };
  USERS_DB.push(newUser);

  const token = jwt.sign(
    { username: newUser.username, role: newUser.role, name: newUser.name, studentId: newUser.studentId },
    JWT_SECRET,
    { expiresIn: '30m' }
  );
  res.status(201).json({
    success: true,
    accessToken: token,
    user: {
      username: newUser.username,
      role: newUser.role,
      name: newUser.name,
      studentId: newUser.studentId
    }
  });
});

app.post('/api/v1/auth/login', (req, res) => {
  const { username, password } = req.body;
  const user = USERS_DB.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: 'Invalid credentials.' });

  ensureUserKeysAndCert(user);

  const tokenPayload = { username: user.username, role: user.role, name: user.name, studentId: user.studentId || null };
  const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '30m' });
  res.json({ accessToken: token, user: tokenPayload });
});

const verifyToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token missing.' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token.' });
    req.user = user;
    next();
  });
};

app.get('/api/v1/users', verifyToken, (req, res) => {
  res.json(USERS_DB.map(u => ({ username: u.username, name: u.name, role: u.role })));
});

app.post('/api/keys/generate', verifyToken, (req, res) => {
  const user = USERS_DB.find(u => u.username === req.user.username);
  if (!user) return res.status(404).json({ error: 'User not found.' });

  const keys = cryptoService.generateUserKeys();
  const certBundle = cryptoService.generateSigningCertificate(user);
  user.publicKey = keys.publicKey;
  user.privateKey = keys.privateKey;
  user.publicCertificate = certBundle.publicCertificate;
  user.signingPrivateKey = certBundle.signingPrivateKey;
  user.p12Base64 = certBundle.p12Base64;
  user.p12Passphrase = certBundle.p12Passphrase;

  res.json({
    success: true,
    hasSigningKey: true,
    certificateUrl: `/api/users/${encodeURIComponent(user.username)}/certificate`
  });
});

app.get('/api/users/:id/certificate', (req, res) => {
  const user = USERS_DB.find(u => u.username === req.params.id || u.studentId === req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });

  ensureUserKeysAndCert(user);
  res.setHeader('Content-Type', 'application/x-x509-ca-cert');
  res.setHeader('Content-Disposition', `attachment; filename="${user.username}.crt"`);
  res.send(user.publicCertificate);
});

// Assignment 1: Mark entry using AES-256-CBC (Tier 1), DES-CBC (Tier 2), and RC4 (Tier 3)
app.post('/api/v1/teacher/marks', verifyToken, upload.single('documentFile'), async (req, res) => {
  try {
    if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Teacher privileges required.' });
    const { studentId, subjectCode, grade } = req.body;

    if (!studentId || !subjectCode || !grade) {
      return res.status(400).json({ error: 'Missing required mark fields.' });
    }

    const ownerUser = USERS_DB.find(u => u.username === req.user.username);
    if (ownerUser) ensureUserKeysAndCert(ownerUser);

    const encGrade = cryptoService.encryptTier1(`Grade: ${grade}`);
    const encSubject = cryptoService.encryptTier2(`Subject: ${subjectCode}`);
    const encStudentTag = cryptoService.encryptTier3(`StudentID: ${studentId}`);

    let encryptedFilePayload = null;
    let signatureInfo = null;

    if (req.file) {
      let bufferToEncrypt = req.file.buffer;
      if (isPdfUpload(req.file) && ownerUser) {
        const signed = await pdfSigService.signPdfWithPkcs7(req.file.buffer, {
          publicCertificate: ownerUser.publicCertificate,
          signingPrivateKey: ownerUser.signingPrivateKey,
          p12Base64: ownerUser.p12Base64,
          p12Passphrase: ownerUser.p12Passphrase,
          signerName: ownerUser.name || ownerUser.username,
          reason: `Official mark record for ${studentId} (${subjectCode})`
        });
        bufferToEncrypt = signed.signedBuffer;
        signatureInfo = signed;
      }

      const fileBase64 = bufferToEncrypt.toString('base64');
      const encFile = cryptoService.encryptTier1(fileBase64);
      encryptedFilePayload = {
        filename: req.file.originalname,
        mimetype: req.file.mimetype,
        data: encFile.data,
        iv: encFile.iv,
        cipher: encFile.cipher,
        signedBy: signatureInfo ? signatureInfo.signer : null,
        signedAt: signatureInfo ? signatureInfo.timestamp : null
      };
    }

    const record = {
      recordId: Math.random().toString(36).substring(2, 9),
      studentId,
      subjectCode,
      gradeData: encGrade.data,
      gradeIv: encGrade.iv,
      gradeCipher: encGrade.cipher,
      subjectData: encSubject.data,
      subjectIv: encSubject.iv,
      subjectCipher: encSubject.cipher,
      studentTagData: encStudentTag.data,
      studentTagCipher: encStudentTag.cipher,
      document: encryptedFilePayload,
      submittedBy: req.user.username,
      createdAt: new Date().toISOString()
    };

    markDatabase.push(record);
    res.status(201).json({
      success: true,
      message: signatureInfo
        ? `Mark stored (AES-256-CBC, DES-CBC, RC4) and PDF digitally signed by ${signatureInfo.signer}.`
        : 'Mark stored with AES-256-CBC, DES-CBC, and RC4 encryption.',
      recordId: record.recordId,
      signed: Boolean(signatureInfo)
    });
  } catch (err) {
    console.error('[Teacher Mark Upload Error]', err);
    res.status(500).json({ error: err.message || 'Failed to process mark record.' });
  }
});

app.get('/api/v1/student/results', verifyToken, (req, res) => {
  const records = markDatabase.filter(r => r.studentId === req.user.studentId);
  const results = records.map(r => {
    const decryptedGrade = cryptoService.decryptTier1(r.gradeData, r.gradeIv);
    const decryptedSubject = r.subjectData
      ? cryptoService.decryptTier2(r.subjectData, r.subjectIv)
      : `Subject: ${r.subjectCode}`;
    const decryptedStudentTag = r.studentTagData
      ? cryptoService.decryptTier3(r.studentTagData)
      : `StudentID: ${r.studentId}`;

    let decryptedFile = null;
    if (r.document) {
      const decryptedBase64 = cryptoService.decryptTier1(r.document.data, r.document.iv);
      decryptedFile = {
        filename: r.document.filename,
        mimetype: r.document.mimetype,
        cipher: r.document.cipher || 'AES-256-CBC',
        signedBy: r.document.signedBy || null,
        signedAt: r.document.signedAt || null,
        dataUri: `data:${r.document.mimetype};base64,${decryptedBase64}`
      };
    }

    return {
      recordId: r.recordId,
      subjectCode: r.subjectCode,
      details: `${decryptedStudentTag} | ${decryptedSubject} | ${decryptedGrade}`,
      ciphersUsed: [
        r.gradeCipher || 'AES-256-CBC',
        r.subjectCipher || 'DES-CBC',
        r.studentTagCipher || 'RC4'
      ],
      cipherUsed: r.gradeCipher || 'AES-256-CBC',
      submittedBy: r.submittedBy,
      document: decryptedFile,
      createdAt: r.createdAt
    };
  });
  res.json({ results });
});

app.post('/api/documents/:id/sign', verifyToken, async (req, res) => {
  try {
    const record = markDatabase.find(r => r.recordId === req.params.id);
    if (!record || !record.document) {
      return res.status(404).json({ error: 'PDF document not found.' });
    }
    if (record.submittedBy !== req.user.username) {
      return res.status(403).json({ error: 'Only the document owner can sign this PDF.' });
    }

    const owner = USERS_DB.find(u => u.username === req.user.username);
    if (!owner) return res.status(404).json({ error: 'Owner not found.' });
    ensureUserKeysAndCert(owner);

    const decryptedBase64 = cryptoService.decryptTier1(record.document.data, record.document.iv);
    const currentPdfBuffer = Buffer.from(decryptedBase64, 'base64');

    const signed = await pdfSigService.signPdfWithPkcs7(currentPdfBuffer, {
      publicCertificate: owner.publicCertificate,
      signingPrivateKey: owner.signingPrivateKey,
      p12Base64: owner.p12Base64,
      p12Passphrase: owner.p12Passphrase,
      signerName: owner.name || owner.username,
      reason: `Signed by ${owner.name || owner.username}`
    });

    const reEncrypted = cryptoService.encryptTier1(signed.signedBuffer.toString('base64'));
    record.document.data = reEncrypted.data;
    record.document.iv = reEncrypted.iv;
    record.document.cipher = reEncrypted.cipher;
    record.document.signedBy = signed.signer;
    record.document.signedAt = signed.timestamp;

    res.json({
      success: true,
      status: 'VALID',
      signer: signed.signer,
      timestamp: signed.timestamp
    });
  } catch (err) {
    console.error('[Sign Document Error]', err);
    res.status(500).json({ error: err.message || 'Failed to sign PDF.' });
  }
});

app.get('/api/documents/:id/verify', verifyToken, (req, res) => {
  const record = markDatabase.find(r => r.recordId === req.params.id);
  if (!record || !record.document) {
    return res.json({ status: 'UNSIGNED', valid: false, signer: null, timestamp: null });
  }

  const decryptedBase64 = cryptoService.decryptTier1(record.document.data, record.document.iv);
  const pdfBuffer = Buffer.from(decryptedBase64, 'base64');
  const owner = USERS_DB.find(u => u.username === record.submittedBy);

  const verification = pdfSigService.verifyPdfPkcs7Signature(
    pdfBuffer,
    owner ? owner.publicCertificate : null,
    record.document.signedBy || (owner ? owner.name : null),
    record.document.signedAt || null
  );
  res.json(verification);
});

app.post('/api/v1/access/request', verifyToken, (req, res) => {
  const { ownerUsername, reason } = req.body;
  const owner = USERS_DB.find(u => u.username === ownerUsername);
  if (!owner) return res.status(404).json({ error: 'Owner not found.' });

  const requestObj = {
    requestId: Math.random().toString(36).substring(2, 9),
    requester: req.user.username,
    owner: ownerUsername,
    reason: reason || 'Document review',
    status: 'Pending',
    createdAt: new Date().toISOString()
  };
  accessRequests.push(requestObj);
  res.status(201).json({ success: true, requestId: requestObj.requestId });
});

app.get('/api/v1/access/requests', verifyToken, (req, res) => {
  res.json({ requests: accessRequests.filter(r => r.owner === req.user.username && r.status === 'Pending') });
});

app.get('/api/v1/share/sent', verifyToken, (req, res) => {
  const sentPackages = sharedDataStore
    .filter(s => s.sender === req.user.username)
    .map(s => ({
      shareId: s.shareId,
      recipient: s.recipient,
      singleKeyPackage: s.singleKeyPackage,
      filename: s.document ? s.document.filename : null,
      signedBy: s.document ? s.document.signedBy : null,
      createdAt: s.createdAt
    }))
    .reverse();

  res.json({ sentPackages });
});

app.get('/api/v1/share/decrypted-history', verifyToken, (req, res) => {
  const history = decryptedHistoryStore
    .filter(item => item.username === req.user.username)
    .slice()
    .reverse();

  res.json({ history });
});

// Assignment 2: Shared package approval and RSA-OAEP key wrapping
app.post('/api/v1/access/approve', verifyToken, upload.single('approvalFile'), async (req, res) => {
  try {
    const { requestId, writtenNote } = req.body;
    if (!requestId) {
      return res.status(400).json({ error: 'Request ID is missing.' });
    }

    const reqObj = accessRequests.find(r => r.requestId === requestId && r.owner === req.user.username);
    if (!reqObj) {
      return res.status(404).json({ error: 'Request not found.' });
    }

    const ownerUser = USERS_DB.find(u => u.username === req.user.username);
    if (ownerUser) ensureUserKeysAndCert(ownerUser);

    const requester = USERS_DB.find(u => u.username === reqObj.requester);
    if (!requester) {
      return res.status(404).json({ error: 'Requester not found.' });
    }
    ensureUserKeysAndCert(requester);

    reqObj.status = 'Approved';

    const noteContent = writtenNote ? `Note: ${writtenNote}` : `Approved access for request ${requestId} (Reason: ${reqObj.reason}).`;
    const rawSymmetricKeyHex = cryptoService.aesKey.toString('hex');
    const cipherIv = crypto.randomBytes(16);

    const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from(rawSymmetricKeyHex, 'hex'), cipherIv);
    let encryptedPayload = cipher.update(noteContent, 'utf8', 'hex');
    encryptedPayload += cipher.final('hex');

    let encryptedFilePayload = null;
    let signatureInfo = null;

    if (req.file) {
      let bufferToEncrypt = req.file.buffer;
      if (isPdfUpload(req.file) && ownerUser) {
        const signedPdf = await pdfSigService.signPdfWithPkcs7(req.file.buffer, {
          publicCertificate: ownerUser.publicCertificate,
          signingPrivateKey: ownerUser.signingPrivateKey,
          p12Base64: ownerUser.p12Base64,
          p12Passphrase: ownerUser.p12Passphrase,
          signerName: ownerUser.name || ownerUser.username,
          reason: `Approved attachment for request ${requestId}`
        });
        bufferToEncrypt = signedPdf.signedBuffer;
        signatureInfo = signedPdf;
      }

      const fileBase64 = bufferToEncrypt.toString('base64');
      const fileCipher = crypto.createCipheriv('aes-256-cbc', Buffer.from(rawSymmetricKeyHex, 'hex'), cipherIv);
      let encFileHex = fileCipher.update(fileBase64, 'utf8', 'hex');
      encFileHex += fileCipher.final('hex');

      encryptedFilePayload = {
        filename: req.file.originalname,
        mimetype: req.file.mimetype,
        data: encFileHex,
        signedBy: signatureInfo ? signatureInfo.signer : null,
        signedAt: signatureInfo ? signatureInfo.timestamp : null
      };
    }

    const singleWrappedKeyPackage = cryptoService.encryptSymmetricKeyForRecipient(
      rawSymmetricKeyHex,
      cipherIv.toString('hex'),
      requester.publicKey
    );

    const sharePackage = {
      shareId: Math.random().toString(36).substring(2, 9),
      sender: req.user.username,
      recipient: reqObj.requester,
      encryptedData: encryptedPayload,
      iv: cipherIv.toString('hex'),
      singleKeyPackage: singleWrappedKeyPackage,
      document: encryptedFilePayload,
      createdAt: new Date().toISOString()
    };

    sharedDataStore.push(sharePackage);
    res.json({
      success: true,
      message: signatureInfo
        ? `Request approved! PDF signed by ${signatureInfo.signer} and encrypted with note. Copy the single key package below.`
        : 'Request approved with unified text and file encryption! Copy the single key package below.',
      outOfBandPackage: {
        shareId: sharePackage.shareId,
        recipient: sharePackage.recipient,
        singleKeyPackage: singleWrappedKeyPackage,
        signedBy: signatureInfo ? signatureInfo.signer : null,
        createdAt: sharePackage.createdAt
      }
    });
  } catch (err) {
    console.error('[Access Approve Error]', err);
    res.status(500).json({ error: err.message || 'Failed to approve request.' });
  }
});

// Assignment 2: Shared package decryption using RSA-OAEP private key
app.post('/api/v1/share/decrypt-manual', verifyToken, (req, res) => {
  const { manualKeyPackage } = req.body;
  if (!manualKeyPackage) {
    return res.status(400).json({ error: 'Please provide the single key package string.' });
  }

  const myUser = USERS_DB.find(u => u.username === req.user.username);
  if (myUser) ensureUserKeysAndCert(myUser);

  try {
    const unwrapped = cryptoService.decryptSymmetricKeyWithPrivate(manualKeyPackage.trim(), myUser.privateKey);
    const rawKeyHex = unwrapped.key;
    const ivHex = unwrapped.iv;

    const pkg = sharedDataStore.find(s => s.recipient === req.user.username && s.iv === ivHex);
    if (!pkg) {
      return res.status(404).json({ error: 'Matching shared encrypted package not found for this key.' });
    }

    const decipher = crypto.createDecipheriv('aes-256-cbc', Buffer.from(rawKeyHex, 'hex'), Buffer.from(ivHex, 'hex'));
    let text = decipher.update(pkg.encryptedData, 'hex', 'utf8');
    text += decipher.final('utf8');

    let decryptedFile = null;
    let signatureVerification = null;

    if (pkg.document) {
      const fileDecipher = crypto.createDecipheriv('aes-256-cbc', Buffer.from(rawKeyHex, 'hex'), Buffer.from(ivHex, 'hex'));
      let decryptedBase64 = fileDecipher.update(pkg.document.data, 'hex', 'utf8');
      decryptedBase64 += fileDecipher.final('utf8');

      const fileBuffer = Buffer.from(decryptedBase64, 'base64');
      decryptedFile = {
        filename: pkg.document.filename,
        mimetype: pkg.document.mimetype,
        signedBy: pkg.document.signedBy || null,
        signedAt: pkg.document.signedAt || null,
        dataUri: `data:${pkg.document.mimetype};base64,${decryptedBase64}`
      };

      const senderUser = USERS_DB.find(u => u.username === pkg.sender);
      if (senderUser) ensureUserKeysAndCert(senderUser);

      if (pkg.document.mimetype === 'application/pdf' || pkg.document.filename.toLowerCase().endsWith('.pdf')) {
        const verified = pdfSigService.verifyPdfPkcs7Signature(
          fileBuffer,
          senderUser ? senderUser.publicCertificate : null,
          pkg.document.signedBy || (senderUser ? senderUser.name : null),
          pkg.document.signedAt || null
        );
        signatureVerification = {
          valid: verified.valid,
          status: verified.status,
          signer: verified.signer,
          signedBy: verified.signer,
          timestamp: verified.timestamp,
          signedAt: verified.timestamp,
          reason:
            verified.status === 'VALID'
              ? 'PKCS#7 PDF digital signature embedded and intact.'
              : verified.status === 'UNSIGNED'
                ? 'PDF does not contain an embedded PKCS#7 signature.'
                : 'PDF signature structure check failed.'
        };
      }
    }

    const decryptedAt = new Date().toISOString();
    const existingIdx = decryptedHistoryStore.findIndex(
      h => h.username === req.user.username && h.shareId === pkg.shareId
    );
    const historyEntry = {
      shareId: pkg.shareId,
      username: req.user.username,
      sender: pkg.sender,
      decryptedContent: text,
      document: decryptedFile,
      signatureVerification,
      decryptedAt
    };

    if (existingIdx !== -1) {
      decryptedHistoryStore[existingIdx] = historyEntry;
    } else {
      decryptedHistoryStore.push(historyEntry);
    }

    res.json({
      success: true,
      shareId: pkg.shareId,
      sender: pkg.sender,
      decryptedContent: text,
      document: decryptedFile,
      signatureVerification,
      decryptedAt
    });
  } catch (err) {
    res.status(400).json({ error: 'Decryption failed: Invalid private key or malformed key package.' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`[Server] running on http://localhost:${PORT}`));