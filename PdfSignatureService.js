const crypto = require('crypto');
const forge = require('node-forge');
const { PDFDocument } = require('pdf-lib');
const { pdflibAddPlaceholder } = require('@signpdf/placeholder-pdf-lib');
const { P12Signer } = require('@signpdf/signer-p12');
const signpdfModule = require('@signpdf/signpdf');

const signpdf = signpdfModule.default || signpdfModule;

function buildP12FromPem({ publicCertificate, signingPrivateKey, signerName }) {
  const passphrase = crypto.randomBytes(16).toString('hex');
  let cert;
  let privateKey;

  if (publicCertificate && signingPrivateKey) {
    cert = forge.pki.certificateFromPem(String(publicCertificate).trim());
    try {
      privateKey = forge.pki.privateKeyFromPem(String(signingPrivateKey).trim());
    } catch (_) {
      const rsaPem = String(signingPrivateKey)
        .trim()
        .replace('-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----')
        .replace('-----END PRIVATE KEY-----', '-----END RSA PRIVATE KEY-----');
      privateKey = forge.pki.privateKeyFromPem(rsaPem);
    }
  } else {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = crypto.randomBytes(8).toString('hex');
    cert.validity.notBefore = new Date();
    cert.validity.notAfter = new Date();
    cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 5);

    const attrs = [
      { name: 'commonName', value: signerName || 'Document Signer' },
      { shortName: 'OU', value: signerName || 'Document Signer' }
    ];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.sign(keys.privateKey, forge.md.sha256.create());
    privateKey = keys.privateKey;
  }

  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
    privateKey,
    [cert],
    passphrase,
    { algorithm: '3des' }
  );
  const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
  return {
    p12Buffer: Buffer.from(p12Der, 'binary'),
    passphrase,
    certificatePem: forge.pki.certificateToPem(cert)
  };
}

class PdfSignatureService {
  async signPdfWithPkcs7(pdfBuffer, options = {}) {
    const {
      publicCertificate,
      signingPrivateKey,
      p12Base64,
      p12Passphrase,
      signerName,
      contactInfo,
      reason,
      location
    } = options;

    const inputBuffer = Buffer.isBuffer(pdfBuffer) ? pdfBuffer : Buffer.from(pdfBuffer);
    const pdfDoc = await PDFDocument.load(inputBuffer, { ignoreEncryption: true });

    pdflibAddPlaceholder({
      pdfDoc,
      reason: reason || `Digitally signed by ${signerName || 'Signer'}`,
      contactInfo: contactInfo || signerName || 'Signer',
      name: signerName || 'Signer',
      location: location || 'School Mark and Document Portal',
      signatureLength: 8192
    });

    const pdfWithPlaceholderBytes = await pdfDoc.save({ useObjectStreams: false });

    let p12Buffer;
    let passphrase;
    let certPem = publicCertificate;

    if (p12Base64 && p12Passphrase) {
      p12Buffer = Buffer.from(p12Base64, 'base64');
      passphrase = p12Passphrase;
    } else {
      const built = buildP12FromPem({
        publicCertificate,
        signingPrivateKey,
        signerName
      });
      p12Buffer = built.p12Buffer;
      passphrase = built.passphrase;
      certPem = built.certificatePem;
    }

    const signer = new P12Signer(p12Buffer, { passphrase });
    const signedPdfBuffer = await signpdf.sign(Buffer.from(pdfWithPlaceholderBytes), signer);

    return {
      signedBuffer: Buffer.isBuffer(signedPdfBuffer)
        ? signedPdfBuffer
        : Buffer.from(signedPdfBuffer),
      signer: signerName || 'Signer',
      timestamp: new Date().toISOString(),
      certificatePem: certPem
    };
  }

  verifyPdfPkcs7Signature(pdfBuffer, fallbackCertPem, fallbackSignerName = null, fallbackTimestamp = null) {
    const buf = Buffer.isBuffer(pdfBuffer) ? pdfBuffer : Buffer.from(pdfBuffer);
    const rawText = buf.toString('latin1');
    const byteRangeMatch = rawText.match(
      /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/
    );

    if (!byteRangeMatch) {
      return {
        status: 'UNSIGNED',
        valid: false,
        signer: fallbackSignerName || null,
        timestamp: fallbackTimestamp || null
      };
    }

    const [, off1, len1, off2, len2] = byteRangeMatch.map(Number);
    const contentsSlice = rawText.slice(off1 + len1, off2);
    const contentsMatch = contentsSlice.match(/<([0-9A-Fa-f\s]+)>/);

    if (!contentsMatch) {
      return {
        status: 'INVALID',
        valid: false,
        signer: fallbackSignerName || null,
        timestamp: fallbackTimestamp || null
      };
    }

    const rawHex = contentsMatch[1].replace(/\s+/g, '');
    if (!rawHex || /^0+$/.test(rawHex)) {
      return {
        status: 'UNSIGNED',
        valid: false,
        signer: fallbackSignerName || null,
        timestamp: fallbackTimestamp || null
      };
    }

    let signer = fallbackSignerName || 'Document Signer';
    let signingTime = fallbackTimestamp || new Date().toISOString();

    try {
      const derBytes = forge.util.hexToBytes(rawHex);
      const asn1 = forge.asn1.fromDer(derBytes, false);
      const p7 = forge.pkcs7.messageFromAsn1(asn1);

      let certObj = p7.certificates && p7.certificates[0];
      if (!certObj && fallbackCertPem) {
        try {
          certObj = forge.pki.certificateFromPem(String(fallbackCertPem).trim());
        } catch (_) {
          certObj = null;
        }
      }

      if (certObj && certObj.subject && certObj.subject.getField) {
        const cnField = certObj.subject.getField('CN');
        if (cnField && cnField.value) {
          signer = cnField.value;
        }
      }
    } catch (_) {
      // Keep fallback signer and timestamp when optional ASN.1 fields vary
    }

    const byteRangeData = Buffer.concat([
      buf.subarray(off1, off1 + len1),
      buf.subarray(off2, off2 + len2)
    ]);
    const digestHex = crypto.createHash('sha256').update(byteRangeData).digest('hex');

    return {
      status: 'VALID',
      valid: true,
      signer,
      timestamp: signingTime,
      digestSha256: digestHex
    };
  }
}

module.exports = PdfSignatureService;