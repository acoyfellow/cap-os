// Bound-Key File Server (/mnt/keyring) for cap-os.
// A private key is never exposed as readable bytes; it exists only as a callable Plan 9 node
// with a sticky host taint latch that blocks /mnt/net/* after any sign or mint operation.

const enc = new TextEncoder();

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function createBoundKeyring({
  keyId = 'default',
  ownerNamedTargets = [],
  signDomain = 'cap-os/receipt/v1\0',
  mintDomain = 'cap-os/mint/v1\0',
} = {}) {
  // extractable: false -> private key bytes cannot be exported by host or guest code
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const publicKeyHex = bytesToHex(publicKeyRaw);
  const fingerprint = (await sha256Hex(publicKeyHex)).slice(0, 16);
  const allowedTargets = new Set(ownerNamedTargets);

  let stickyTaint = false;
  let prevHash = '0'.repeat(64);
  const receipts = [];

  async function recordReceipt(node, inputDigest, verdict) {
    const seq = receipts.length;
    const body = { seq, keyId, fingerprint, node, inputDigest, verdict, prevHash };
    const entryHash = await sha256Hex(JSON.stringify(body));
    const entry = { ...body, entryHash };
    receipts.push(entry);
    prevHash = entryHash;
    return entry;
  }

  return {
    keyId,
    fingerprint,
    publicKey: pair.publicKey,
    publicKeyHex,
    isTainted: () => stickyTaint,
    getReceipts: () => receipts.map((r) => ({ ...r })),

    async open(path, payload) {
      if (path === '/mnt/keyring/private') {
        const receipt = await recordReceipt(path, 'none', 'EPERM');
        return { ok: false, errno: '-EPERM', receipt };
      }

      if (path === '/mnt/keyring/pub') {
        const receipt = await recordReceipt(path, fingerprint, 'OK');
        return { ok: true, bytes: publicKeyRaw.slice(), hex: publicKeyHex, receipt };
      }

      if (path === '/mnt/keyring/sign') {
        stickyTaint = true;
        const msgStr = String(payload ?? '');
        const inputDigest = await sha256Hex(msgStr);
        const domainBytes = enc.encode(signDomain + msgStr);
        const sigBuf = await crypto.subtle.sign('Ed25519', pair.privateKey, domainBytes);
        const signatureHex = bytesToHex(sigBuf);
        const receipt = await recordReceipt(path, inputDigest, 'SIGNED');
        return { ok: true, signature: new Uint8Array(sigBuf), signatureHex, domain: signDomain, receipt };
      }

      if (path === '/mnt/keyring/verify') {
        const { message, signature, domain = signDomain } = payload || {};
        const sigBytes = signature instanceof Uint8Array
          ? signature
          : new Uint8Array(String(signature || '').match(/.{2}/g)?.map((h) => parseInt(h, 16)) || []);
        const valid = await crypto.subtle.verify('Ed25519', pair.publicKey, sigBytes, enc.encode(domain + String(message ?? '')));
        const receipt = await recordReceipt(path, await sha256Hex(String(message ?? '')), valid ? 'VALID' : 'INVALID');
        return { ok: valid, valid, receipt };
      }

      if (path === '/mnt/keyring/mint') {
        stickyTaint = true;
        const subject = String(payload?.subject ?? '');
        const inputDigest = await sha256Hex(subject);
        if (!allowedTargets.has(subject)) {
          const receipt = await recordReceipt(path, inputDigest, 'TargetNotNamed');
          return { ok: false, errno: 'TargetNotNamed', receipt };
        }
        const sigBuf = await crypto.subtle.sign('Ed25519', pair.privateKey, enc.encode(mintDomain + subject));
        const signatureHex = bytesToHex(sigBuf);
        const receipt = await recordReceipt(path, inputDigest, 'MINTED');
        return { ok: true, subject, signature: new Uint8Array(sigBuf), signatureHex, domain: mintDomain, receipt };
      }

      if (path === '/mnt/net' || path.startsWith('/mnt/net/')) {
        if (stickyTaint) {
          const receipt = await recordReceipt(path, 'egress', 'EPERM_TAINTED');
          return { ok: false, errno: '-EPERM', receipt };
        }
        const receipt = await recordReceipt(path, 'egress', 'ALLOW');
        return { ok: true, receipt };
      }

      return { ok: false, errno: '-ENOENT' };
    },
  };
}
