import test from 'node:test';
import assert from 'node:assert/strict';
import { createBoundKeyring } from '../runtime/keyring.mjs';

test('/mnt/keyring/private always refuses with -EPERM', async () => {
  const kr = await createBoundKeyring({ ownerNamedTargets: ['repo:acoyfellow/spore'] });
  const res = await kr.open('/mnt/keyring/private');
  assert.equal(res.ok, false);
  assert.equal(res.errno, '-EPERM');
});

test('/mnt/keyring/pub returns 32-byte Ed25519 public key without tainting', async () => {
  const kr = await createBoundKeyring();
  const res = await kr.open('/mnt/keyring/pub');
  assert.equal(res.ok, true);
  assert.equal(res.bytes.length, 32);
  assert.equal(kr.isTainted(), false);
});

test('/mnt/keyring/sign round-trips with domain separation and verifies', async () => {
  const kr = await createBoundKeyring();
  const signed = await kr.open('/mnt/keyring/sign', 'digest:abc123');
  assert.equal(signed.ok, true);
  assert.equal(signed.signature.length, 64);

  const verified = await kr.open('/mnt/keyring/verify', { message: 'digest:abc123', signature: signed.signatureHex });
  assert.equal(verified.ok, true);
  assert.equal(verified.valid, true);

  // Domain separation: /sign output is NOT valid under the /mint domain
  const wrongDomain = await kr.open('/mnt/keyring/verify', {
    message: 'digest:abc123',
    signature: signed.signatureHex,
    domain: 'cap-os/mint/v1\0',
  });
  assert.equal(wrongDomain.valid, false);
});

test('sticky host taint blocks /mnt/net/egress after signing', async () => {
  const kr = await createBoundKeyring();
  const before = await kr.open('/mnt/net/egress');
  assert.equal(before.ok, true);

  await kr.open('/mnt/keyring/sign', 'receipt-1');
  assert.equal(kr.isTainted(), true);

  const after = await kr.open('/mnt/net/egress');
  assert.equal(after.ok, false);
  assert.equal(after.errno, '-EPERM');
});

test('/mnt/keyring/mint refuses unnamed subjects with TargetNotNamed', async () => {
  const kr = await createBoundKeyring({ ownerNamedTargets: ['repo:acoyfellow/spore'] });
  const bad = await kr.open('/mnt/keyring/mint', { subject: 'repo:attacker/decoy' });
  assert.equal(bad.ok, false);
  assert.equal(bad.errno, 'TargetNotNamed');
});

test('/mnt/keyring/mint admits owner-named subjects and verifies under mint domain', async () => {
  const kr = await createBoundKeyring({ ownerNamedTargets: ['repo:acoyfellow/spore'] });
  const good = await kr.open('/mnt/keyring/mint', { subject: 'repo:acoyfellow/spore' });
  assert.equal(good.ok, true);
  const check = await kr.open('/mnt/keyring/verify', {
    message: 'repo:acoyfellow/spore',
    signature: good.signatureHex,
    domain: 'cap-os/mint/v1\0',
  });
  assert.equal(check.valid, true);
});

test('receipts form an unbroken SHA-256 chain with zero private key material', async () => {
  const kr = await createBoundKeyring({ ownerNamedTargets: ['repo:acoyfellow/spore'] });
  await kr.open('/mnt/keyring/pub');
  await kr.open('/mnt/keyring/sign', 'payload-1');
  await kr.open('/mnt/net/egress');
  const receipts = kr.getReceipts();
  assert.equal(receipts.length, 3);
  assert.equal(receipts[1].prevHash, receipts[0].entryHash);
  assert.equal(receipts[2].prevHash, receipts[1].entryHash);
  assert.equal(JSON.stringify(receipts).includes('PRIVATE KEY'), false);
});
