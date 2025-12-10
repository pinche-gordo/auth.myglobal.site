#!/usr/bin/env node

import {
  randomBytes,
  createHash,
  createSign,
  createHmac,
  generateKeyPairSync,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const BASE_URL = process.env.LIQUID_AUTH_URL || 'http://127.0.0.1:13100';
const ENV_PATH = path.resolve(process.cwd(), '.env');
const USER_AGENT =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
const env = loadEnvFile(ENV_PATH);

const mongoUser = env.DB_USERNAME || 'algorand';
const mongoPass = env.DB_PASSWORD || 'algorand';
const mongoDb = env.DB_NAME || 'fido';
const sessionSecret = env.SESSION_SECRET;
if (!sessionSecret) {
  throw new Error('SESSION_SECRET must be set in .env for the WebAuthn test script.');
}

const wallet = generateWallet();
const credId = toBase64Url(randomBytes(32));
const userId = toBase64Url(randomBytes(32));
const keyPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const privateKeyPem = keyPair.privateKey.export({ format: 'pem', type: 'pkcs8' });
const publicKeyCose = buildCosePublicKey(keyPair.publicKey);
const userDocument = {
  id: userId,
  wallet,
  credentials: [
    {
      device: 'WebAuthn Smoke Test',
      publicKey: publicKeyCose,
      credId,
      prevCounter: 0,
    },
  ],
};

const cleanupTasks = [];

async function main() {
  console.log('➤ Seeding Mongo with a disposable test user...');
  await mongoEval(
    `const dbRef = db.getSiblingDB('${mongoDb}'); dbRef.users.insertOne(${JSON.stringify(
      userDocument,
    )});`,
  );
  cleanupTasks.push(() =>
    mongoEval(`const dbRef = db.getSiblingDB('${mongoDb}'); dbRef.users.deleteOne({ wallet: '${wallet}' });`),
  );

  console.log('➤ Requesting assertion options...');
  const assertionRequest = await fetch(`${BASE_URL}/assertion/request/${encodeURIComponent(credId)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': USER_AGENT },
    body: '{}',
  });
  if (!assertionRequest.ok) {
    throw new Error(`Assertion request failed: ${assertionRequest.status} ${await assertionRequest.text()}`);
  }
  const requestBody = await assertionRequest.json();

  const sessionId = await locateSessionId(requestBody.challenge);
  if (!sessionId) {
    throw new Error('Unable to locate the session created for the issued challenge.');
  }
  const sessionCookie = buildSessionCookie(sessionId, sessionSecret);
  cleanupTasks.push(() =>
    mongoEval(`const dbRef = db.getSiblingDB('${mongoDb}'); dbRef.sessions.deleteOne({ _id: '${sessionId}' });`),
  );

  console.log('➤ Signing challenge and sending assertion response...');
  const assertionPayload = buildAssertionPayload({
    challenge: requestBody.challenge,
    credentialId: credId,
    privateKeyPem,
  });

  const assertionResponse = await fetch(`${BASE_URL}/assertion/response`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': USER_AGENT,
      Cookie: sessionCookie,
    },
    body: JSON.stringify(assertionPayload),
  });

  const responseText = await assertionResponse.text();
  if (!assertionResponse.ok) {
    throw new Error(`Assertion response failed: ${assertionResponse.status} ${responseText}`);
  }

  console.log('✅ Sign-on flow succeeded.');
  console.log(`Response: ${responseText}`);
}

main()
  .catch((error) => {
    console.error('❌ WebAuthn sign-in test failed.');
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    for (const task of cleanupTasks.reverse()) {
      try {
        await task();
      } catch (err) {
        console.warn('Cleanup warning:', err?.message || err);
      }
    }
  });

function buildAssertionPayload({ challenge, credentialId, privateKeyPem }) {
  const clientDataJSON = JSON.stringify({
    type: 'webauthn.get',
    challenge,
    origin: 'https://app.myglobal.site',
    crossOrigin: false,
  });
  const clientDataBuffer = Buffer.from(clientDataJSON);
  const rpIdHash = createHash('sha256').update('app.myglobal.site').digest();
  const flags = Buffer.from([0x05]); // User present + verified
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(1);
  const authenticatorData = Buffer.concat([rpIdHash, flags, counter]);
  const clientDataHash = createHash('sha256').update(clientDataBuffer).digest();
  const signer = createSign('sha256');
  signer.update(Buffer.concat([authenticatorData, clientDataHash]));
  signer.end();
  const signature = signer.sign(privateKeyPem);
  return {
    id: credentialId,
    rawId: credentialId,
    type: 'public-key',
    response: {
      authenticatorData: authenticatorData.toString('base64url'),
      clientDataJSON: clientDataBuffer.toString('base64url'),
      signature: signature.toString('base64url'),
    },
    clientExtensionResults: {
      liquid: { requestId: 'web-authn-test' },
    },
  };
}

function buildCosePublicKey(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const cose = Buffer.concat([
    Buffer.from([0xa5]),
    Buffer.from([0x01]),
    Buffer.from([0x02]),
    Buffer.from([0x03]),
    Buffer.from([0x26]),
    Buffer.from([0x20]),
    Buffer.from([0x01]),
    Buffer.from([0x21]),
    Buffer.concat([Buffer.from([0x58, 0x20]), x]),
    Buffer.from([0x22]),
    Buffer.concat([Buffer.from([0x58, 0x20]), y]),
  ]);
  return cose.toString('base64url');
}

function loadEnvFile(filePath) {
  let content = '';
  try {
    content = readFileSync(filePath, 'utf8');
  } catch {
    return {};
  }
  return content.split('\n').reduce((acc, line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      return acc;
    }
    const [key, ...rest] = trimmed.split('=');
    acc[key] = rest.join('=').trim();
    return acc;
  }, {});
}

function mongoEval(script, { captureOutput = false } = {}) {
  const result = spawnSync(
    'docker',
    [
      'exec',
      'auth-mongo',
      'mongosh',
      '--quiet',
      '--username',
      mongoUser,
      '--password',
      mongoPass,
      '--authenticationDatabase',
      'admin',
      '--eval',
      script,
    ],
    { encoding: 'utf8' },
  );
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || 'Unknown Mongo shell error');
  }
  if (captureOutput) {
    return (result.stdout || '').trim();
  }
  return undefined;
}

function generateWallet() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes = randomBytes(64);
  let result = '';
  let idx = 0;
  while (result.length < 58) {
    const byte = bytes[idx % bytes.length];
    result += alphabet[byte % alphabet.length];
    idx += 1;
  }
  return result;
}

function toBase64Url(buffer) {
  return buffer.toString('base64url');
}

async function locateSessionId(challenge) {
  const escaped = escapeForMongo(challenge);
  const script = `
    const dbRef = db.getSiblingDB('${mongoDb}');
    const doc = dbRef.sessions.findOne({ session: { $regex: '${escaped}' } });
    if (doc && doc._id) { print(doc._id); }
  `;
  const result = mongoEval(script, { captureOutput: true });
  return result || null;
}

function escapeForMongo(value) {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function buildSessionCookie(sessionId, secret) {
  const signature = createHmac('sha256', secret)
    .update(sessionId)
    .digest('base64')
    .replace(/=+$/, '');
  const rawValue = `s:${sessionId}.${signature}`;
  return `connect.sid=${encodeURIComponent(rawValue)}`;
}
