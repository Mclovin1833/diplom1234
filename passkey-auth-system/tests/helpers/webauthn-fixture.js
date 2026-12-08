import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

function encodeHead(majorType, value) {
  if (value < 24) {
    return Buffer.from([(majorType << 5) | value]);
  }

  if (value <= 0xff) {
    return Buffer.from([(majorType << 5) | 24, value]);
  }

  if (value <= 0xffff) {
    const buffer = Buffer.alloc(3);
    buffer[0] = (majorType << 5) | 25;
    buffer.writeUInt16BE(value, 1);
    return buffer;
  }

  if (value <= 0xffffffff) {
    const buffer = Buffer.alloc(5);
    buffer[0] = (majorType << 5) | 26;
    buffer.writeUInt32BE(value, 1);
    return buffer;
  }

  const buffer = Buffer.alloc(9);
  buffer[0] = (majorType << 5) | 27;
  buffer.writeBigUInt64BE(BigInt(value), 1);
  return buffer;
}

function encodeCbor(value) {
  if (typeof value === 'number') {
    return value >= 0 ? encodeHead(0, value) : encodeHead(1, -1 - value);
  }

  if (typeof value === 'string') {
    const encoded = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeHead(3, encoded.length), encoded]);
  }

  if (value instanceof Uint8Array) {
    return Buffer.concat([encodeHead(2, value.length), Buffer.from(value)]);
  }

  if (Array.isArray(value)) {
    return Buffer.concat([
      encodeHead(4, value.length),
      ...value.map((item) => encodeCbor(item)),
    ]);
  }

  if (value instanceof Map) {
    return Buffer.concat([
      encodeHead(5, value.size),
      ...[...value].flatMap(([key, item]) => [encodeCbor(key), encodeCbor(item)]),
    ]);
  }

  throw new Error('Unsupported CBOR test value');
}

function aaguidBytes(value) {
  return Buffer.from(value.replaceAll('-', ''), 'hex');
}

export function createRegistrationFixture({
  challenge = randomBytes(32),
  origin = 'http://localhost:5173',
  rpId = 'localhost',
  flags = 0x5d,
  counter = 7,
  aaguid = '00112233-4455-6677-8899-aabbccddeeff',
  credentialId = randomBytes(32),
  transports = ['internal', 'usb', 'hybrid'],
  authenticatorAttachment = 'cross-platform',
} = {}) {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const cosePublicKey = encodeCbor(new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, Buffer.from(jwk.x, 'base64url')],
    [-3, Buffer.from(jwk.y, 'base64url')],
  ]));
  const header = Buffer.alloc(53);

  createHash('sha256').update(rpId, 'utf8').digest().copy(header, 0);
  header[32] = flags;
  header.writeUInt32BE(counter, 33);
  aaguidBytes(aaguid).copy(header, 37);

  const credentialLength = Buffer.alloc(2);
  credentialLength.writeUInt16BE(credentialId.length, 0);

  const authenticatorData = Buffer.concat([
    header,
    credentialLength,
    credentialId,
    cosePublicKey,
  ]);
  const attestationObject = encodeCbor(new Map([
    ['fmt', 'none'],
    ['attStmt', new Map()],
    ['authData', authenticatorData],
  ]));
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.create',
    challenge: challenge.toString('base64url'),
    origin,
    crossOrigin: false,
  }), 'utf8');
  const encodedCredentialId = credentialId.toString('base64url');

  return {
    challenge,
    credentialId,
    publicKey: cosePublicKey,
    aaguid: aaguidBytes(aaguid),
    responseJSON: {
      id: encodedCredentialId,
      rawId: encodedCredentialId,
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
        transports,
      },
      authenticatorAttachment,
      clientExtensionResults: {},
      type: 'public-key',
    },
  };
}

function uuidBytes(uuid) {
  return Buffer.from(uuid.replaceAll('-', ''), 'hex');
}

export function createAuthenticationFixture({
  challenge = randomBytes(32),
  origin = 'http://localhost:5173',
  rpId = 'localhost',
  flags = 0x05,
  counter = 6,
  credentialId = randomBytes(32),
  userHandle = null,
  authenticatorAttachment = 'platform',
} = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const jwk = publicKey.export({ format: 'jwk' });
  const cosePublicKey = encodeCbor(new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, Buffer.from(jwk.x, 'base64url')],
    [-3, Buffer.from(jwk.y, 'base64url')],
  ]));
  const header = Buffer.alloc(37);

  createHash('sha256').update(rpId, 'utf8').digest().copy(header, 0);
  header[32] = flags;
  header.writeUInt32BE(counter, 33);

  const authenticatorData = header;
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge: challenge.toString('base64url'),
    origin,
    crossOrigin: false,
  }), 'utf8');
  const clientDataHash = createHash('sha256')
    .update(clientDataJSON)
    .digest();
  const signature = sign(
    'sha256',
    Buffer.concat([authenticatorData, clientDataHash]),
    privateKey,
  );
  const encodedCredentialId = credentialId.toString('base64url');
  const response = {
    clientDataJSON: clientDataJSON.toString('base64url'),
    authenticatorData: authenticatorData.toString('base64url'),
    signature: signature.toString('base64url'),
  };

  if (userHandle !== null) {
    response.userHandle = uuidBytes(userHandle).toString('base64url');
  }

  return {
    counter,
    credentialId,
    publicKey: cosePublicKey,
    responseJSON: {
      id: encodedCredentialId,
      rawId: encodedCredentialId,
      response,
      authenticatorAttachment,
      clientExtensionResults: {},
      type: 'public-key',
    },
  };
}
