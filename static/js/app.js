// Future-Proof: Computer A -> Computer B Threshold Time-Lock Vault
// Requires static/js/tlock.bundle.js loaded before this script.

const {
    timelockEncrypt,
    timelockDecrypt,
    roundAt,
    roundTime,
    HttpChainClient,
    Buffer
} = window.TlockLib;

// drand mainnet "quicknet" parameters. Pinned here so that a faulty or malicious
// mirror cannot substitute its own public key.
const CHAIN_INFO = {
    public_key: '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',
    period: 3,
    genesis_time: 1692803367,
    hash: '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',
    schemeID: 'bls-unchained-g1-rfc9380',
    metadata: { beaconID: 'quicknet' }
};

const DRAND_URLS = [
    'https://api.drand.sh',
    'https://api2.drand.sh',
    'https://api3.drand.sh',
    'https://drand.cloudflare.com'
];

const MAX_MESSAGE_BYTES = 1024 * 1024;
const MAX_LOCK_FILE_BYTES = 25 * 1024 * 1024;
// Base64 makes a vault about a third larger than the file inside it
const MAX_VAULT_BYTES = 36 * 1024 * 1024;

// Asks all mirrors at once and takes the first successful answer.
// tlock-js verifies the returned signature against the pinned public key.
function createResilientClient() {
    const options = { disableBeaconVerification: false, noCache: false };
    const chainFor = baseUrl => ({ baseUrl, info: async () => CHAIN_INFO });
    const clients = DRAND_URLS.map(
        url => new HttpChainClient(chainFor(`${url}/${CHAIN_INFO.hash}`), options)
    );
    const race = request => Promise.any(clients.map(request));

    return {
        options,
        chain: () => chainFor(`${DRAND_URLS[0]}/${CHAIN_INFO.hash}`),
        get: round => race(client => client.get(round)),
        latest: () => race(client => client.latest())
    };
}

// --- File helpers ---
function bytesToBase64(bytes) {
    let binary = '';
    // Convert in chunks: passing millions of arguments at once would overflow
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
}

function base64ToBytes(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

// --- Destination keys (ECDH P-256) ---
const CODE_PREFIX = 'fp1:';
const CURVE = { name: 'ECDH', namedCurve: 'P-256' };
const PBKDF2_ITERATIONS = 600000;
const MIN_PASSPHRASE_LENGTH = 10;

// Short identifier two people can compare on a call
async function fingerprint(publicBytes) {
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', publicBytes));
    return Array.from(hash.subarray(0, 8), b => b.toString(16).padStart(2, '0'))
        .join('').toUpperCase().match(/.{4}/g).join(' ');
}

// Throws if the text is not a valid public code
async function parsePublicCode(text) {
    const code = text.replace(/\s+/g, '');
    if (!code.startsWith(CODE_PREFIX)) throw new Error('Not a public code');
    const bytes = base64ToBytes(code.slice(CODE_PREFIX.length));
    const key = await crypto.subtle.importKey('raw', bytes, CURVE, false, []);
    return { key, bytes };
}

async function passphraseKey(passphrase, salt, iterations) {
    const material = await crypto.subtle.importKey(
        'raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
        material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
}

// Creates a key pair. The private half is stored only in the passphrase-protected key file.
async function createKeyFile(passphrase) {
    const pair = await crypto.subtle.generateKey(CURVE, true, ['deriveBits']);
    const publicBytes = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const privateBytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await passphraseKey(passphrase, salt, PBKDF2_ITERATIONS);
    const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, privateBytes);
    privateBytes.fill(0);

    return {
        type: 'futureproof-key',
        publicCode: CODE_PREFIX + bytesToBase64(publicBytes),
        iterations: PBKDF2_ITERATIONS,
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        privateKey: bytesToBase64(new Uint8Array(encrypted))
    };
}

async function unlockPrivateKey(keyFile, passphrase) {
    const data = JSON.parse(await keyFile.text());
    if (data.type !== 'futureproof-key') throw new Error('Not a key file');
    const wrappingKey = await passphraseKey(passphrase, base64ToBytes(data.salt), data.iterations);
    const privateBytes = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: base64ToBytes(data.iv) }, wrappingKey, base64ToBytes(data.privateKey)
    );
    const key = await crypto.subtle.importKey('pkcs8', privateBytes, CURVE, false, ['deriveBits']);
    new Uint8Array(privateBytes).fill(0);
    return key;
}

// Derives the key that protects the file key, from one private and one public key
async function sharedKey(privateKey, publicKey, ephemeralBytes) {
    const secret = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
    const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: ephemeralBytes,
            info: new TextEncoder().encode('futureproof-v4')
        },
        material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
}

// Encrypts the content with a fresh AES key. That key is encrypted to the
// destination's public key, and the result is then time-locked.
// Plaintext layout: [4-byte header length][JSON header][content]
// Locked key layout: [65-byte ephemeral public key][12-byte IV][48-byte wrapped key]
async function sealContent(header, content, destination, targetRound) {
    const headerBytes = new TextEncoder().encode(JSON.stringify(header));
    const plain = new Uint8Array(4 + headerBytes.length + content.length);
    new DataView(plain.buffer).setUint32(0, headerBytes.length);
    plain.set(headerBytes, 4);
    plain.set(content, 4 + headerBytes.length);

    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
    const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));

    const ephemeral = await crypto.subtle.generateKey(CURVE, false, ['deriveBits']);
    const ephemeralBytes = new Uint8Array(await crypto.subtle.exportKey('raw', ephemeral.publicKey));
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await sharedKey(ephemeral.privateKey, destination.key, ephemeralBytes);
    const wrapped = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv }, wrappingKey, rawKey)
    );

    const envelope = Buffer.concat([ephemeralBytes, wrapIv, wrapped]);
    const lockedKey = await timelockEncrypt(targetRound, envelope, createResilientClient());

    plain.fill(0);
    content.fill(0);
    rawKey.fill(0);

    return { lockedKey, iv: bytesToBase64(iv), data: bytesToBase64(data) };
}

// Version 4 needs the private key. Version 3 (older file vaults) does not.
async function openBundle(vault, privateKey) {
    let rawKey = await timelockDecrypt(vault.lockedKey, createResilientClient());

    if (vault.version === 4) {
        const envelope = new Uint8Array(rawKey);
        const ephemeralBytes = envelope.slice(0, 65);
        const ephemeralKey = await crypto.subtle.importKey('raw', ephemeralBytes, CURVE, false, []);
        const wrappingKey = await sharedKey(privateKey, ephemeralKey, ephemeralBytes);
        try {
            rawKey = new Uint8Array(await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: envelope.slice(65, 77) }, wrappingKey, envelope.slice(77)
            ));
        } catch {
            throw new UserError('This vault was not sealed for your key.');
        }
    }

    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    rawKey.fill(0);

    // Throws if the data was altered in any way
    const plain = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: base64ToBytes(vault.iv) }, key, base64ToBytes(vault.data)
    ));

    const headerLength = new DataView(plain.buffer).getUint32(0);
    const header = JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + headerLength)));
    const content = plain.subarray(4 + headerLength);

    if (header.type === 'text') return { type: 'text', content };

    // Strip path separators and control characters from the stored name
    const name = String(header.name).replace(/[\\/\u0000-\u001f\u007f]/g, '_') || 'unlocked-file';
    return { type: 'file', name, content };
}

// An error whose message can be shown to the user as it is
class UserError extends Error {}

// Decides from the file's first bytes. Only these formats are previewed, never SVG or HTML.
function imageType(bytes) {
    const start = String.fromCharCode(...bytes.subarray(0, 12));
    if (start.startsWith('\x89PNG')) return 'image/png';
    if (start.startsWith('\xff\xd8\xff')) return 'image/jpeg';
    if (start.startsWith('GIF8')) return 'image/gif';
    if (start.startsWith('RIFF') && start.slice(8) === 'WEBP') return 'image/webp';
    return null;
}

let outputUrls = [];

function clearFileOutput() {
    outputUrls.forEach(url => URL.revokeObjectURL(url));
    outputUrls = [];
    document.getElementById('file-output').classList.add('hidden');
    document.getElementById('file-preview').removeAttribute('src');
    document.getElementById('file-preview').classList.add('hidden');
    document.getElementById('file-download').removeAttribute('href');
}

function showFile({ name, content }) {
    const link = document.getElementById('file-download');
    const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
    outputUrls.push(url);
    link.href = url;
    link.download = name;
    document.getElementById('file-name').textContent = name;

    const type = imageType(content);
    if (type) {
        const preview = document.getElementById('file-preview');
        const previewUrl = URL.createObjectURL(new Blob([content], { type }));
        outputUrls.push(previewUrl);
        preview.src = previewUrl;
        preview.classList.remove('hidden');
    }
    document.getElementById('file-output').classList.remove('hidden');
}

const lockFileInput = document.getElementById('lock-file');
const clearFileBtn = document.getElementById('clear-file-btn');
lockFileInput.addEventListener('change', () => {
    clearFileBtn.classList.toggle('hidden', !lockFileInput.files.length);
});
clearFileBtn.addEventListener('click', () => {
    lockFileInput.value = '';
    clearFileBtn.classList.add('hidden');
});

let lockedVaultData = null;
let uploadedVaultData = null;

// Prevent selecting past dates in the UI picker
const unlockDateInput = document.getElementById('unlock-date');
function setMinDate() {
    const now = new Date();
    unlockDateInput.min = new Date(now.getTime() - now.getTimezoneOffset() * 60000)
        .toISOString()
        .slice(0, 16);
}
setMinDate();
// Keep the limit current if the page stays open for a long time
unlockDateInput.addEventListener('focus', setMinDate);

// --- Tab Switching ---
document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
        tab.classList.add('active');
        document.getElementById(`${tab.dataset.tab}-screen`).classList.add('active');
    });
});

// --- COMPUTER A: Lock Vault ---
document.getElementById('lock-btn').addEventListener('click', async () => {
    const message = document.getElementById('message').value;
    const file = lockFileInput.files[0];
    const destinationText = destinationInput.value;
    const unlockDate = unlockDateInput.value;
    const lockBtn = document.getElementById('lock-btn');
    const progressEl = document.getElementById('lock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    const resultEl = document.getElementById('lock-result');

    if ((!message.trim() && !file) || !unlockDate) {
        alert('Please add a message or a file, and an unlock date.');
        return;
    }

    const unlockTime = new Date(unlockDate).getTime();
    if (Number.isNaN(unlockTime) || unlockTime <= Date.now()) {
        alert('Unlock date must be in the future.');
        return;
    }

    if (file && message.trim()) {
        alert('Lock a message or a file, not both. Clear one of them.');
        return;
    }

    if (file && file.size > MAX_LOCK_FILE_BYTES) {
        alert('File exceeds the 25 MB limit.');
        return;
    }

    if (!file && new TextEncoder().encode(message).length > MAX_MESSAGE_BYTES) {
        alert('Message exceeds the 1 MB limit.');
        return;
    }

    let destination;
    try {
        destination = await parsePublicCode(destinationText);
    } catch {
        alert('Enter the recipient\'s public key in Destination. It starts with "fp1:".\n\n' +
            'To lock something for yourself, create a key in "My Keys" and use your own.');
        return;
    }

    lockedVaultData = null;
    resultEl.classList.add('hidden');
    progressEl.classList.remove('hidden');
    lockBtn.disabled = true;

    try {
        document.documentElement.style.setProperty('--progress', '50%');

        // First round published at or after the chosen time, never before it
        let targetRound = roundAt(unlockTime, CHAIN_INFO);
        if (roundTime(CHAIN_INFO, targetRound) < unlockTime) targetRound += 1;

        progressText.textContent = `Sealing vault to round #${targetRound}...`;

        let sealed;
        if (file) {
            const content = new Uint8Array(await file.arrayBuffer());
            sealed = await sealContent({ type: 'file', name: file.name }, content, destination, targetRound);
            lockFileInput.value = '';
            clearFileBtn.classList.add('hidden');
        } else {
            const content = new TextEncoder().encode(message);
            sealed = await sealContent({ type: 'text' }, content, destination, targetRound);
            document.getElementById('message').value = '';
        }

        lockedVaultData = {
            version: 4,
            scheme: 'drand-tlock',
            chainHash: CHAIN_INFO.hash,
            targetRound,
            unlockTime, // Display hint only — changing this cannot unlock the vault
            ...sealed
        };

        document.documentElement.style.setProperty('--progress', '100%');
        resultEl.classList.remove('hidden');
    } catch (err) {
        console.error(err);
        alert('Could not seal the vault. See the browser console for details.');
    } finally {
        progressEl.classList.add('hidden');
        lockBtn.disabled = false;
    }
});

// --- COMPUTER A: Download Vault File ---
document.getElementById('download-btn').addEventListener('click', () => {
    if (!lockedVaultData) return;

    const blob = new Blob([JSON.stringify(lockedVaultData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `futureproof-${lockedVaultData.unlockTime}.futureproof`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    // Give the browser time to start the download before releasing the blob
    setTimeout(() => URL.revokeObjectURL(url), 1000);
});

// --- COMPUTER B: Upload Vault File ---
document.getElementById('vault-file').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    const unlockBtn = document.getElementById('unlock-btn');
    const resultEl = document.getElementById('unlock-result');

    uploadedVaultData = null;
    unlockBtn.disabled = true;
    keyFields.classList.add('hidden');
    resultEl.classList.add('hidden');
    clearFileOutput();

    if (!file) return;
    if (file.size > MAX_VAULT_BYTES) {
        alert('Vault file exceeds the 36 MB limit.');
        e.target.value = '';
        return;
    }

    const isArmored = value =>
        typeof value === 'string' && value.includes('-----BEGIN AGE ENCRYPTED FILE-----');

    try {
        const parsed = JSON.parse(await file.text());
        const isValid =
            parsed &&
            parsed.scheme === 'drand-tlock' &&
            parsed.chainHash === CHAIN_INFO.hash &&
            (parsed.version === 3 || parsed.version === 4
                ? isArmored(parsed.lockedKey) &&
                  typeof parsed.iv === 'string' &&
                  typeof parsed.data === 'string'
                : isArmored(parsed.ciphertext));

        if (!isValid) throw new Error('Invalid vault schema');
        // Ignore this result if another file was picked while reading
        if (e.target.files[0] !== file) return;

        uploadedVaultData = parsed;
        keyFields.classList.toggle('hidden', parsed.version !== 4);
        unlockBtn.disabled = false;
    } catch (err) {
        alert('Invalid or corrupted .futureproof vault file.');
        e.target.value = '';
    }
});

// Turns a decryption failure into an accurate explanation
function unlockErrorMessage(err) {
    if (err instanceof UserError) return err.message;

    // The round comes from the encrypted file itself, not the editable unlockTime hint
    const early = /too early.*round (\d+)/.exec(err.message);
    if (early) {
        const opensAt = new Date(roundTime(CHAIN_INFO, Number(early[1])));
        return `This vault is still locked.\n\nIt opens: ${opensAt.toLocaleString()}`;
    }
    // Promise.any rejects with AggregateError when every mirror fails
    if (err.name === 'AggregateError') {
        return 'Could not reach the drand network. Check your internet connection and try again. ' +
            'If the unlock time was only seconds ago, wait a moment.';
    }
    return 'Could not open this vault. The file may be damaged or altered.';
}

// --- COMPUTER B: Instant Unlock (When Date Arrives) ---
document.getElementById('unlock-btn').addEventListener('click', async () => {
    if (!uploadedVaultData) return;

    const unlockBtn = document.getElementById('unlock-btn');
    const progressEl = document.getElementById('unlock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    const resultEl = document.getElementById('unlock-result');

    const vault = uploadedVaultData;
    const keyFile = document.getElementById('key-file').files[0];
    const passphraseInput = document.getElementById('key-passphrase');
    if (vault.version === 4 && (!keyFile || !passphraseInput.value)) {
        alert('This vault needs your private key file and its passphrase.');
        return;
    }

    resultEl.classList.add('hidden');
    progressEl.classList.remove('hidden');
    unlockBtn.disabled = true;

    try {
        document.documentElement.style.setProperty('--progress', '50%');
        progressText.textContent = 'Retrieving beacon signature...';

        const messageBox = resultEl.querySelector('.message-box');
        clearFileOutput();

        let privateKey;
        if (vault.version === 4) {
            progressText.textContent = 'Opening your private key...';
            try {
                privateKey = await unlockPrivateKey(keyFile, passphraseInput.value);
            } catch {
                throw new UserError('Wrong passphrase, or not a valid key file.');
            }
            progressText.textContent = 'Retrieving beacon signature...';
        }

        // Fails if the round has not been published yet: a fast device clock
        // does not help, because the signature does not exist yet
        let opened;
        if (vault.version === 3 || vault.version === 4) {
            opened = await openBundle(vault, privateKey);
        } else {
            const content = await timelockDecrypt(vault.ciphertext, createResilientClient());
            opened = { type: 'text', content };
        }

        if (opened.type === 'file') {
            showFile(opened);
            messageBox.classList.add('hidden');
        } else {
            messageBox.textContent = new TextDecoder().decode(opened.content);
            messageBox.classList.remove('hidden');
            opened.content.fill(0);
        }
        passphraseInput.value = '';

        document.documentElement.style.setProperty('--progress', '100%');
        resultEl.classList.remove('hidden');
    } catch (err) {
        console.error(err);
        alert(unlockErrorMessage(err));
    } finally {
        progressEl.classList.add('hidden');
        unlockBtn.disabled = false;
    }
});

// --- Destination field ---
const destinationInput = document.getElementById('destination');
const keyFields = document.getElementById('key-fields');

destinationInput.addEventListener('input', async () => {
    const hint = document.getElementById('destination-hint');
    const text = destinationInput.value;
    let message = '';
    if (text.trim()) {
        try {
            const { bytes } = await parsePublicCode(text);
            message = `Key fingerprint: ${await fingerprint(bytes)}`;
        } catch {
            message = 'This is not a valid public key yet.';
        }
    }
    // Skip stale results if the field changed while checking
    if (destinationInput.value === text) hint.textContent = message;
});

// --- My Keys ---
async function showPublicKey(publicCode) {
    const { bytes } = await parsePublicCode(publicCode);
    document.getElementById('public-code').value = publicCode;
    document.getElementById('public-fingerprint').textContent =
        `Key fingerprint: ${await fingerprint(bytes)}`;
    document.getElementById('key-result').classList.remove('hidden');
}

document.getElementById('create-key-btn').addEventListener('click', async () => {
    const first = document.getElementById('new-passphrase');
    const second = document.getElementById('confirm-passphrase');
    const button = document.getElementById('create-key-btn');

    if (first.value.length < MIN_PASSPHRASE_LENGTH) {
        alert(`Use a passphrase of at least ${MIN_PASSPHRASE_LENGTH} characters.`);
        return;
    }
    if (first.value !== second.value) {
        alert('The passphrases do not match.');
        return;
    }

    button.disabled = true;
    try {
        const keyData = await createKeyFile(first.value);
        const url = URL.createObjectURL(new Blob([JSON.stringify(keyData, null, 2)], { type: 'application/json' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = 'my-private-key.fpkey';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);

        first.value = '';
        second.value = '';
        await showPublicKey(keyData.publicCode);
    } catch (err) {
        console.error(err);
        alert('Could not create the keys. Open the page from a file, localhost or HTTPS.');
    } finally {
        button.disabled = false;
    }
});

document.getElementById('show-key-file').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
        await showPublicKey(JSON.parse(await file.text()).publicCode);
    } catch {
        alert('Not a valid key file.');
    }
    e.target.value = '';
});

document.getElementById('copy-code-btn').addEventListener('click', async () => {
    const field = document.getElementById('public-code');
    const button = document.getElementById('copy-code-btn');
    try {
        await navigator.clipboard.writeText(field.value);
        button.textContent = 'Copied';
        setTimeout(() => { button.textContent = 'Copy Public Key'; }, 2000);
    } catch {
        field.select();
        alert('Press Ctrl+C to copy the selected key.');
    }
});
