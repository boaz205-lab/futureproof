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

// Encrypts the file with a fresh AES key. Only that key is time-locked.
// Plaintext layout: [4-byte header length][JSON header: name][file bytes]
async function sealFile(file, targetRound) {
    const header = new TextEncoder().encode(JSON.stringify({ name: file.name }));
    const content = new Uint8Array(await file.arrayBuffer());

    const plain = new Uint8Array(4 + header.length + content.length);
    new DataView(plain.buffer).setUint32(0, header.length);
    plain.set(header, 4);
    plain.set(content, 4 + header.length);

    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
    const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));

    const keyBuffer = Buffer.from(rawKey);
    const lockedKey = await timelockEncrypt(targetRound, keyBuffer, createResilientClient());

    plain.fill(0);
    content.fill(0);
    rawKey.fill(0);
    keyBuffer.fill(0);

    return { lockedKey, iv: bytesToBase64(iv), data: bytesToBase64(data) };
}

async function openFile(vault) {
    const rawKey = await timelockDecrypt(vault.lockedKey, createResilientClient());
    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    rawKey.fill(0);

    // Throws if the data was altered in any way
    const plain = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: base64ToBytes(vault.iv) }, key, base64ToBytes(vault.data)
    ));

    const headerLength = new DataView(plain.buffer).getUint32(0);
    const header = JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + headerLength)));
    // Strip path separators and control characters from the stored name
    const name = String(header.name).replace(/[\\/\u0000-\u001f\u007f]/g, '_') || 'unlocked-file';

    return { name, content: plain.subarray(4 + headerLength) };
}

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
            sealed = { version: 3, ...await sealFile(file, targetRound) };
            lockFileInput.value = '';
            clearFileBtn.classList.add('hidden');
        } else {
            const payload = Buffer.from(message, 'utf8');
            const ciphertext = await timelockEncrypt(targetRound, payload, createResilientClient());
            // Wipe the plaintext buffer and textarea
            payload.fill(0);
            document.getElementById('message').value = '';
            sealed = { version: 2, ciphertext };
        }

        lockedVaultData = {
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
            (parsed.version === 3
                ? isArmored(parsed.lockedKey) &&
                  typeof parsed.iv === 'string' &&
                  typeof parsed.data === 'string'
                : isArmored(parsed.ciphertext));

        if (!isValid) throw new Error('Invalid vault schema');
        // Ignore this result if another file was picked while reading
        if (e.target.files[0] !== file) return;

        uploadedVaultData = parsed;
        unlockBtn.disabled = false;
    } catch (err) {
        alert('Invalid or corrupted .futureproof vault file.');
        e.target.value = '';
    }
});

// Turns a decryption failure into an accurate explanation
function unlockErrorMessage(err) {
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

    resultEl.classList.add('hidden');
    progressEl.classList.remove('hidden');
    unlockBtn.disabled = true;

    try {
        document.documentElement.style.setProperty('--progress', '50%');
        progressText.textContent = 'Retrieving beacon signature...';

        const vault = uploadedVaultData;
        const messageBox = resultEl.querySelector('.message-box');
        clearFileOutput();

        // Fails if the round has not been published yet: a fast device clock
        // does not help, because the signature does not exist yet
        if (vault.version === 3) {
            showFile(await openFile(vault));
            messageBox.classList.add('hidden');
        } else {
            const bytes = await timelockDecrypt(vault.ciphertext, createResilientClient());
            messageBox.textContent = new TextDecoder().decode(bytes);
            messageBox.classList.remove('hidden');
            bytes.fill(0);
        }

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
