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
const MAX_FILE_BYTES = 2 * 1024 * 1024;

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
    const unlockDate = unlockDateInput.value;
    const lockBtn = document.getElementById('lock-btn');
    const progressEl = document.getElementById('lock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    const resultEl = document.getElementById('lock-result');

    if (!message.trim() || !unlockDate) {
        alert('Please fill in both fields.');
        return;
    }

    const unlockTime = new Date(unlockDate).getTime();
    if (Number.isNaN(unlockTime) || unlockTime <= Date.now()) {
        alert('Unlock date must be in the future.');
        return;
    }

    if (new TextEncoder().encode(message).length > MAX_MESSAGE_BYTES) {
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

        const payload = Buffer.from(message, 'utf8');
        const ciphertext = await timelockEncrypt(targetRound, payload, createResilientClient());

        // Immediately wipe plaintext from RAM & textarea
        payload.fill(0);
        document.getElementById('message').value = '';

        lockedVaultData = {
            version: 2,
            scheme: 'drand-tlock',
            chainHash: CHAIN_INFO.hash,
            targetRound,
            unlockTime, // Display hint only — changing this cannot unlock the vault
            ciphertext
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
document.getElementById('vault-file').addEventListener('change', (e) => {
    const file = e.target.files[0];
    const unlockBtn = document.getElementById('unlock-btn');
    const resultEl = document.getElementById('unlock-result');

    uploadedVaultData = null;
    unlockBtn.disabled = true;
    resultEl.classList.add('hidden');

    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
        alert('Vault file exceeds 2 MB limit.');
        e.target.value = '';
        return;
    }

    const reader = new FileReader();
    reader.onload = (event) => {
        try {
            const parsed = JSON.parse(event.target.result);
            const isValid =
                parsed &&
                parsed.scheme === 'drand-tlock' &&
                parsed.chainHash === CHAIN_INFO.hash &&
                typeof parsed.ciphertext === 'string' &&
                parsed.ciphertext.includes('-----BEGIN AGE ENCRYPTED FILE-----');

            if (!isValid) throw new Error('Invalid vault schema');

            uploadedVaultData = parsed;
            unlockBtn.disabled = false;
        } catch (err) {
            alert('Invalid or corrupted .futureproof vault file.');
            e.target.value = '';
        }
    };
    reader.readAsText(file);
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

        const client = createResilientClient();

        // Unlocks in milliseconds once the target round has been reached;
        // automatically throws if the date has not arrived yet (a fast device clock does not help:
        // the signature does not exist yet).
        const decryptedBytes = await timelockDecrypt(uploadedVaultData.ciphertext, client);

        document.documentElement.style.setProperty('--progress', '100%');
        const message = new TextDecoder().decode(decryptedBytes);
        decryptedBytes.fill(0);

        resultEl.querySelector('.message-box').textContent = message;
        resultEl.classList.remove('hidden');
    } catch (err) {
        console.error(err);
        alert(unlockErrorMessage(err));
    } finally {
        progressEl.classList.add('hidden');
        unlockBtn.disabled = false;
    }
});
