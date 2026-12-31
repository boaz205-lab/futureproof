let lockedVaultData = null;
let uploadedVaultData = null;

// Prevent selecting past dates in the UI picker
const unlockDateInput = document.getElementById('unlock-date');
const localNow = new Date(Date.now() - new Date().getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
unlockDateInput.min = localNow;

// --- Tab Switching ---
document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
        tab.classList.add('active');
        document.getElementById(`${tab.dataset.tab}-screen`).classList.add('active');
    });
});

// --- Lock Vault Button ---
document.getElementById('lock-btn').addEventListener('click', async () => {
    const message = document.getElementById('message').value.trim();
    const unlockDate = unlockDateInput.value;
    const lockBtn = document.getElementById('lock-btn');
    const progressEl = document.getElementById('lock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    const resultEl = document.getElementById('lock-result');

    if (!message || !unlockDate) {
        alert('Please fill in both fields.');
        return;
    }

    const unlockTime = new Date(unlockDate).getTime();
    if (Number.isNaN(unlockTime) || unlockTime <= Date.now()) {
        alert('Unlock date must be in the future.');
        return;
    }

    resultEl.classList.add('hidden');
    progressEl.classList.remove('hidden');
    lockBtn.disabled = true;

    try {
        const rawSeed = crypto.getRandomValues(new Uint8Array(32));
        const boundSeed = await bindSeedWithTimestamp(rawSeed, unlockTime);

        const key = await deriveKeyFromSeed(boundSeed, (pct) => {
            document.documentElement.style.setProperty('--progress', pct + '%');
            progressText.textContent = `Sealing your message... ${pct}%`;
        });

        progressText.textContent = 'Finalizing...';

        const cryptoKey = await crypto.subtle.importKey(
            'raw', key, { name: 'AES-GCM' }, false, ['encrypt']
        );
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encoded = new TextEncoder().encode(message);
        const ciphertext = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv }, cryptoKey, encoded
        );

        lockedVaultData = {
            version: 1,
            unlockTime,
            seed: Array.from(rawSeed),
            iv: Array.from(iv),
            ciphertext: Array.from(new Uint8Array(ciphertext))
        };

        resultEl.classList.remove('hidden');
    } catch (err) {
        alert('Failed to seal the vault.');
        console.error(err);
    } finally {
        progressEl.classList.add('hidden');
        lockBtn.disabled = false;
    }
});

// --- Download Vault File ---
document.getElementById('download-btn').addEventListener('click', () => {
    if (!lockedVaultData) return;

    const blob = new Blob([JSON.stringify(lockedVaultData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `futureproof-${lockedVaultData.unlockTime}.futureproof`;
    a.click();
    URL.revokeObjectURL(url);
});

// --- Upload Vault File ---
document.getElementById('vault-file').addEventListener('change', (e) => {
    const file = e.target.files[0];
    const unlockBtn = document.getElementById('unlock-btn');
    const resultEl = document.getElementById('unlock-result');

    uploadedVaultData = null;
    unlockBtn.disabled = true;
    resultEl.classList.add('hidden');

    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
        try {
            const parsed = JSON.parse(event.target.result);
            const isValid =
                parsed &&
                typeof parsed.unlockTime === 'number' &&
                Array.isArray(parsed.seed) && parsed.seed.length === 32 &&
                Array.isArray(parsed.iv) && parsed.iv.length === 12 &&
                Array.isArray(parsed.ciphertext) && parsed.ciphertext.length > 0;

            if (!isValid) {
                throw new Error('Invalid vault schema');
            }

            uploadedVaultData = parsed;
            unlockBtn.disabled = false;
        } catch (err) {
            alert('Invalid or corrupted .futureproof vault file.');
            e.target.value = '';
        }
    };
    reader.readAsText(file);
});

// --- Unlock Vault Button ---
document.getElementById('unlock-btn').addEventListener('click', async () => {
    if (!uploadedVaultData) return;

    if (Date.now() < uploadedVaultData.unlockTime) {
        const remaining = uploadedVaultData.unlockTime - Date.now();
        const days = Math.floor(remaining / (1000 * 60 * 60 * 24));
        const hours = Math.floor((remaining % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
        const minutes = Math.ceil((remaining % (1000 * 60 * 60)) / (1000 * 60));
        alert(`⏰ This vault is still sealed.\n\nIt unlocks in ${days} days, ${hours} hours, and ${minutes} minutes.`);
        return;
    }

    const unlockBtn = document.getElementById('unlock-btn');
    const progressEl = document.getElementById('unlock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    const resultEl = document.getElementById('unlock-result');

    resultEl.classList.add('hidden');
    progressEl.classList.remove('hidden');
    unlockBtn.disabled = true;

    try {
        const rawSeed = new Uint8Array(uploadedVaultData.seed);
        const boundSeed = await bindSeedWithTimestamp(rawSeed, uploadedVaultData.unlockTime);

        const key = await deriveKeyFromSeed(boundSeed, (pct) => {
            document.documentElement.style.setProperty('--progress', pct + '%');
            progressText.textContent = `Verifying time-lock... ${pct}%`;
        });

        progressText.textContent = 'Decrypting...';

        const cryptoKey = await crypto.subtle.importKey(
            'raw', key, { name: 'AES-GCM' }, false, ['decrypt']
        );
        const iv = new Uint8Array(uploadedVaultData.iv);
        const ciphertext = new Uint8Array(uploadedVaultData.ciphertext);
        const decrypted = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv }, cryptoKey, ciphertext
        );

        const message = new TextDecoder().decode(decrypted);
        resultEl.querySelector('.message-box').textContent = message;
        resultEl.classList.remove('hidden');
    } catch (err) {
        alert('Failed to decrypt. The vault file may be corrupted or tampered with.');
    } finally {
        progressEl.classList.add('hidden');
        unlockBtn.disabled = false;
    }
});

// --- CRYPTO ENGINE ---
const HASH_ITERATIONS = 2_000_000;

async function sha256(data) {
    const hash = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(hash);
}

async function bindSeedWithTimestamp(rawSeed, unlockTime) {
    const timeBytes = new TextEncoder().encode(String(unlockTime));
    const combined = new Uint8Array(rawSeed.length + timeBytes.length);
    combined.set(rawSeed);
    combined.set(timeBytes, rawSeed.length);
    return sha256(combined);
}

async function deriveKeyFromSeed(seed, onProgress) {
    let current = seed;
    const interval = Math.floor(HASH_ITERATIONS / 100);

    for (let i = 0; i < HASH_ITERATIONS; i++) {
        current = await sha256(current);
        if (i % interval === 0 && onProgress) {
            onProgress(Math.floor((i / HASH_ITERATIONS) * 100));
        }
    }
    if (onProgress) onProgress(100);
    return current;
}
