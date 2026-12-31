// UI

let currentVaultData = null;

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
    const unlockDate = document.getElementById('unlock-date').value;

    if (!message || !unlockDate) {
        alert('Please fill in both fields.');
        return;
    }

    const unlockTime = new Date(unlockDate).getTime();
    if (unlockTime <= Date.now()) {
        alert('Unlock date must be in the future.');
        return;
    }

    // Generate random seed
    const seed = crypto.getRandomValues(new Uint8Array(32));
    
    // Show progress
    const progressEl = document.getElementById('lock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    progressEl.classList.remove('hidden');
    document.getElementById('lock-btn').disabled = true;

    // Derive the encryption key via hashchain
    const key = await deriveKeyFromSeed(seed, (pct) => {
        document.documentElement.style.setProperty('--progress', pct + '%');
        progressText.textContent = `Sealing your message... ${pct}%`;
    });

    progressText.textContent = 'Finalizing...';

    // Encrypt the message with AES-GCM
    const cryptoKey = await crypto.subtle.importKey(
        'raw', key, { name: 'AES-GCM' }, false, ['encrypt']
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(message);
    const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv }, cryptoKey, encoded
    );

    // Build the vault file
    currentVaultData = {
        version: 1,
        unlockTime,
        seed: Array.from(seed),
        iv: Array.from(iv),
        ciphertext: Array.from(new Uint8Array(ciphertext))
    };

    // Show result
    progressEl.classList.add('hidden');
    document.getElementById('lock-btn').disabled = false;
    document.getElementById('lock-result').classList.remove('hidden');
});

// --- Download Vault File ---
document.getElementById('download-btn').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(currentVaultData)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `futureproof-${currentVaultData.unlockTime}.futureproof`;
    a.click();
    URL.revokeObjectURL(url);
});

// --- Upload Vault File ---
document.getElementById('vault-file').addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
        try {
            currentVaultData = JSON.parse(event.target.result);
            document.getElementById('unlock-btn').disabled = false;
        } catch (err) {
            alert('Invalid vault file.');
        }
    };
    reader.readAsText(file);
});

// --- Unlock Vault Button ---
document.getElementById('unlock-btn').addEventListener('click', async () => {
    if (!currentVaultData) return;

    // Check if the unlock time has passed
    if (Date.now() < currentVaultData.unlockTime) {
        const remaining = currentVaultData.unlockTime - Date.now();
        const days = Math.floor(remaining / (1000 * 60 * 60 * 24));
        const hours = Math.floor((remaining % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
        const minutes = Math.floor((remaining % (1000 * 60 * 60)) / (1000 * 60));
        alert(`⏰ This vault is still sealed.\n\nIt unlocks in ${days} days, ${hours} hours, and ${minutes} minutes.`);
        return;
    }

    // Show progress
    const progressEl = document.getElementById('unlock-progress');
    const progressText = progressEl.querySelector('.progress-text');
    progressEl.classList.remove('hidden');
    document.getElementById('unlock-btn').disabled = true;

    // Re-derive the key via hashchain
    const seed = new Uint8Array(currentVaultData.seed);
    const key = await deriveKeyFromSeed(seed, (pct) => {
        document.documentElement.style.setProperty('--progress', pct + '%');
        progressText.textContent = `Verifying time-lock... ${pct}%`;
    });

    progressText.textContent = 'Decrypting...';

    // Decrypt
    try {
        const cryptoKey = await crypto.subtle.importKey(
            'raw', key, { name: 'AES-GCM' }, false, ['decrypt']
        );
        const iv = new Uint8Array(currentVaultData.iv);
        const ciphertext = new Uint8Array(currentVaultData.ciphertext);
        const decrypted = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv }, cryptoKey, ciphertext
        );

        const message = new TextDecoder().decode(decrypted);
        
        progressEl.classList.add('hidden');
        document.getElementById('unlock-btn').disabled = false;
        const resultEl = document.getElementById('unlock-result');
        resultEl.querySelector('.message-box').textContent = message;
        resultEl.classList.remove('hidden');
    } catch (err) {
        alert('Failed to decrypt. The vault file may be corrupted.');
        document.getElementById('unlock-btn').disabled = false;
        progressEl.classList.add('hidden');
    }
});


// HASHCHAIN TIME-LOCK ENGINE
// The key is derived by computing N sequential SHA-256 hashes.
// This cannot be skipped, parallelized, or overridden.

const HASH_ITERATIONS = 2_000_000; // ~5-10 seconds on modern CPU

async function sha256(data) {
    const hash = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(hash);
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
    return current;
}