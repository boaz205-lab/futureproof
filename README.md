# Future-Proof — A Cryptographic Time-Lock Vault

**Seal a message today. Open it when the time is right—and not a second before.**

Future-Proof is a zero-dependency, client-side cryptographic time-lock vault. Write a message or choose a file, pick a future date and time, download your encrypted `.futureproof` file, and shut down your computer. When the target date arrives, the recipient you sealed it for can clone this repository on any machine and unlock the vault.

---

## Quick Start (Zero Dependencies)

No `npm install`, no build tools, and no backend server required.

```bash
git clone https://github.com/boaz205-lab/futureproof.git
cd futureproof
```

Open `index.html` directly in any modern web browser (or serve it with any static file server).

0. **Create Your Keys (recipient, once):** In **My Keys**, choose a passphrase, save the `.fpkey` file and send your public key to the sender.
1. **Lock a Vault:** Enter a message or choose a file (up to 25 MB), enter the recipient's public key as the destination, pick an unlock date/time, click **Seal the Vault**, and download the `.futureproof` file.
2. **Open a Vault:** On or after the unlock date, open `index.html` on any computer, upload the `.futureproof` file, add your private key file and passphrase, and click **Open the Vault**.

---

## How It Works

Unlike traditional password-protected archives or server-side timers, Future-Proof does not hide a key in the file or rely on your device's clock. Instead, it encrypts your message to a **cryptographic key that does not exist yet**.

1. **Round Mapping:** When you seal a vault, Future-Proof uses the pinned parameters of the decentralized **drand** beacon (`quicknet`, one verifiable signature every 3 seconds) to map your chosen timestamp to a future round number R. Sealing needs no network request.
2. **Identity-Based Encryption (IBE):** Using Boneh–Franklin IBE over BLS12-381 elliptic curves, your browser treats the future round number R itself as a public key and encrypts your message into an [`age`](https://age-encryption.org) ciphertext.
3. **Ephemeral Memory Wipe:** The plaintext byte buffer is zeroed and the text box cleared once sealed (JavaScript cannot guarantee that every copy in memory is erased). Neither you nor any server holds a copy of the decryption key.
4. **Instant Future Unlock:** Your computer can stay completely powered off while waiting. Once the target date arrives, the independent nodes of the **League of Entropy** combine their threshold shares to publish the BLS signature \(\sigma_R\) for round R. Future-Proof fetches \(\sigma_R\) from multiple resilient mirrors and decrypts your file in milliseconds.

---

**Destination keys:** the message or file (and its name) is encrypted with a random AES-256-GCM key. That key is encrypted to the recipient's public key (ECDH P-256 and HKDF), and the result is time-locked. Opening needs both the date and the private key. The private key file is protected by the passphrase (PBKDF2-SHA-256, 600,000 iterations). Older vaults without a destination still open. PNG, JPEG, GIF and WebP images are previewed after unlocking; other types are downloaded.

## Technologies & Concepts Applied

* **Threshold Cryptography & Verifiable Randomness ([drand](https://drand.love)):** Operated by the League of Entropy (a global consortium of independent organizations). No single node holds the master secret key; a threshold of nodes must cooperate at each 3-second round to produce that round's signature.
* **Boneh–Franklin Identity-Based Encryption (IBE):** Enables encrypting data to an arbitrary string (the future round number) before its corresponding private key (the round's BLS signature) has been generated.
* **BLS12-381 Elliptic Curve Pairings:** Provides compact signatures and pairing-based key derivation via [`tlock-js`](https://github.com/drand/tlock-js), pre-bundled into a self-contained `tlock.bundle.js` file so end users need zero runtime dependencies.
* **Authenticated Symmetric Encryption (`age` / ChaCha20-Poly1305):** Protects both the message payload and file headers against bit-flipping or metadata tampering.
* **Multi-Mirror Racing:** Queries multiple independent drand endpoints (`api.drand.sh`, `api2.drand.sh`, `api3.drand.sh`, `drand.cloudflare.com`) in parallel to prevent single-endpoint outages from blocking future decryption.
* **Client-Side Zero-Knowledge Architecture:** All encryption and decryption happen strictly inside your browser's memory; plaintext messages are never transmitted over the network.

---

## Capabilities

* **Offline-While-Waiting:** Close the browser, shut down your computer, or move across devices—time is tracked externally by the global beacon, not by a local background process.
* **Cross-Machine Portability:** Lock a `.futureproof` file on Computer A and unlock it years later on Computer B with a fresh clone of the repository.
* **Instant Decryption:** Unlocking takes milliseconds once the timestamp passes (unlike CPU-heavy sequential hashchains or proof-of-work puzzles).
* **Zero Setup & Near-Zero RAM:** Self-contained static HTML/CSS/JS with a 1 MB message limit, a 25 MB file limit and buffer wiping to keep memory usage minimal.

---

## Security & Threat Model (What It Is Safe Against)

| Attack Vector / Scenario | How Future-Proof Protects Against It |
| :--- | :--- |
| **Changing the System Clock** | **Safe.** Device time is never trusted for decryption. Setting a laptop's clock forward to 2099 does nothing because the drand network has not yet generated the signature for that future round. |
| **Editing the `.futureproof` File** | **Safe.** The round number is bound inside the authenticated `age` header, so altering the ciphertext makes decryption fail. `unlockTime` and `targetRound` in the JSON are informational only; editing them changes nothing. |
| **Creator / Insider Early Access** | **Safe.** Even the person who created the vault cannot open it early—once encrypted, the key does not exist anywhere until the beacon reaches the target round. |
| **Brute-Force / Supercomputer Cracking** | **Safe.** Breaking BLS12-381 elliptic curve cryptography or symmetric keys before the round arrives is computationally infeasible with classical hardware. |
| **Network Eavesdropping (MITM)** | **Safe.** Your plaintext message never leaves your device; only public beacon metadata and round signatures travel over HTTPS. |
| **Someone Else Gets the File** | **Safe.** They also need the recipient's private key file and passphrase. |
| **Single Server / Endpoint Outage** | **Resilient.** The app queries several drand mirrors at once so a single downed server will not lock you out. |

### Known Limitations & Caveats
* **No Key Recovery:** A lost private key file or passphrase cannot be replaced.
* **Sender Is Not Verified:** Vaults are not signed. Confirm key fingerprints by another channel, because a swapped public key locks the vault to someone else.
* **Internet Access Required:** A network request is needed only at unlock time, to retrieve the round's public signature. A device clock that runs slow will delay unlocking.
* **Network Liveness:** Long-term decryption assumes the drand `quicknet` network remains active and honest until your chosen unlock date.
* **Local Device Compromise:** If malware or a keylogger is actively recording your screen/keyboard *while* you type or view the unlocked message, cryptography cannot protect data on a compromised OS.

---

## Rebuilding the Bundle

```bash
cd build
npm install
npm run build
```

## Project Structure

```text
futureproof/
├── index.html                  # Main UI (Lock & Open vault views)
├── static/
│   ├── css/
│   │   └── style.css           # Responsive card layout & progress styling
│   ├── images/                 # App icons & branding assets
│   └── js/
│       ├── tlock.bundle.js     # Pre-bundled, self-contained tlock-js library
│       └── app.js              # Vault state, multi-mirror drand client & UI logic
├── build/                      # Source and build script for tlock.bundle.js
└── README.md
```
