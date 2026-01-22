// CryptoPlayground - Main Application

import { initWasm, callWasm, handleResult, isWasmReady } from './wasm-loader.js';

// Global state
let wasm = null;

// Initialize application
document.addEventListener('DOMContentLoaded', async () => {
    try {
        // Initialize WASM
        wasm = await initWasm();
        document.getElementById('wasm-version').textContent = wasm.get_version();
        showStatus('CryptoPlayground ready', 'success');
    } catch (error) {
        document.getElementById('wasm-version').textContent = 'Failed to load';
        showStatus('Failed to load WASM module: ' + error.message, 'error');
        console.error(error);
    }

    // Initialize UI
    initTabs();
    initTheme();
    initEventListeners();
    initKdfParams();
});

// ============ Tab Navigation ============

function initTabs() {
    const tabButtons = document.querySelectorAll('.tab-btn');
    const tabPanels = document.querySelectorAll('.tab-panel');

    tabButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            const tabId = btn.dataset.tab;

            // Update buttons
            tabButtons.forEach(b => {
                b.classList.remove('active');
                b.setAttribute('aria-selected', 'false');
            });
            btn.classList.add('active');
            btn.setAttribute('aria-selected', 'true');

            // Update panels
            tabPanels.forEach(panel => {
                panel.classList.remove('active');
            });
            document.getElementById(`panel-${tabId}`).classList.add('active');
        });
    });
}

// ============ Theme Toggle ============

function initTheme() {
    const toggle = document.getElementById('theme-toggle');
    const darkTheme = document.getElementById('theme-dark');
    const lightTheme = document.getElementById('theme-light');

    // Check saved preference
    const savedTheme = localStorage.getItem('theme') || 'dark';
    setTheme(savedTheme);

    toggle.addEventListener('click', () => {
        const currentTheme = darkTheme.disabled ? 'light' : 'dark';
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        setTheme(newTheme);
        localStorage.setItem('theme', newTheme);
    });

    function setTheme(theme) {
        if (theme === 'light') {
            darkTheme.disabled = true;
            lightTheme.disabled = false;
        } else {
            darkTheme.disabled = false;
            lightTheme.disabled = true;
        }
    }
}

// ============ Event Listeners ============

function initEventListeners() {
    // Encoding algorithm change - show/hide Bech32 HRP
    document.getElementById('encode-algorithm').addEventListener('change', (e) => {
        const hrpGroup = document.getElementById('bech32-hrp-group');
        const isBech32 = e.target.value.startsWith('bech32');
        hrpGroup.style.display = isBech32 ? 'flex' : 'none';
    });

    // KDF algorithm change
    document.getElementById('kdf-algorithm').addEventListener('change', (e) => {
        updateKdfParams(e.target.value);
    });

    // Info buttons for documentation
    document.querySelectorAll('.info-btn[data-doc]').forEach(btn => {
        btn.addEventListener('click', () => {
            showDocumentation(btn.dataset.doc);
        });
    });

    // About button
    document.getElementById('info-btn').addEventListener('click', showAbout);
}

function initKdfParams() {
    updateKdfParams('argon2id');
}

function updateKdfParams(algorithm) {
    const paramSections = document.querySelectorAll('.kdf-params');
    paramSections.forEach(section => section.style.display = 'none');

    if (algorithm.includes('argon2')) {
        document.getElementById('kdf-params-argon2').style.display = 'grid';
    } else if (algorithm === 'scrypt') {
        document.getElementById('kdf-params-scrypt').style.display = 'grid';
    } else if (algorithm.includes('pbkdf2')) {
        document.getElementById('kdf-params-pbkdf2').style.display = 'grid';
    } else if (algorithm.includes('hkdf')) {
        document.getElementById('kdf-params-hkdf').style.display = 'grid';
    }
}

// ============ Status Messages ============

function showStatus(message, type = 'info') {
    const statusBar = document.getElementById('status-bar');
    statusBar.textContent = message;
    statusBar.className = `status-bar visible ${type}`;

    setTimeout(() => {
        statusBar.classList.remove('visible');
    }, 3000);
}

// ============ Utility Functions ============

window.clearInput = function(prefix) {
    document.getElementById(`${prefix}-input`).value = '';
    document.getElementById(`${prefix}-output`).value = '';
};

window.loadFile = function(prefix) {
    document.getElementById(`${prefix}-file`).click();
};

window.handleFile = function(prefix) {
    const fileInput = document.getElementById(`${prefix}-file`);
    const file = fileInput.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (e) => {
        const input = document.getElementById(`${prefix}-input`);
        // Try to read as text, fallback to hex
        try {
            const text = e.target.result;
            if (/[\x00-\x08\x0E-\x1F]/.test(text)) {
                // Binary file - convert to hex
                const bytes = new Uint8Array(e.target.result);
                input.value = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
                document.getElementById(`${prefix}-input-format`).value = 'hex';
            } else {
                input.value = text;
            }
        } catch {
            const bytes = new Uint8Array(e.target.result);
            input.value = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
            document.getElementById(`${prefix}-input-format`).value = 'hex';
        }
    };
    reader.readAsText(file);
};

window.copyOutput = function(prefix) {
    const output = document.getElementById(`${prefix}-output`);
    navigator.clipboard.writeText(output.value).then(() => {
        showStatus('Copied to clipboard', 'success');
        output.classList.add('copy-success');
        setTimeout(() => output.classList.remove('copy-success'), 300);
    }).catch(err => {
        showStatus('Failed to copy: ' + err.message, 'error');
    });
};

window.downloadOutput = function(prefix) {
    const output = document.getElementById(`${prefix}-output`).value;
    if (!output) {
        showStatus('Nothing to download', 'error');
        return;
    }

    const blob = new Blob([output], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `crypto-output-${Date.now()}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showStatus('Downloaded', 'success');
};

// ============ Encoding Operations ============

window.executeEncode = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('encode-algorithm').value;
    const direction = document.getElementById('encode-direction').value;
    const input = document.getElementById('encode-input').value;
    const inputFormat = document.getElementById('encode-input-format').value;
    const outputFormat = document.getElementById('encode-output-format').value;

    if (!input) {
        showStatus('Please enter input data', 'error');
        return;
    }

    try {
        let result;

        if (direction === 'encode') {
            switch (algorithm) {
                case 'base64':
                    result = wasm.base64_encode_wasm(input, inputFormat, false);
                    break;
                case 'base64url':
                    result = wasm.base64_encode_wasm(input, inputFormat, true);
                    break;
                case 'base32':
                    result = wasm.base32_encode_wasm(input, inputFormat, false);
                    break;
                case 'base32hex':
                    result = wasm.base32_encode_wasm(input, inputFormat, true);
                    break;
                case 'base58':
                    result = wasm.base58_encode_wasm(input, inputFormat, 'bitcoin');
                    break;
                case 'base58ripple':
                    result = wasm.base58_encode_wasm(input, inputFormat, 'ripple');
                    break;
                case 'hex':
                    result = wasm.hex_encode_wasm(input, inputFormat, false);
                    break;
                case 'hexupper':
                    result = wasm.hex_encode_wasm(input, inputFormat, true);
                    break;
                case 'url':
                    result = wasm.url_encode_wasm(input, false);
                    break;
                case 'html':
                    result = wasm.html_encode_wasm(input, false);
                    break;
                case 'binary':
                    result = wasm.binary_encode_wasm(input, inputFormat);
                    break;
                case 'octal':
                    result = wasm.octal_encode_wasm(input, inputFormat);
                    break;
                case 'bech32':
                case 'bech32m':
                    const hrp = document.getElementById('bech32-hrp').value || 'bc';
                    result = wasm.bech32_encode_wasm(hrp, input, inputFormat, algorithm === 'bech32m');
                    break;
                default:
                    showStatus('Unknown algorithm', 'error');
                    return;
            }
        } else {
            switch (algorithm) {
                case 'base64':
                    result = wasm.base64_decode_wasm(input, false, outputFormat);
                    break;
                case 'base64url':
                    result = wasm.base64_decode_wasm(input, true, outputFormat);
                    break;
                case 'base32':
                    result = wasm.base32_decode_wasm(input, false, outputFormat);
                    break;
                case 'base32hex':
                    result = wasm.base32_decode_wasm(input, true, outputFormat);
                    break;
                case 'base58':
                    result = wasm.base58_decode_wasm(input, 'bitcoin', outputFormat);
                    break;
                case 'base58ripple':
                    result = wasm.base58_decode_wasm(input, 'ripple', outputFormat);
                    break;
                case 'hex':
                case 'hexupper':
                    result = wasm.hex_decode_wasm(input, outputFormat);
                    break;
                case 'url':
                    result = wasm.url_decode_wasm(input);
                    break;
                case 'html':
                    result = wasm.html_decode_wasm(input);
                    break;
                case 'binary':
                    result = wasm.binary_decode_wasm(input, outputFormat);
                    break;
                case 'octal':
                    result = wasm.octal_decode_wasm(input, outputFormat);
                    break;
                case 'bech32':
                case 'bech32m':
                    result = wasm.bech32_decode_wasm(input, outputFormat);
                    break;
                default:
                    showStatus('Unknown algorithm', 'error');
                    return;
            }
        }

        if (result.success) {
            document.getElementById('encode-output').value = result.data;
            showStatus('Success', 'success');
        } else {
            showStatus(result.error, 'error');
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ Hash Operations ============

window.executeHash = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('hash-algorithm').value;
    const input = document.getElementById('hash-input').value;
    const inputFormat = document.getElementById('hash-input-format').value;
    const outputFormat = document.getElementById('hash-output-format').value;

    if (!input) {
        showStatus('Please enter input data', 'error');
        return;
    }

    try {
        const result = wasm.hash_wasm(input, inputFormat, algorithm, outputFormat);

        if (result.success) {
            document.getElementById('hash-output').value = result.data;
            showStatus('Hash computed', 'success');
        } else {
            showStatus(result.error, 'error');
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ HMAC Operations ============

window.executeHmac = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('hmac-algorithm').value;
    const key = document.getElementById('hmac-key').value;
    const keyFormat = document.getElementById('hmac-key-format').value;
    const input = document.getElementById('hmac-input').value;
    const inputFormat = document.getElementById('hmac-input-format').value;
    const outputFormat = document.getElementById('hmac-output-format').value;

    if (!key || !input) {
        showStatus('Please enter key and message', 'error');
        return;
    }

    try {
        const result = wasm.hmac_wasm(key, keyFormat, input, inputFormat, algorithm, outputFormat);

        if (result.success) {
            document.getElementById('hmac-output').value = result.data;
            showStatus('HMAC computed', 'success');
        } else {
            showStatus(result.error, 'error');
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ Symmetric Encryption ============

window.generateSymKey = async function() {
    if (!isWasmReady()) return;

    const algorithm = document.getElementById('sym-algorithm').value;
    const result = wasm.generate_symmetric_key_wasm(algorithm);

    if (result.success) {
        document.getElementById('sym-key').value = result.data;
        showStatus('Key generated', 'success');
    } else {
        showStatus(result.error, 'error');
    }
};

window.generateSymIV = async function() {
    if (!isWasmReady()) return;

    const algorithm = document.getElementById('sym-algorithm').value;
    const result = wasm.generate_iv_wasm(algorithm);

    if (result.success) {
        document.getElementById('sym-iv').value = result.data;
        showStatus('IV generated', 'success');
    } else {
        showStatus(result.error, 'error');
    }
};

window.executeSymmetric = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('sym-algorithm').value;
    const mode = document.getElementById('sym-mode').value;
    const key = document.getElementById('sym-key').value;
    const keyFormat = document.getElementById('sym-key-format').value;
    const iv = document.getElementById('sym-iv').value;
    const ivFormat = document.getElementById('sym-iv-format').value;
    const input = document.getElementById('sym-input').value;
    const inputFormat = document.getElementById('sym-input-format').value;
    const outputFormat = document.getElementById('sym-output-format').value;

    if (!key || !input) {
        showStatus('Please enter key and data', 'error');
        return;
    }

    try {
        let result;
        if (mode === 'encrypt') {
            result = wasm.symmetric_encrypt_wasm(
                input, inputFormat, key, keyFormat, iv, ivFormat, algorithm, null, null
            );
        } else {
            result = wasm.symmetric_decrypt_wasm(
                input, inputFormat, key, keyFormat, iv, ivFormat, algorithm, null, null, outputFormat
            );
        }

        if (result.success) {
            document.getElementById('sym-output').value = result.data;
            showStatus(mode === 'encrypt' ? 'Encrypted' : 'Decrypted', 'success');
        } else {
            showStatus(result.error, 'error');
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ Asymmetric Cryptography ============

window.executeAsymmetric = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('asym-algorithm').value;
    const operation = document.getElementById('asym-operation').value;
    const privateKey = document.getElementById('asym-private-key').value;
    const publicKey = document.getElementById('asym-public-key').value;
    const input = document.getElementById('asym-input').value;
    const inputFormat = document.getElementById('asym-input-format').value;

    try {
        let result;

        switch (operation) {
            case 'generate':
                result = wasm.generate_keypair_wasm(algorithm);
                if (result.success) {
                    document.getElementById('asym-private-key').value = result.private_key;
                    document.getElementById('asym-public-key').value = result.public_key;
                    document.getElementById('asym-output').value = 'Key pair generated successfully';
                    showStatus('Keys generated', 'success');
                } else {
                    showStatus(result.error, 'error');
                }
                return;

            case 'sign':
                if (!privateKey || !input) {
                    showStatus('Please enter private key and data', 'error');
                    return;
                }
                result = wasm.sign_wasm(input, inputFormat, privateKey, algorithm, 'hex');
                break;

            case 'verify':
                if (!publicKey || !input) {
                    showStatus('Please enter public key, data, and signature', 'error');
                    return;
                }
                // For verify, we expect signature in the input field
                const [data, signature] = input.split('\n---\n');
                if (!signature) {
                    showStatus('Enter data and signature separated by ---', 'error');
                    return;
                }
                result = wasm.verify_wasm(data, inputFormat, signature, 'hex', publicKey, algorithm);
                break;

            case 'encrypt':
                if (!publicKey || !input) {
                    showStatus('Please enter public key and data', 'error');
                    return;
                }
                result = wasm.rsa_encrypt_wasm(input, inputFormat, publicKey, 'hex');
                break;

            case 'decrypt':
                if (!privateKey || !input) {
                    showStatus('Please enter private key and ciphertext', 'error');
                    return;
                }
                result = wasm.rsa_decrypt_wasm(input, 'hex', privateKey, 'utf8');
                break;
        }

        if (result.success) {
            document.getElementById('asym-output').value = result.data;
            showStatus('Operation completed', 'success');
        } else {
            showStatus(result.error, 'error');
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ KDF Operations ============

window.generateKdfSalt = async function() {
    if (!isWasmReady()) return;

    const result = wasm.generate_salt_wasm(16, 'hex');
    if (result.success) {
        document.getElementById('kdf-salt').value = result.data;
        showStatus('Salt generated', 'success');
    }
};

window.executeKdf = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('kdf-algorithm').value;
    const password = document.getElementById('kdf-password').value;
    const salt = document.getElementById('kdf-salt').value;
    const outputLength = parseInt(document.getElementById('kdf-output-length').value);
    const outputFormat = document.getElementById('kdf-output-format').value;

    if (!password) {
        showStatus('Please enter password', 'error');
        return;
    }

    try {
        let result;

        if (algorithm.includes('argon2')) {
            const memory = parseInt(document.getElementById('argon2-memory').value);
            const iterations = parseInt(document.getElementById('argon2-iterations').value);
            const parallelism = parseInt(document.getElementById('argon2-parallelism').value);
            const variant = algorithm.replace('argon2', '');

            result = wasm.argon2_wasm(
                password, 'utf8', salt, 'hex',
                memory, iterations, parallelism, outputLength,
                variant || 'id', outputFormat
            );
        } else if (algorithm === 'scrypt') {
            const n = parseInt(document.getElementById('scrypt-n').value);
            const r = parseInt(document.getElementById('scrypt-r').value);
            const p = parseInt(document.getElementById('scrypt-p').value);

            result = wasm.scrypt_wasm(
                password, 'utf8', salt, 'hex',
                n, r, p, outputLength, outputFormat
            );
        } else if (algorithm.includes('pbkdf2')) {
            const iterations = parseInt(document.getElementById('pbkdf2-iterations').value);
            const hashAlgo = algorithm.replace('pbkdf2-', '');

            result = wasm.pbkdf2_wasm(
                password, 'utf8', salt, 'hex',
                iterations, outputLength, hashAlgo, outputFormat
            );
        } else if (algorithm.includes('hkdf')) {
            const info = document.getElementById('hkdf-info').value;
            const hashAlgo = algorithm.replace('hkdf-', '');

            result = wasm.hkdf_wasm(
                password, 'utf8', salt, 'hex', info, 'utf8',
                outputLength, hashAlgo, outputFormat
            );
        }

        if (result && result.success) {
            document.getElementById('kdf-output').value = result.data;
            showStatus('Key derived', 'success');
        } else if (result) {
            showStatus(result.error, 'error');
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ Checksum Operations ============

window.executeChecksum = async function() {
    if (!isWasmReady()) {
        showStatus('WASM not ready', 'error');
        return;
    }

    const algorithm = document.getElementById('checksum-algorithm').value;
    const input = document.getElementById('checksum-input').value;
    const inputFormat = document.getElementById('checksum-input-format').value;

    if (!input) {
        showStatus('Please enter input data', 'error');
        return;
    }

    try {
        let result;

        if (algorithm === 'luhn') {
            result = wasm.luhn_check_wasm(input);
            if (result.success) {
                const isValid = result.data === 'true';
                document.getElementById('checksum-output').value = isValid ? 'Valid' : 'Invalid';
                showStatus(isValid ? 'Valid checksum' : 'Invalid checksum', isValid ? 'success' : 'error');
            }
        } else {
            result = wasm.checksum_wasm(input, inputFormat, algorithm);
            if (result.success) {
                document.getElementById('checksum-output').value = result.data;
                showStatus('Checksum computed', 'success');
            } else {
                showStatus(result.error, 'error');
            }
        }
    } catch (error) {
        showStatus('Error: ' + error.message, 'error');
    }
};

// ============ Utilities ============

window.generateRandom = async function() {
    if (!isWasmReady()) return;

    const length = parseInt(document.getElementById('random-length').value);
    const format = document.getElementById('random-format').value;

    const result = wasm.random_bytes_wasm(length, format);
    if (result.success) {
        document.getElementById('random-output').value = result.data;
        showStatus('Random bytes generated', 'success');
    }
};

window.generateUuid = async function() {
    if (!isWasmReady()) return;

    const count = parseInt(document.getElementById('uuid-count').value);
    const uuids = wasm.uuid_v4_batch_wasm(count);
    document.getElementById('uuid-output').value = uuids.join('\n');
    showStatus('UUID generated', 'success');
};

window.generatePassword = async function() {
    if (!isWasmReady()) return;

    const length = parseInt(document.getElementById('password-length').value);
    const upper = document.getElementById('password-upper').checked;
    const lower = document.getElementById('password-lower').checked;
    const digits = document.getElementById('password-digits').checked;
    const symbols = document.getElementById('password-symbols').checked;

    const result = wasm.random_password_wasm(length, upper, lower, digits, symbols);
    if (result.success) {
        document.getElementById('password-output').value = result.data;
        showStatus('Password generated', 'success');
    }
};

window.generateTotpSecret = async function() {
    if (!isWasmReady()) return;

    const result = wasm.totp_generate_secret_wasm(20);
    if (result.success) {
        document.getElementById('totp-secret').value = result.data;
        showStatus('Secret generated', 'success');
    }
};

window.generateTotp = async function() {
    if (!isWasmReady()) return;

    const secret = document.getElementById('totp-secret').value;
    const digits = parseInt(document.getElementById('totp-digits').value);

    if (!secret) {
        showStatus('Please enter or generate a secret', 'error');
        return;
    }

    const result = wasm.totp_generate_wasm(secret, 30, digits, 'sha1');
    if (result.success) {
        document.getElementById('totp-code').textContent = result.data;
        updateTotpTimer();
        showStatus('TOTP generated', 'success');
    } else {
        showStatus(result.error, 'error');
    }
};

function updateTotpTimer() {
    const timerEl = document.getElementById('totp-timer');
    const update = () => {
        const remaining = 30 - (Math.floor(Date.now() / 1000) % 30);
        timerEl.textContent = `${remaining}s`;
        if (remaining === 30) {
            generateTotp();
        }
    };
    update();
    setInterval(update, 1000);
}

// ============ Documentation ============

const documentationContent = {
    encoding: `
        <h3>What is Encoding?</h3>
        <p>Encoding transforms data into a different format for safe transmission or storage. Unlike encryption, encoding is reversible without a key.</p>

        <h3>Base64</h3>
        <p>Base64 encodes binary data into ASCII text using 64 characters (A-Z, a-z, 0-9, +, /). Created for email transmission (MIME). URL-safe variant uses - and _ instead of + and /.</p>
        <p><strong>Use cases:</strong> Email attachments, data URIs, JWT tokens, API payloads</p>

        <h3>Base58</h3>
        <p>Similar to Base64 but removes confusing characters (0, O, I, l). Created by Satoshi Nakamoto for Bitcoin addresses.</p>
        <p><strong>Use cases:</strong> Cryptocurrency addresses, short URLs</p>

        <h3>Hexadecimal (Base16)</h3>
        <p>Represents each byte as two hex digits (0-9, A-F). Simple and widely supported.</p>
        <p><strong>Use cases:</strong> Hash output, memory addresses, color codes</p>

        <h3>Bech32/Bech32m</h3>
        <p>Checksummed encoding for Bitcoin SegWit addresses. Bech32m (BIP-350) fixes a weakness in Bech32 (BIP-173).</p>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc4648" target="_blank">RFC 4648 - Base Encodings</a></li>
                <li><a href="https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki" target="_blank">BIP-173 - Bech32</a></li>
            </ul>
        </div>
    `,
    hashing: `
        <h3>What is Hashing?</h3>
        <p>A hash function takes input of any size and produces a fixed-size output (digest). Good hash functions are one-way (irreversible) and collision-resistant.</p>

        <h3>SHA-2 Family</h3>
        <p>Designed by NSA, published in 2001. SHA-256 is the most widely used. Standardized in FIPS 180-4.</p>
        <p><strong>Use cases:</strong> Digital signatures, TLS certificates, blockchain, password hashing (with KDF)</p>

        <h3>SHA-3 Family</h3>
        <p>Keccak-based, winner of NIST hash competition (2012). Completely different design from SHA-2. Standardized in FIPS 202.</p>
        <p><strong>Keccak-256:</strong> Used by Ethereum (pre-FIPS padding differs from SHA3-256)</p>

        <h3>BLAKE2/BLAKE3</h3>
        <p>BLAKE2 (RFC 7693) is faster than MD5/SHA-1 while being secure. BLAKE3 (2020) is even faster with parallelization support.</p>
        <p><strong>Use cases:</strong> File integrity, password hashing, key derivation</p>

        <h3>Legacy (Insecure)</h3>
        <p><strong>MD5:</strong> Broken since 2004. Only use for checksums, never security.</p>
        <p><strong>SHA-1:</strong> Collision found in 2017. Deprecated for certificates since 2017.</p>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://csrc.nist.gov/publications/detail/fips/180/4/final" target="_blank">FIPS 180-4 - SHA-2</a></li>
                <li><a href="https://csrc.nist.gov/publications/detail/fips/202/final" target="_blank">FIPS 202 - SHA-3</a></li>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc7693" target="_blank">RFC 7693 - BLAKE2</a></li>
            </ul>
        </div>
    `,
    hmac: `
        <h3>What is HMAC?</h3>
        <p>HMAC (Hash-based Message Authentication Code) combines a secret key with a hash function to verify both integrity and authenticity. Defined in RFC 2104.</p>

        <h3>How it works</h3>
        <pre>HMAC(K, m) = H((K' XOR opad) || H((K' XOR ipad) || m))</pre>
        <p>Where K is the key, m is the message, H is a hash function, and opad/ipad are padding constants.</p>

        <h3>Security Properties</h3>
        <ul>
            <li>Resistant to length extension attacks (unlike plain hashing)</li>
            <li>Security depends on the underlying hash function</li>
            <li>Key can be any length (internally hashed if too long)</li>
        </ul>

        <h3>Recommendations</h3>
        <p>Use HMAC-SHA256 or better for new applications. HMAC-SHA1 is still technically secure but SHA-1 is deprecated.</p>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc2104" target="_blank">RFC 2104 - HMAC</a></li>
                <li><a href="https://csrc.nist.gov/publications/detail/fips/198/1/final" target="_blank">FIPS 198-1 - HMAC</a></li>
            </ul>
        </div>
    `,
    symmetric: `
        <h3>What is Symmetric Encryption?</h3>
        <p>Symmetric encryption uses the same key for encryption and decryption. Fast and efficient for bulk data.</p>

        <h3>AES (Advanced Encryption Standard)</h3>
        <p>Block cipher standardized by NIST (FIPS 197) in 2001. Winner of competition, designed by Rijndael.</p>
        <ul>
            <li><strong>AES-GCM:</strong> Authenticated encryption, prevents tampering. Recommended for most uses.</li>
            <li><strong>AES-CBC:</strong> Classic mode, requires separate MAC for integrity.</li>
            <li><strong>AES-CTR:</strong> Stream cipher mode, parallelizable.</li>
            <li><strong>AES-ECB:</strong> Insecure for most uses (reveals patterns). Avoid.</li>
        </ul>

        <h3>ChaCha20-Poly1305</h3>
        <p>Designed by Daniel J. Bernstein. Faster than AES in software (no hardware acceleration). Used by TLS 1.3, WireGuard.</p>
        <p><strong>XChaCha20:</strong> Extended nonce (24 bytes) variant, safer for random nonces.</p>

        <h3>Important Notes</h3>
        <ul>
            <li>Never reuse IV/nonce with the same key</li>
            <li>Use authenticated encryption (GCM, Poly1305) to prevent tampering</li>
            <li>Key must be kept secret and transmitted securely</li>
        </ul>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://csrc.nist.gov/publications/detail/fips/197/final" target="_blank">FIPS 197 - AES</a></li>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc8439" target="_blank">RFC 8439 - ChaCha20-Poly1305</a></li>
            </ul>
        </div>
    `,
    asymmetric: `
        <h3>What is Asymmetric Cryptography?</h3>
        <p>Uses a key pair: public key for encryption/verification, private key for decryption/signing. Enables secure communication without shared secrets.</p>

        <h3>RSA</h3>
        <p>Created in 1977 by Rivest, Shamir, Adleman. Based on difficulty of factoring large numbers.</p>
        <ul>
            <li><strong>RSA-2048:</strong> Minimum recommended key size today</li>
            <li><strong>RSA-3072+:</strong> Recommended for long-term security</li>
            <li>Supports both encryption and signatures</li>
            <li>Slower than elliptic curve alternatives</li>
        </ul>

        <h3>ECDSA (Elliptic Curve DSA)</h3>
        <p>Signature algorithm using elliptic curves. Smaller keys, same security as RSA.</p>
        <ul>
            <li><strong>P-256 (secp256r1):</strong> NIST curve, widely used in TLS</li>
            <li><strong>secp256k1:</strong> Used by Bitcoin and Ethereum</li>
        </ul>

        <h3>Ed25519</h3>
        <p>Modern signature scheme by Daniel J. Bernstein. Fast, secure, small signatures. Used by SSH, Signal.</p>
        <p>Recommended for new applications over ECDSA.</p>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://csrc.nist.gov/publications/detail/fips/186/5/final" target="_blank">FIPS 186-5 - Digital Signatures</a></li>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc8032" target="_blank">RFC 8032 - Ed25519</a></li>
            </ul>
        </div>
    `,
    kdf: `
        <h3>What are Key Derivation Functions?</h3>
        <p>KDFs derive cryptographic keys from passwords or other key material. They're designed to be computationally expensive to resist brute-force attacks.</p>

        <h3>Argon2 (Recommended)</h3>
        <p>Winner of Password Hashing Competition (2015). Memory-hard, making GPU attacks expensive.</p>
        <ul>
            <li><strong>Argon2id:</strong> Recommended for password hashing (hybrid)</li>
            <li><strong>Argon2i:</strong> Data-independent (side-channel resistant)</li>
            <li><strong>Argon2d:</strong> Data-dependent (faster, less side-channel resistant)</li>
        </ul>
        <p>RFC 9106 standardization.</p>

        <h3>scrypt</h3>
        <p>Memory-hard KDF by Colin Percival (2009). Used by Litecoin, many password managers.</p>
        <p>Parameters: N (CPU/memory cost), r (block size), p (parallelization)</p>

        <h3>PBKDF2</h3>
        <p>Older standard (RFC 8018), iterative HMAC-based. Still widely used but less resistant to GPU attacks than memory-hard functions.</p>
        <p>Use at least 100,000 iterations with SHA-256.</p>

        <h3>HKDF</h3>
        <p>Not for passwords - for deriving multiple keys from existing key material. Fast, used in TLS 1.3.</p>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc9106" target="_blank">RFC 9106 - Argon2</a></li>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc7914" target="_blank">RFC 7914 - scrypt</a></li>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc8018" target="_blank">RFC 8018 - PBKDF2</a></li>
            </ul>
        </div>
    `,
    checksum: `
        <h3>What are Checksums?</h3>
        <p>Checksums detect accidental data corruption. They are NOT cryptographically secure and should not be used for security.</p>

        <h3>CRC32</h3>
        <p>32-bit Cyclic Redundancy Check. Fast, detects burst errors. Used in Ethernet, ZIP files, PNG.</p>

        <h3>Adler-32</h3>
        <p>Checksum used by zlib compression. Faster than CRC32 but weaker error detection.</p>

        <h3>Luhn Algorithm</h3>
        <p>Check digit formula for validating identification numbers. Used by credit cards, IMEI numbers.</p>

        <div class="reference">
            <strong>References:</strong>
            <ul>
                <li><a href="https://www.iso.org/standard/66568.html" target="_blank">ISO/IEC 3309 - CRC</a></li>
                <li><a href="https://datatracker.ietf.org/doc/html/rfc1950" target="_blank">RFC 1950 - Adler-32</a></li>
            </ul>
        </div>
    `
};

function showDocumentation(docId) {
    const content = documentationContent[docId];
    if (content) {
        document.getElementById('doc-title').textContent = docId.charAt(0).toUpperCase() + docId.slice(1);
        document.getElementById('doc-content').innerHTML = content;
        document.getElementById('doc-modal').classList.add('visible');
    }
}

window.closeDocModal = function() {
    document.getElementById('doc-modal').classList.remove('visible');
};

function showAbout() {
    document.getElementById('doc-title').textContent = 'About CryptoPlayground';
    document.getElementById('doc-content').innerHTML = `
        <h3>CryptoPlayground</h3>
        <p>An interactive cryptographic sandbox for learning and experimenting with various cryptographic algorithms.</p>

        <h3>Features</h3>
        <ul>
            <li>Encoding/Decoding: Base64, Base58, Hex, Bech32, URL, HTML entities</li>
            <li>Hashing: SHA-2, SHA-3, BLAKE2/3, MD5, SHA-1, RIPEMD-160</li>
            <li>HMAC: Message authentication with various hash functions</li>
            <li>Symmetric Encryption: AES-GCM, ChaCha20-Poly1305</li>
            <li>Asymmetric: RSA, ECDSA, Ed25519</li>
            <li>Key Derivation: Argon2, scrypt, PBKDF2, HKDF</li>
            <li>Utilities: Random generation, UUID, TOTP</li>
        </ul>

        <h3>Technology</h3>
        <p>Built with Rust compiled to WebAssembly for performance and security. All cryptographic operations run locally in your browser.</p>

        <h3>Open Source</h3>
        <p>This project is open source. Contributions welcome!</p>

        <h3>Disclaimer</h3>
        <p>This tool is for educational purposes. For production use, always use well-audited cryptographic libraries and follow security best practices.</p>
    `;
    document.getElementById('doc-modal').classList.add('visible');
}

// Close modal on escape key or outside click
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        closeDocModal();
    }
});

document.getElementById('doc-modal').addEventListener('click', (e) => {
    if (e.target.id === 'doc-modal') {
        closeDocModal();
    }
});
