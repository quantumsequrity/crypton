// WASM Loader for CryptoPlayground

let wasmModule = null;
let wasmReady = false;

/**
 * Initialize the WASM module
 * @returns {Promise<object>} The initialized WASM module
 */
export async function initWasm() {
    if (wasmModule) {
        return wasmModule;
    }

    try {
        // Import the WASM bindings
        const wasm = await import('../wasm/crypto_wasm.js');
        await wasm.default();

        wasmModule = wasm;
        wasmReady = true;

        console.log('WASM module loaded successfully');
        console.log('Version:', wasm.get_version());

        return wasmModule;
    } catch (error) {
        console.error('Failed to load WASM module:', error);
        throw error;
    }
}

/**
 * Check if WASM is ready
 * @returns {boolean}
 */
export function isWasmReady() {
    return wasmReady;
}

/**
 * Get the WASM module
 * @returns {object|null}
 */
export function getWasm() {
    return wasmModule;
}

/**
 * Execute a WASM function safely
 * @param {string} funcName - Name of the function to call
 * @param  {...any} args - Arguments to pass
 * @returns {Promise<any>} Result of the function
 */
export async function callWasm(funcName, ...args) {
    if (!wasmModule) {
        await initWasm();
    }

    const func = wasmModule[funcName];
    if (typeof func !== 'function') {
        throw new Error(`WASM function '${funcName}' not found`);
    }

    return func(...args);
}

/**
 * Handle WASM result with error checking
 * @param {object} result - CryptoOpResult from WASM
 * @returns {object} Processed result
 */
export function handleResult(result) {
    if (result.success) {
        return {
            success: true,
            data: result.data,
            error: null
        };
    } else {
        return {
            success: false,
            data: null,
            error: result.error || 'Unknown error'
        };
    }
}
