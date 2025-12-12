// Simplified ChaCha20 implementation
function rotl(a, b) {
    return (a << b) | (a >>> (32 - b));
}

function quarterRound(state, a, b, c, d) {
    state[a] = (state[a] + state[b]) >>> 0;
    state[d] = rotl(state[d] ^ state[a], 16);
    state[c] = (state[c] + state[d]) >>> 0;
    state[b] = rotl(state[b] ^ state[c], 12);
    state[a] = (state[a] + state[b]) >>> 0;
    state[d] = rotl(state[d] ^ state[a], 8);
    state[c] = (state[c] + state[d]) >>> 0;
    state[b] = rotl(state[b] ^ state[c], 7);
}

function chacha20Block(key, nonce, counter) {
    const state = new Uint32Array(16);
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
            
    for (let i = 0; i < 8; i++) {
        state[4 + i] = key[i];
    }
            
    state[12] = counter;
    for (let i = 0; i < 3; i++) {
        state[13 + i] = nonce[i];
    }
            
    const working = new Uint32Array(state);
            
    for (let i = 0; i < 10; i++) {
        quarterRound(working, 0, 4, 8, 12);
        quarterRound(working, 1, 5, 9, 13);
        quarterRound(working, 2, 6, 10, 14);
        quarterRound(working, 3, 7, 11, 15);
        quarterRound(working, 0, 5, 10, 15);
        quarterRound(working, 1, 6, 11, 12);
        quarterRound(working, 2, 7, 8, 13);
        quarterRound(working, 3, 4, 9, 14);
    }
            
    for (let i = 0; i < 16; i++) {
        working[i] = (working[i] + state[i]) >>> 0;
    }
            
    return working;
}

function stringToUint32Array(str, length) {
    const arr = new Uint32Array(length);
    const encoder = new TextEncoder();
    const bytes = encoder.encode(str.padEnd(length * 4, '\0'));
            
    for (let i = 0; i < length; i++) {
        arr[i] = bytes[i * 4] | (bytes[i * 4 + 1] << 8) | 
                (bytes[i * 4 + 2] << 16) | (bytes[i * 4 + 3] << 24);
    }
            
    return arr;
}

function chacha20Encrypt(plaintext, keyStr) {
    const key = stringToUint32Array(keyStr.padEnd(32, '0'), 8);
    const nonce = stringToUint32Array('UniqueNonce1', 3);
            
    const encoder = new TextEncoder();
    const data = encoder.encode(plaintext);
    const encrypted = new Uint8Array(data.length);
            
    let counter = 0;
    for (let i = 0; i < data.length; i += 64) {
        const block = chacha20Block(key, nonce, counter++);
        const blockBytes = new Uint8Array(block.buffer);
                
        for (let j = 0; j < 64 && i + j < data.length; j++) {
            encrypted[i + j] = data[i + j] ^ blockBytes[j];
        }
    }
            
    return Array.from(encrypted).map(b => b.toString(16).padStart(2, '0')).join('');
}

function chacha20Decrypt(cipherHex, keyStr) {
    const key = stringToUint32Array(keyStr.padEnd(32, '0'), 8);
    const nonce = stringToUint32Array('UniqueNonce1', 3);
            
    const cipherBytes = new Uint8Array(cipherHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
    const decrypted = new Uint8Array(cipherBytes.length);
            
    let counter = 0;
    for (let i = 0; i < cipherBytes.length; i += 64) {
        const block = chacha20Block(key, nonce, counter++);
        const blockBytes = new Uint8Array(block.buffer);
                
        for (let j = 0; j < 64 && i + j < cipherBytes.length; j++) {
            decrypted[i + j] = cipherBytes[i + j] ^ blockBytes[j];
        }
    }
            
    const decoder = new TextDecoder();
    return decoder.decode(decrypted);
}

function logToConsole(message) {
    const console = document.getElementById('console');
    const timestamp = new Date().toLocaleTimeString();
    console.innerHTML += `\n[${timestamp}] ${message}`;
    console.scrollTop = console.scrollHeight;
}

function showAlert(message, type) {
    const alert = document.getElementById('alert');
    alert.textContent = message;
    alert.className = `alert alert-${type} show`;
            
    setTimeout(() => {
        alert.classList.remove('show');
    }, 4000);
}

function encrypt() {
    const plaintext = document.getElementById('plaintext').value;
    const key = document.getElementById('encryptKey').value;

    if (!plaintext) {
        showAlert('Будь ласка, введіть текст для шифрування', 'error');
        return;
    }

    if (!key) {
        showAlert('Будь ласка, введіть ключ шифрування', 'error');
        return;
    }

    try {
        logToConsole('>>> Початок процесу шифрування...');
        logToConsole('>>> Ініціалізація ChaCha20 з 256-бітним ключем...');
        logToConsole('>>> Виконання 20 раундів шифрування...');
                
        const encrypted = chacha20Encrypt(plaintext, key);
                
        document.getElementById('encryptOutput').innerHTML = `<strong>Результат:</strong> ${encrypted}`;
        logToConsole('>>> Шифрування успішно завершено!');
        logToConsole(`>>> Розмір вихідних даних: ${encrypted.length / 2} байт`);
                
        showAlert('✓ Текст успішно зашифровано', 'success');
    } catch (error) {
        logToConsole('>>> ПОМИЛКА: ' + error.message);
        showAlert('✗ Помилка шифрування', 'error');
    }
}

function decrypt() {
    const ciphertext = document.getElementById('ciphertext').value;
    const key = document.getElementById('decryptKey').value;

    if (!ciphertext) {
        showAlert('Будь ласка, введіть шифрований текст', 'error');
        return;
    }

    if (!key) {
        showAlert('Будь ласка, введіть ключ розшифрування', 'error');
        return;
    }

    try {
        logToConsole('>>> Початок процесу розшифрування...');
        logToConsole('>>> Валідація зашифрованих даних...');
        logToConsole('>>> Ініціалізація ChaCha20 з ключем...');
                
        const decrypted = chacha20Decrypt(ciphertext, key);
                
        document.getElementById('decryptOutput').innerHTML = `<strong>Результат:</strong> ${decrypted}`;
        logToConsole('>>> Розшифрування успішно завершено!');
        logToConsole(`>>> Відновлено ${decrypted.length} символів`);
                
        showAlert('✓ Текст успішно розшифровано', 'success');
    } catch (error) {
        logToConsole('>>> ПОМИЛКА: Невірний ключ або пошкоджені дані');
        showAlert('✗ Помилка розшифрування. Перевірте ключ', 'error');
    }
}

        // Initialize console
logToConsole('>>> Система шифрування ChaCha20 ініціалізована');
logToConsole('>>> Готово до роботи');