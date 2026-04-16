# Hashing & Message Authentication Lab (WASM Edition)

An interactive cybersecurity laboratory demonstrating **Message Authentication**, **Integrity**, and **Confidentiality** using a C-language cryptographic engine compiled to WebAssembly (WASM).

## 1. Overview

This lab simulates a secure communication channel between **Source A** and **Destination B**. It implements "Configuration (a)" of message authentication, where a hash is generated, appended to the message, and the entire package is encrypted.

### The Security Workflow:

1.  **Hashing ($H$):** Uses **SHA-256** to create a unique fingerprint of the message.
2.  **Concatenation ($M \parallel H$):** Attaches the hash to the message.
3.  **Encryption ($E$):** Uses a symmetric **XOR Cipher** with a secret key ($K$) to provide confidentiality.
4.  **Verification:** The receiver decrypts the package, re-hashes the message, and compares it to the sent hash to detect tampering.

---

## 2. File Architecture

| File | Role | Description |
| **`crypto.c`** | **The Engine** | High-performance C code containing SHA-256 and XOR logic. |
| **`crypto.wasm`** | **The Brain** | The compiled C code in binary format for the browser. |
| **`crypto.js`** | **The Bridge** | Emscripten-generated "glue" that lets JavaScript talk to C. |
| **`index.html`** | **The Interface** | The Cyberpunk-themed UI and logic controller. |

---

## 3. Installation & Setup

### Prerequisites

- **MinGW:** A C compliler to test the coide locally.
- **Emscripten SDK (emsdk):** To compile C to WebAssembly.

```
cd C:\
git clone https://github.com/emscripten-core/emsdk.git
cd emsdk
.\emsdk install latest
.\emsdk activate latest
.\emsdk_env.bat
```

- **Python 3:** To run a local web server (required for WASM security).

### Step 1: Initialize Emscripten

Open PowerShell and navigate to your `emsdk` folder:

```powershell
cd C:\hash_auth_lab\emsdk
.\emsdk.ps1 activate latest
.\emsdk_env.ps1
cd ..
```

### Step 2: Compile the Engine

Run the following command to compile the C code into WebAssembly:

```powershell
emcc crypto.c -o crypto.js -s EXPORTED_RUNTIME_METHODS='["cwrap","UTF8ToString","stringToUTF8","lengthBytesUTF8"]' -s EXPORTED_FUNCTIONS='["_malloc","_free","_hash_message","_encrypt_message","_decrypt_message","_free_ptr"]' -s ALLOW_MEMORY_GROWTH=1 -s MODULARIZE=1 -s EXPORT_NAME="CryptoModule" -O2
```

---

## 4. Running the Lab

1.  **Start the Server:**
    In the `C:\hash_auth_lab` directory, start a local Python server:
    ```powershell
    python -m http.server 8000
    ```
2.  **Launch:**
    Open your browser and navigate to `http://localhost:8000`.

---

## 5. Lab Experiments

### Experiment 1: Successful Authentication

1.  Enter a message and click **Hash Message**.
2.  Enter a key (e.g., `1234`) and click **Encrypt & Send**.
3.  At Destination B, enter the correct key `1234` and click **Decrypt**.
4.  Click **Hash M' & Compare**.
5.  **Result:** Green banner (Hashes Match).

### Experiment 2: Man-in-the-Middle Attack (Tampering)

1.  Follow the steps above to **Encrypt & Send**.
2.  In the **Received Ciphertext** box (Step 4), delete or change one character.
3.  Enter the correct key and click **Decrypt**.
4.  **Result:** Red banner (Hash Mismatch) or Decryption Error. This proves that even if the attacker cannot read the message, they can be caught if they try to change it.

---

## 6. Technical Details

- **Hash Algorithm:** SHA-256 (Secure Hash Algorithm).
- **Cipher:** Symmetric XOR (Stream Cipher style).
- **Encoding:** Base64 (Used to transmit binary ciphertext as text).
- **Sandbox Mode:** The HTML is modified to allow manual editing of transmission data for educational simulation.
