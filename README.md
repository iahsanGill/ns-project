# VKD - Verifiable Key Directory

A Python implementation of a Verifiable Key Directory (VKD) using Cryptographic Erasure.

## Core Philosophy

> "We don't prove the file is gone; we prove the key is gone.  
>  And without the key, the file is just noise."

## Project Structure

```
vkd/
├── core/                   # Core cryptographic components
│   ├── crypto.py           # AES-GCM encryption, SHA256 utilities
│   ├── merkle_tree.py      # Sparse Merkle Tree implementation
│   ├── storage.py          # Storage Provider (encrypted blob storage)
│   ├── key_authority.py    # Key Authority (the Notary)
│   ├── transparency_log.py # Transparency Log (trust anchor)
│   └── client.py           # VKD Client for file operations
│
├── server/                 # Web interface
│   ├── app.py              # Flask server
│   └── templates/
│       └── index.html      # Visualization UI
```

## Entities

1. **User (Client)**: The owner of the data
2. **Storage Provider ("The Locker")**: Dumb storage for encrypted blobs (like S3, IPFS)
3. **Key Authority ("The Notary")**: Manages keys and maintains the Sparse Merkle Tree

## The Three Phases

### Phase 1: Upload (The Commitment)

1. Client generates a symmetric key (K)
2. Client encrypts the file: `Ciphertext = Encrypt(File, K)`
3. Client uploads ciphertext to Storage Provider
4. Client registers key with Key Authority
5. Key Authority updates Merkle Tree: `Leaf = Hash(K)`
6. New Merkle Root is published

### Phase 2: Deletion (The Action)

1. Client sends signed deletion request
2. Key Authority deletes key from storage
3. Key Authority sets Merkle leaf to ZERO (empty)
4. New Merkle Root is published
5. Deletion receipt with proof is returned

### Phase 3: Verification (The Proof)

1. Client requests proof of deletion
2. Client verifies:
   - Leaf value is ZERO
   - Proof validates against published root
   - Key is inaccessible
3. Mathematical proof that key is gone

## Running the Server

```bash
# Install dependencies
pip install cryptography flask flask-cors

# Run the server
cd vkd/server
python app.py
```

Then open http://localhost:5000 in your browser.

## Features

- **Sparse Merkle Tree Visualization**: See the tree update in real-time
- **Upload Files**: Encrypt and upload with automatic key registration
- **Delete with Proof**: Perform cryptographic erasure with verification
- **Transparency Log**: View the append-only log of published roots
- **Recovery Demonstration**: See that recovery is impossible after deletion

## Trust Anchor

The Merkle roots are published to a Transparency Log. In production, this would be:

- A blockchain (Ethereum smart contract)
- Certificate Transparency style log (Trillian)
- Public witness (social media post)

The key property: **APPEND-ONLY and publicly verifiable**.

## API Endpoints

| Endpoint                  | Method | Description           |
| ------------------------- | ------ | --------------------- |
| `/`                       | GET    | Main visualization UI |
| `/api/status`             | GET    | System status         |
| `/api/tree`               | GET    | Merkle tree structure |
| `/api/upload`             | POST   | Upload a file         |
| `/api/download/<file_id>` | GET    | Download a file       |
| `/api/delete/<file_id>`   | POST   | Delete a file         |
| `/api/verify/<file_id>`   | GET    | Verify deletion       |
| `/api/recovery/<file_id>` | GET    | Attempt recovery      |
| `/api/epochs`             | GET    | Epoch history         |
| `/api/transparency-log`   | GET    | Transparency log      |
| `/api/proof/<file_id>`    | GET    | Get Merkle proof      |
