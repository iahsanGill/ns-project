"""
VKD Client - User-facing client for file operations
"""

import time
import uuid
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend

from .crypto import generate_symmetric_key, encrypt_file, decrypt_file
from .key_authority import KeyAuthority, DeletionReceipt
from .storage import StorageProvider
from .transparency_log import TransparencyLog


class VKDClient:
    """
    User Client for Verifiable Key Directory.
    
    Handles:
    - File encryption and upload
    - Key registration
    - Deletion requests and verification
    """
    
    def __init__(self, client_id: str, key_authority: KeyAuthority,
                 storage: StorageProvider, transparency_log: TransparencyLog):
        self.client_id = client_id
        self.key_authority = key_authority
        self.storage = storage
        self.transparency_log = transparency_log
        
        # Client's signing key
        self._private_key = ec.generate_private_key(
            ec.SECP256R1(), default_backend()
        )
        
        # Local records
        self._uploads: Dict[str, Dict] = {}
    
    def upload_file(self, filename: str, content: bytes, 
                    content_type: str = "application/octet-stream") -> Dict:
        """
        Upload a file with encryption.
        
        Phase 1: The Upload (The Commitment)
        """
        # Generate unique file ID
        file_id = f"{self.client_id}_{uuid.uuid4().hex[:8]}_{filename}"
        
        # Generate encryption key
        key = generate_symmetric_key()
        
        # Encrypt file
        ciphertext, nonce = encrypt_file(content, key)
        
        # Upload to storage
        location = self.storage.upload(
            file_id, ciphertext, nonce,
            original_filename=filename,
            content_type=content_type
        )
        
        # Register key with authority
        leaf_index, epoch, root = self.key_authority.register_key(file_id, key)
        
        # Publish to transparency log
        epoch_record = self.key_authority.get_epoch_history()[-1]
        self.transparency_log.publish(
            epoch, root,
            bytes.fromhex(epoch_record['signature']),
            event=f"Upload: {filename}"
        )
        
        # Save local record
        upload_record = {
            'file_id': file_id,
            'filename': filename,
            'leaf_index': leaf_index,
            'epoch': epoch,
            'root': root.hex(),
            'location': location,
            'size': len(content),
            'encrypted_size': len(ciphertext),
            'timestamp': time.time(),
            'status': 'active'
        }
        self._uploads[file_id] = upload_record
        
        return upload_record
    
    def download_file(self, file_id: str) -> Tuple[bytes, Dict]:
        """
        Download and decrypt a file.
        
        Returns:
            Tuple of (decrypted_content, metadata)
        """
        # Get blob from storage
        blob = self.storage.download(file_id)
        if not blob:
            raise ValueError(f"File {file_id} not found in storage")
        
        # Get key from authority
        key = self.key_authority.get_key(file_id)
        if not key:
            raise ValueError(f"Key for {file_id} not available (deleted?)")
        
        # Decrypt
        plaintext = decrypt_file(blob.ciphertext, key, blob.nonce)
        
        metadata = {
            'file_id': file_id,
            'filename': blob.original_filename,
            'content_type': blob.content_type,
            'size': len(plaintext)
        }
        
        return plaintext, metadata
    
    def request_deletion(self, file_id: str) -> Dict:
        """
        Request deletion of a file.
        
        Phase 2: The Deletion (The Action)
        """
        # Get deletion receipt
        receipt = self.key_authority.delete_key(file_id)
        
        # Publish to transparency log
        epoch_record = self.key_authority.get_epoch_history()[-1]
        self.transparency_log.publish(
            receipt.epoch, receipt.new_root,
            bytes.fromhex(epoch_record['signature']),
            event=f"Deletion: {file_id}"
        )
        
        # Update local record
        if file_id in self._uploads:
            self._uploads[file_id]['status'] = 'deleted'
            self._uploads[file_id]['deletion_epoch'] = receipt.epoch
        
        return receipt.to_dict()
    
    def verify_deletion(self, file_id: str, receipt_dict: Dict) -> Dict:
        """
        Verify that a deletion was successful.
        
        Phase 3: The Proof (The Verification)
        """
        result = {
            'file_id': file_id,
            'verified': False,
            'checks': {}
        }
        
        # Check 1: Leaf is empty
        proof = self.key_authority.generate_proof(file_id)
        is_empty = proof.is_empty() if proof else False
        result['checks']['leaf_is_empty'] = is_empty
        
        # Check 2: Key is inaccessible
        key = self.key_authority.get_key(file_id)
        key_gone = (key is None)
        result['checks']['key_inaccessible'] = key_gone
        
        # Check 3: Root matches transparency log
        epoch = receipt_dict.get('epoch', 0)
        published_root = self.transparency_log.get_root_at_epoch(epoch)
        root_matches = (published_root == receipt_dict.get('new_root'))
        result['checks']['root_in_log'] = root_matches
        
        # Check 4: Ciphertext still exists (proving crypto erasure)
        blob = self.storage.download(file_id)
        ciphertext_exists = (blob is not None)
        result['checks']['ciphertext_exists'] = ciphertext_exists
        
        # Overall verification
        result['verified'] = (is_empty and key_gone and root_matches)
        
        if result['verified']:
            result['message'] = (
                "✓ Deletion verified! The key is cryptographically proven gone. "
                "The ciphertext exists but is now indistinguishable from random noise."
            )
        else:
            result['message'] = "✗ Verification failed. Some checks did not pass."
        
        return result
    
    def attempt_recovery(self, file_id: str) -> Dict:
        """Demonstrate that recovery is impossible after deletion."""
        result = {
            'file_id': file_id,
            'ciphertext_exists': False,
            'key_available': False,
            'recovery_possible': False
        }
        
        # Check ciphertext
        blob = self.storage.download(file_id)
        result['ciphertext_exists'] = (blob is not None)
        if blob:
            result['ciphertext_size'] = len(blob.ciphertext)
        
        # Check key
        key = self.key_authority.get_key(file_id)
        result['key_available'] = (key is not None)
        
        # Attempt recovery
        if blob and key:
            try:
                plaintext = decrypt_file(blob.ciphertext, key, blob.nonce)
                result['recovery_possible'] = True
                result['message'] = "File recovered successfully."
            except Exception as e:
                result['error'] = str(e)
                result['message'] = f"Decryption failed: {e}"
        else:
            result['message'] = (
                "Recovery impossible. The ciphertext exists but without the key, "
                "it's indistinguishable from random noise. This is CRYPTOGRAPHIC ERASURE."
            )
        
        return result
    
    def get_uploads(self) -> List[Dict]:
        """Get list of uploaded files."""
        return list(self._uploads.values())
    
    def get_upload(self, file_id: str) -> Optional[Dict]:
        """Get a specific upload record."""
        return self._uploads.get(file_id)
