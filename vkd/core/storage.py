"""
Storage Provider - Dumb Storage for Encrypted Blobs
"""

import time
from dataclasses import dataclass
from typing import Dict, Optional, List


@dataclass
class EncryptedBlob:
    """Encrypted file blob stored by Storage Provider."""
    file_id: str
    ciphertext: bytes
    nonce: bytes
    upload_time: float
    original_filename: str = ""
    content_type: str = "application/octet-stream"
    size: int = 0


class StorageProvider:
    """
    Storage Provider - "The Locker"
    
    Dumb storage that holds encrypted blobs.
    Has no knowledge of encryption keys.
    """
    
    def __init__(self, name: str = "DefaultStorage"):
        self.name = name
        self._storage: Dict[str, EncryptedBlob] = {}
    
    def upload(self, file_id: str, ciphertext: bytes, nonce: bytes,
               original_filename: str = "", content_type: str = "") -> str:
        """Upload an encrypted blob."""
        blob = EncryptedBlob(
            file_id=file_id,
            ciphertext=ciphertext,
            nonce=nonce,
            upload_time=time.time(),
            original_filename=original_filename,
            content_type=content_type,
            size=len(ciphertext)
        )
        self._storage[file_id] = blob
        return f"{self.name}://{file_id}"
    
    def download(self, file_id: str) -> Optional[EncryptedBlob]:
        """Download an encrypted blob."""
        return self._storage.get(file_id)
    
    def delete(self, file_id: str) -> bool:
        """Delete a blob."""
        if file_id in self._storage:
            del self._storage[file_id]
            return True
        return False
    
    def exists(self, file_id: str) -> bool:
        """Check if blob exists."""
        return file_id in self._storage
    
    def list_files(self) -> List[Dict]:
        """List all stored files."""
        return [
            {
                'file_id': blob.file_id,
                'original_filename': blob.original_filename,
                'size': blob.size,
                'upload_time': blob.upload_time,
                'content_type': blob.content_type
            }
            for blob in self._storage.values()
        ]
    
    def get_stats(self) -> Dict:
        """Get storage statistics."""
        total_size = sum(blob.size for blob in self._storage.values())
        return {
            'name': self.name,
            'total_files': len(self._storage),
            'total_size': total_size,
            'files': self.list_files()
        }
