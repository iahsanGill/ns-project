"""
Key Authority - The Notary
Manages keys and maintains the Sparse Merkle Tree
"""

import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature

from .crypto import sha256, sha256_hex
from .merkle_tree import SparseMerkleTree, MerkleProof


@dataclass
class EpochRecord:
    """Record of a tree state at an epoch."""
    epoch: int
    root: bytes
    timestamp: float
    num_keys: int
    signature: Optional[bytes] = None
    
    def to_dict(self) -> Dict:
        return {
            'epoch': self.epoch,
            'root': self.root.hex(),
            'timestamp': self.timestamp,
            'num_keys': self.num_keys,
            'signature': self.signature.hex() if self.signature else None
        }


@dataclass
class DeletionReceipt:
    """Receipt for a key deletion."""
    file_id: str
    leaf_index: int
    epoch: int
    old_root: bytes
    new_root: bytes
    proof: MerkleProof
    timestamp: float
    signature: bytes
    
    def to_dict(self) -> Dict:
        return {
            'file_id': self.file_id,
            'leaf_index': self.leaf_index,
            'epoch': self.epoch,
            'old_root': self.old_root.hex(),
            'new_root': self.new_root.hex(),
            'proof': self.proof.to_dict(),
            'timestamp': self.timestamp,
            'signature': self.signature.hex(),
            'proof_path': self.proof.get_path_for_visualization()
        }


class KeyAuthority:
    """
    Key Authority - "The Notary"
    
    Trusted service that:
    - Manages encryption keys
    - Maintains the Sparse Merkle Tree
    - Publishes epoch roots
    - Generates deletion proofs
    """
    
    def __init__(self, tree_depth: int = 8):
        # Signing key for the authority
        self._private_key = ec.generate_private_key(
            ec.SECP256R1(), default_backend()
        )
        self._public_key = self._private_key.public_key()
        
        # The Sparse Merkle Tree
        self._tree = SparseMerkleTree(depth=tree_depth)
        self._tree_depth = tree_depth
        
        # Key storage
        self._keys: Dict[str, bytes] = {}  # file_id -> key
        self._file_to_index: Dict[str, int] = {}  # file_id -> leaf index
        self._index_to_file: Dict[int, str] = {}  # leaf index -> file_id
        self._next_index = 0
        
        # Epoch management
        self._current_epoch = 0
        self._epoch_history: List[EpochRecord] = []
        
        # Event log for visualization
        self._event_log: List[Dict] = []
        
        # Initialize with epoch 0
        self._publish_epoch("System initialized")
    
    @property
    def current_epoch(self) -> int:
        return self._current_epoch
    
    @property
    def current_root(self) -> bytes:
        return self._tree.get_root()
    
    @property
    def tree(self) -> SparseMerkleTree:
        return self._tree
    
    def _sign_data(self, data: bytes) -> bytes:
        """Sign data with authority's private key."""
        return self._private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    
    def verify_signature(self, data: bytes, signature: bytes) -> bool:
        """Verify a signature from this authority."""
        try:
            self._public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
    
    def _publish_epoch(self, event: str = "") -> EpochRecord:
        """Publish current tree state as new epoch."""
        root = self._tree.get_root()
        
        record = EpochRecord(
            epoch=self._current_epoch,
            root=root,
            timestamp=time.time(),
            num_keys=len(self._keys)
        )
        
        epoch_data = f"{record.epoch}:{root.hex()}:{record.timestamp}".encode()
        record.signature = self._sign_data(epoch_data)
        
        self._epoch_history.append(record)
        
        # Log event
        self._event_log.append({
            'epoch': self._current_epoch,
            'event': event,
            'root': root.hex()[:16],
            'timestamp': record.timestamp,
            'num_keys': len(self._keys)
        })
        
        return record
    
    def _advance_epoch(self, event: str = "") -> EpochRecord:
        """Advance to next epoch and publish."""
        self._current_epoch += 1
        return self._publish_epoch(event)
    
    def _allocate_index(self, file_id: str) -> int:
        """Allocate a leaf index for a file."""
        # Use hash-based index for consistency
        hash_val = int(sha256_hex(file_id.encode()), 16)
        index = hash_val % (2 ** self._tree_depth)
        
        # Handle collisions with linear probing
        original_index = index
        while index in self._index_to_file:
            index = (index + 1) % (2 ** self._tree_depth)
            if index == original_index:
                raise ValueError("Tree is full!")
        
        return index
    
    def register_key(self, file_id: str, key: bytes) -> Tuple[int, int, bytes]:
        """
        Register a key for a file.
        
        Returns:
            Tuple of (leaf_index, epoch, new_root)
        """
        if file_id in self._keys:
            raise ValueError(f"Key for {file_id} already registered")
        
        # Allocate index
        index = self._allocate_index(file_id)
        
        # Store mappings
        self._keys[file_id] = key
        self._file_to_index[file_id] = index
        self._index_to_file[index] = file_id
        
        # Add to Merkle tree: value = Hash(Key)
        key_hash = sha256(key)
        self._tree.set_leaf(index, key_hash)
        
        # Advance epoch
        record = self._advance_epoch(f"Key registered: {file_id}")
        
        return index, record.epoch, record.root
    
    def get_key(self, file_id: str) -> Optional[bytes]:
        """Retrieve a key."""
        return self._keys.get(file_id)
    
    def get_leaf_index(self, file_id: str) -> Optional[int]:
        """Get the leaf index for a file."""
        return self._file_to_index.get(file_id)
    
    def delete_key(self, file_id: str) -> DeletionReceipt:
        """
        Delete a key and generate verifiable proof.
        """
        if file_id not in self._keys:
            raise ValueError(f"Key for {file_id} not found")
        
        index = self._file_to_index[file_id]
        old_root = self._tree.get_root()
        old_epoch = self._current_epoch
        
        # Delete key
        del self._keys[file_id]
        del self._file_to_index[file_id]
        del self._index_to_file[index]
        
        # Set Merkle leaf to EMPTY
        self._tree.delete_leaf(index)
        
        # Advance epoch
        record = self._advance_epoch(f"Key deleted: {file_id}")
        
        # Generate proof of non-inclusion
        proof = self._tree.generate_proof(index)
        
        # Create signed receipt
        receipt_data = (
            f"DELETE:{file_id}:{old_epoch}:{record.epoch}:"
            f"{old_root.hex()}:{record.root.hex()}:{record.timestamp}"
        ).encode()
        signature = self._sign_data(receipt_data)
        
        return DeletionReceipt(
            file_id=file_id,
            leaf_index=index,
            epoch=record.epoch,
            old_root=old_root,
            new_root=record.root,
            proof=proof,
            timestamp=record.timestamp,
            signature=signature
        )
    
    def generate_proof(self, file_id: str) -> Optional[MerkleProof]:
        """Generate proof for a file."""
        index = self._file_to_index.get(file_id)
        if index is None:
            # File was deleted, find the index from hash
            hash_val = int(sha256_hex(file_id.encode()), 16)
            index = hash_val % (2 ** self._tree_depth)
        
        return self._tree.generate_proof(index)
    
    def get_tree_visualization(self) -> Dict:
        """Get tree structure for visualization."""
        structure = self._tree.get_tree_structure()
        
        # Add file mappings
        structure['file_mappings'] = {
            file_id: {
                'index': index,
                'has_key': file_id in self._keys
            }
            for file_id, index in self._file_to_index.items()
        }
        
        return structure
    
    def get_epoch_history(self) -> List[Dict]:
        """Get epoch history."""
        return [r.to_dict() for r in self._epoch_history]
    
    def get_event_log(self) -> List[Dict]:
        """Get event log."""
        return self._event_log.copy()
    
    def get_status(self) -> Dict:
        """Get current status."""
        return {
            'current_epoch': self._current_epoch,
            'current_root': self._tree.get_root().hex(),
            'num_keys': len(self._keys),
            'tree_depth': self._tree_depth,
            'max_capacity': 2 ** self._tree_depth,
            'registered_files': list(self._keys.keys())
        }
