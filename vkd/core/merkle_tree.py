"""
Sparse Merkle Tree Implementation for VKD
"""

from dataclasses import dataclass
from typing import Dict, List, Optional

from .crypto import sha256


class SparseMerkleTree:
    """
    Sparse Merkle Tree (SMT) for verifiable key storage.
    
    Properties:
    - Fixed depth (configurable, default 8 for visualization)
    - Efficient storage of sparse data
    - Supports proofs of inclusion AND non-inclusion
    - Every empty leaf has a known default value
    """
    
    # Empty/deleted leaf value
    EMPTY_LEAF = b'\x00' * 32
    
    def __init__(self, depth: int = 8):
        """Initialize an empty SMT with configurable depth."""
        self.DEPTH = depth
        
        # Store only non-empty leaves: index -> value
        self.leaves: Dict[str, bytes] = {}
        
        # Cache for intermediate nodes
        self._node_cache: Dict[str, bytes] = {}
        
        # Precompute default hashes for empty subtrees at each level
        self._default_hashes = self._compute_default_hashes()
    
    def _compute_default_hashes(self) -> List[bytes]:
        """
        Compute default hash for empty subtree at each level.
        """
        defaults = [self.EMPTY_LEAF]
        
        for _ in range(self.DEPTH):
            prev = defaults[-1]
            defaults.append(sha256(prev + prev))
        
        return defaults
    
    def _index_to_path(self, index: int) -> List[int]:
        """Convert index to path bits (0 = left, 1 = right)."""
        bits = []
        for i in range(self.DEPTH - 1, -1, -1):
            bits.append((index >> i) & 1)
        return bits
    
    def get_leaf(self, index: int) -> bytes:
        """Get leaf value at index."""
        return self.leaves.get(index, self.EMPTY_LEAF)
    
    def set_leaf(self, index: int, value: bytes) -> None:
        """Set leaf value at index."""
        if value == self.EMPTY_LEAF:
            self.leaves.pop(index, None)
        else:
            self.leaves[index] = value
        self._node_cache.clear()
    
    def delete_leaf(self, index: int) -> None:
        """Delete leaf (set to EMPTY_LEAF)."""
        self.set_leaf(index, self.EMPTY_LEAF)
    
    def get_root(self) -> bytes:
        """Compute the current Merkle root."""
        return self._compute_node(0, 0)
    
    def _compute_node(self, level: int, index: int) -> bytes:
        """Recursively compute node hash."""
        cache_key = f"{level}:{index}"
        if cache_key in self._node_cache:
            return self._node_cache[cache_key]
        
        if level == self.DEPTH:
            # Leaf level
            return self.get_leaf(index)
        
        # Compute children
        left_child = self._compute_node(level + 1, index * 2)
        right_child = self._compute_node(level + 1, index * 2 + 1)
        
        result = sha256(left_child + right_child)
        self._node_cache[cache_key] = result
        return result
    
    def generate_proof(self, index: int) -> 'MerkleProof':
        """Generate a Merkle proof for a leaf."""
        leaf_value = self.get_leaf(index)
        siblings = []
        
        current_index = index
        for level in range(self.DEPTH - 1, -1, -1):
            # Get sibling index
            if current_index % 2 == 0:
                sibling_index = current_index + 1
            else:
                sibling_index = current_index - 1
            
            sibling_hash = self._compute_node(level + 1, sibling_index)
            siblings.append(sibling_hash)
            
            current_index //= 2
        
        return MerkleProof(
            index=index,
            leaf_value=leaf_value,
            siblings=siblings,
            root=self.get_root()
        )
    
    def get_tree_structure(self) -> Dict:
        """
        Get the full tree structure for visualization.
        
        Returns a dictionary with all nodes organized by level.
        """
        structure = {
            'depth': self.DEPTH,
            'levels': [],
            'leaves': {}
        }
        
        # Build each level
        for level in range(self.DEPTH + 1):
            level_nodes = []
            num_nodes = 2 ** level
            
            for i in range(num_nodes):
                node_hash = self._compute_node(level, i)
                is_empty = (node_hash == self._default_hashes[self.DEPTH - level])
                
                node_info = {
                    'index': i,
                    'hash': node_hash.hex()[:8],
                    'full_hash': node_hash.hex(),
                    'is_empty': is_empty,
                    'level': level
                }
                
                # For leaf level, add more info
                if level == self.DEPTH:
                    node_info['is_leaf'] = True
                    node_info['has_data'] = i in self.leaves
                    if i in self.leaves:
                        structure['leaves'][i] = {
                            'hash': self.leaves[i].hex()[:16],
                            'full_hash': self.leaves[i].hex()
                        }
                
                level_nodes.append(node_info)
            
            structure['levels'].append(level_nodes)
        
        return structure


@dataclass
class MerkleProof:
    """Merkle proof for inclusion/non-inclusion."""
    index: int
    leaf_value: bytes
    siblings: List[bytes]
    root: bytes
    
    def verify(self, expected_root: bytes) -> bool:
        """Verify this proof against an expected root."""
        current = self.leaf_value
        current_index = self.index
        
        for sibling in self.siblings:
            if current_index % 2 == 0:
                current = sha256(current + sibling)
            else:
                current = sha256(sibling + current)
            current_index //= 2
        
        return current == expected_root
    
    def is_empty(self) -> bool:
        """Check if this proves non-inclusion (empty leaf)."""
        return self.leaf_value == SparseMerkleTree.EMPTY_LEAF
    
    def to_dict(self) -> Dict:
        """Serialize proof to dictionary."""
        return {
            'index': self.index,
            'leaf_value': self.leaf_value.hex(),
            'siblings': [s.hex() for s in self.siblings],
            'root': self.root.hex(),
            'is_empty': self.is_empty()
        }
    
    def get_path_for_visualization(self) -> List[Dict]:
        """Get the proof path for visualization."""
        path = []
        current_index = self.index
        
        for level, sibling in enumerate(self.siblings):
            sibling_index = current_index + 1 if current_index % 2 == 0 else current_index - 1
            parent_index = current_index // 2
            
            path.append({
                'level': len(self.siblings) - level,
                'node_index': current_index,
                'sibling_index': sibling_index,
                'sibling_hash': sibling.hex()[:8],
                'parent_index': parent_index,
                'direction': 'left' if current_index % 2 == 0 else 'right'
            })
            
            current_index = parent_index
        
        return path
