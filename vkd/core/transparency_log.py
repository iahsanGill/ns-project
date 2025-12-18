"""
Transparency Log - Trust Anchor for Published Roots
"""

import time
from typing import Dict, List, Optional


class TransparencyLog:
    """
    Transparency Log for publishing Merkle roots.
    
    In production, this would be:
    - A blockchain (Ethereum smart contract)
    - Certificate Transparency style log (Trillian)
    - Public witness (social media post)
    
    The key property: APPEND-ONLY and publicly verifiable.
    """
    
    def __init__(self, name: str = "TransparencyLog"):
        self.name = name
        self._log: List[Dict] = []
    
    def publish(self, epoch: int, root: bytes, signature: bytes, 
                event: str = "") -> int:
        """
        Publish a new root to the transparency log.
        
        Returns:
            Log sequence number
        """
        entry = {
            'sequence': len(self._log),
            'epoch': epoch,
            'root': root.hex(),
            'signature': signature.hex(),
            'timestamp': time.time(),
            'event': event
        }
        self._log.append(entry)
        return entry['sequence']
    
    def get_root_at_epoch(self, epoch: int) -> Optional[str]:
        """Get the published root at a specific epoch."""
        for entry in self._log:
            if entry['epoch'] == epoch:
                return entry['root']
        return None
    
    def verify_root(self, epoch: int, root: bytes) -> bool:
        """Verify a root matches what was published."""
        published = self.get_root_at_epoch(epoch)
        return published == root.hex()
    
    def get_all_entries(self) -> List[Dict]:
        """Get all log entries."""
        return self._log.copy()
    
    def get_latest(self, n: int = 10) -> List[Dict]:
        """Get the latest n entries."""
        return self._log[-n:]
    
    def to_dict(self) -> Dict:
        """Export log for visualization."""
        return {
            'name': self.name,
            'total_entries': len(self._log),
            'entries': self._log
        }
