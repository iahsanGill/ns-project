"""
VKD Flask Server - Web interface for Verifiable Key Directory
"""

from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS
import io
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.key_authority import KeyAuthority
from core.storage import StorageProvider
from core.transparency_log import TransparencyLog
from core.client import VKDClient

app = Flask(__name__)
CORS(app)

# Initialize VKD components
key_authority = KeyAuthority(tree_depth=4)  # Depth 4 = 16 leaves, easier to visualize
storage = StorageProvider("VKDStorage")
transparency_log = TransparencyLog("VKDTransparencyLog")
client = VKDClient("web_user", key_authority, storage, transparency_log)


@app.route('/')
def index():
    """Main page with visualization."""
    return render_template('index.html')


@app.route('/api/status')
def get_status():
    """Get system status."""
    return jsonify({
        'key_authority': key_authority.get_status(),
        'storage': storage.get_stats(),
        'transparency_log': transparency_log.to_dict(),
        'uploads': client.get_uploads()
    })


@app.route('/api/tree')
def get_tree():
    """Get Merkle tree structure for visualization."""
    return jsonify(key_authority.get_tree_visualization())


@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Upload a file."""
    if 'file' not in request.files:
        # Check for text content
        content = request.form.get('content', '')
        filename = request.form.get('filename', 'untitled.txt')
        
        if not content:
            return jsonify({'error': 'No file or content provided'}), 400
        
        content_bytes = content.encode('utf-8')
        content_type = 'text/plain'
    else:
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        filename = file.filename
        content_bytes = file.read()
        content_type = file.content_type or 'application/octet-stream'
    
    try:
        result = client.upload_file(filename, content_bytes, content_type)
        result['tree'] = key_authority.get_tree_visualization()
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/download/<file_id>')
def download_file(file_id):
    """Download a file."""
    try:
        content, metadata = client.download_file(file_id)
        return send_file(
            io.BytesIO(content),
            mimetype=metadata.get('content_type', 'application/octet-stream'),
            as_attachment=True,
            download_name=metadata.get('filename', 'download')
        )
    except ValueError as e:
        return jsonify({'error': str(e)}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/delete/<file_id>', methods=['POST'])
def delete_file(file_id):
    """Delete a file (cryptographic erasure)."""
    try:
        receipt = client.request_deletion(file_id)
        receipt['tree'] = key_authority.get_tree_visualization()
        return jsonify(receipt)
    except ValueError as e:
        return jsonify({'error': str(e)}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/verify/<file_id>')
def verify_deletion(file_id):
    """Verify file deletion."""
    try:
        # Get the upload record to find the receipt
        upload = client.get_upload(file_id)
        if not upload:
            return jsonify({'error': 'File not found'}), 404
        
        # Create a mock receipt dict from current state
        receipt_dict = {
            'epoch': upload.get('deletion_epoch', key_authority.current_epoch),
            'new_root': key_authority.current_root.hex()
        }
        
        result = client.verify_deletion(file_id, receipt_dict)
        result['tree'] = key_authority.get_tree_visualization()
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/recovery/<file_id>')
def attempt_recovery(file_id):
    """Attempt to recover a deleted file."""
    try:
        result = client.attempt_recovery(file_id)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/epochs')
def get_epochs():
    """Get epoch history."""
    return jsonify({
        'epochs': key_authority.get_epoch_history(),
        'events': key_authority.get_event_log()
    })


@app.route('/api/transparency-log')
def get_transparency_log():
    """Get transparency log."""
    return jsonify(transparency_log.to_dict())


@app.route('/api/proof/<file_id>')
def get_proof(file_id):
    """Get Merkle proof for a file."""
    try:
        proof = key_authority.generate_proof(file_id)
        if proof:
            return jsonify({
                'proof': proof.to_dict(),
                'path': proof.get_path_for_visualization()
            })
        return jsonify({'error': 'Could not generate proof'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    print("=" * 60)
    print("VKD - Verifiable Key Directory Server")
    print("=" * 60)
    print("\nStarting server at http://localhost:5000")
    print("\nCore Philosophy:")
    print('"We don\'t prove the file is gone; we prove the key is gone.')
    print(' And without the key, the file is just noise."')
    print("=" * 60)
    app.run(debug=True, port=5000)
