import os
import hashlib

def get_file_details(file_path):
    """Retrieves basic file information including size, extension, and hashes."""
    if not os.path.exists(file_path):
        return {"error": f"File '{file_path}' does not exist."}
    
    file_size = os.path.getsize(file_path)
    _, ext = os.path.splitext(file_path)
    
    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()
    
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                md5_hash.update(byte_block)
                sha256_hash.update(byte_block)
        
        return {
            "name": os.path.basename(file_path),
            "path": os.path.abspath(file_path),
            "size": file_size,
            "extension": ext,
            "md5": md5_hash.hexdigest(),
            "sha256": sha256_hash.hexdigest()
        }
    except Exception as e:
        return {"error": str(e)}
