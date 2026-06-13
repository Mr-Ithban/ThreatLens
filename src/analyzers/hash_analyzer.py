import math

class HashAnalyzer:
    def __init__(self, file_path):
        self.file_path = file_path

    def calculate_entropy(self):
        """Calculate Shannon entropy of the file to measure randomness/encryption/compression."""
        try:
            with open(self.file_path, "rb") as f:
                data = f.read()
            if not data:
                return 0.0
            
            entropy = 0
            total_len = len(data)
            # Count occurrences of each byte (0-255)
            byte_counts = [0] * 256
            for byte in data:
                byte_counts[byte] += 1
                
            for count in byte_counts:
                if count > 0:
                    p_x = float(count) / total_len
                    entropy += - p_x * math.log(p_x, 2)
            return round(entropy, 4)
        except Exception:
            return 0.0

    def analyze_signatures(self):
        """Identify standard file types from file headers (magic bytes)."""
        try:
            with open(self.file_path, "rb") as f:
                header = f.read(8)
            
            if header.startswith(b"MZ"):
                return "Windows PE Executable (.exe, .dll, .sys)"
            elif header.startswith(b"\x7fELF"):
                return "Linux ELF Executable"
            elif header.startswith(b"\xca\xfe\xba\xbe") or header.startswith(b"\xfe\xed\xfa\xce") or header.startswith(b"\xfe\xed\xfa\xcf") or header.startswith(b"\xcf\xfa\xed\xfe"):
                return "macOS Mach-O Executable"
            elif header.startswith(b"PK\x03\x04"):
                return "ZIP Archive / MS Office Document"
            elif header.startswith(b"\x89PNG\r\n\x1a\n"):
                return "PNG Image"
            elif header.startswith(b"%PDF"):
                return "PDF Document"
            elif header.startswith(b"\xff\xd8\xff"):
                return "JPEG Image"
            elif header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
                return "GIF Image"
            elif header.startswith(b"Rar!\x1a\x07"):
                return "RAR Archive"
            else:
                return "Unknown/Generic Binary Format"
        except Exception:
            return "Error reading signature"
