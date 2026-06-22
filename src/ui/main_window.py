import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk
from src.utils.file_info import get_file_details
from src.analyzers.hash_analyzer import HashAnalyzer
from src.analyzers.string_extractor import extract_strings

class MainWindow:
    def __init__(self, root):
        self.root = root
        self.root.title("Antigravity Reverse Engineering Toolkit")
        self.root.geometry("800x600")
        self.root.configure(bg="#121212")
        
        # Apply style
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.style.configure(".", background="#121212", foreground="#E0E0E0")
        self.style.configure("TLabel", background="#121212", foreground="#E0E0E0", font=("Consolas", 10))
        self.style.configure("TButton", background="#1F1F1F", foreground="#00FFB0", borderwidth=1, focuscolor="none", font=("Consolas", 10, "bold"))
        self.style.map("TButton", background=[("active", "#333333")], foreground=[("active", "#00FFB0")])
        
        # Header
        self.header_label = tk.Label(
            self.root, 
            text="REVERSE ENGINEERING ANALYZER", 
            bg="#121212", 
            fg="#00FFB0", 
            font=("Consolas", 18, "bold"),
            pady=20
        )
        self.header_label.pack(fill="x")
        
        # File selector frame
        file_frame = tk.Frame(self.root, bg="#121212", padx=20, pady=10)
        file_frame.pack(fill="x")
        
        self.path_entry = tk.Entry(file_frame, bg="#1E1E1E", fg="#FFFFFF", insertbackground="white", font=("Consolas", 10), bd=1, relief="solid")
        self.path_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        
        self.browse_btn = ttk.Button(file_frame, text="BROWSE", command=self.browse_file)
        self.browse_btn.pack(side="right")
        
        # Info Box Frame
        info_frame = tk.LabelFrame(
            self.root, 
            text=" FILE METADATA & ANALYSIS ", 
            bg="#121212", 
            fg="#00FFB0", 
            font=("Consolas", 11, "bold"),
            padx=15, 
            pady=15,
            bd=1,
            relief="solid"
        )
        info_frame.pack(fill="both", expand=True, padx=20, pady=10)
        
        # Textbox to display detailed metadata
        self.result_text = tk.Text(
            info_frame, 
            bg="#1E1E1E", 
            fg="#00FFB0", 
            insertbackground="white", 
            font=("Consolas", 10), 
            bd=0, 
            padx=10, 
            pady=10,
            state="disabled"
        )
        self.result_text.pack(fill="both", expand=True)
        
        # Analyze Button
        self.analyze_btn = ttk.Button(self.root, text="RUN ANALYSIS", command=self.run_analysis)
        self.analyze_btn.pack(pady=20)
        
    def browse_file(self):
        file_path = filedialog.askopenfilename(title="Select File for Analysis")
        if file_path:
            self.path_entry.delete(0, tk.END)
            self.path_entry.insert(0, file_path)
            
    def run_analysis(self):
        file_path = self.path_entry.get().strip()
        if not file_path:
            messagebox.showerror("Error", "Please select a file first.")
            return
            
        self.result_text.configure(state="normal")
        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, f"Analyzing: {file_path}...\n\n")
        
        # Retrieve basic info
        info = get_file_details(file_path)
        if "error" in info:
            self.result_text.insert(tk.END, f"[!] Error: {info['error']}\n")
            self.result_text.configure(state="disabled")
            return
            
        # Run detailed analysis
        analyzer = HashAnalyzer(file_path)
        entropy = analyzer.calculate_entropy()
        sig_type = analyzer.analyze_signatures()
        
        # Format results beautifully
        res = []
        res.append(f"{'File Name:':<15} {info['name']}")
        res.append(f"{'File Path:':<15} {info['path']}")
        res.append(f"{'File Size:':<15} {info['size']:,} bytes")
        res.append(f"{'Extension:':<15} {info['extension']}")
        res.append(f"{'Format/Sig:':<15} {sig_type}")
        res.append(f"{'Entropy:':<15} {entropy} bits/byte")
        
        # Simple analysis advice based on entropy
        entropy_status = "Low randomness (likely plaintext or code)"
        if entropy > 7.2:
            entropy_status = "High randomness (potentially encrypted, packed, or compressed binary)"
        elif entropy > 6.0:
            entropy_status = "Moderate randomness (standard compiled binary)"
        res.append(f"{'Entropy Info:':<15} {entropy_status}")
        
        res.append("-" * 70)
        res.append(f"{'MD5:':<15} {info['md5']}")
        res.append(f"{'SHA-256:':<15} {info['sha256']}")
        
        # Extract and display strings
        res.append("-" * 70)
        extracted = extract_strings(file_path)
        res.append(f"Extracted Strings (First 20 out of {len(extracted)}):")
        for s in extracted[:20]:
            res.append(f"  {s}")
        
        self.result_text.insert(tk.END, "\n".join(res))
        self.result_text.configure(state="disabled")

def main():
    root = tk.Tk()
    app = MainWindow(root)
    root.mainloop()

if __name__ == "__main__":
    main()
