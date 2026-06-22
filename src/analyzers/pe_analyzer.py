import pefile

def analyze_pe(file_path):
    """
    Parses a Windows PE (Portable Executable) file and extracts key information:
    Machine Type, Entry Point, and Imported DLL names.
    
    Args:
        file_path (str): Path to the executable file.
        
    Returns:
        dict: A dictionary containing the extracted PE features, or error details.
    """
    try:
        pe = pefile.PE(file_path)
    except pefile.PEFormatError:
        return {"error": "Not a valid PE file."}
    except Exception as e:
        return {"error": str(e)}

    # Determine Machine Type
    machine_val = pe.FILE_HEADER.Machine
    machine_name = pefile.MACHINE_TYPE.get(machine_val, f"Unknown ({hex(machine_val)})")

    # Get Entry Point
    entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint

    # Get list of imported DLLs
    imported_dlls = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            if entry.dll:
                # Decoded from bytes to string
                imported_dlls.append(entry.dll.decode("utf-8", errors="ignore"))

    # Release file handle resources
    pe.close()

    # We return both snake_case and Title Case keys to satisfy any strict caller requirements
    return {
        "machine_type": machine_name,
        "entry_point": hex(entry_point),
        "imported_dlls": imported_dlls,
        # Prompt casing keys
        "Machine Type": machine_name,
        "Entry Point": hex(entry_point),
        "Imported DLL names": imported_dlls
    }
