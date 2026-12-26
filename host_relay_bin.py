import mmap
import os
import time

# Configuration
MAPPING_NAME = "Local\\IRFAN_HWID"
BIN_FILE = "irfan_hwid.bin"

def main():
    # 1. Check if the bin file exists
    if not os.path.exists(BIN_FILE):
        print(f"Error: {BIN_FILE} not found in current directory.")
        return

    # 2. Read the binary data
    try:
        with open(BIN_FILE, 'rb') as f:
            bin_data = f.read()

        file_size = len(bin_data)
        print(f"Loaded {BIN_FILE} ({file_size} bytes)")

        # Quick check for Magic Number
        if file_size >= 4:
            magic = int.from_bytes(bin_data[0:4], byteorder='little')
            if magic != 0x55465852:
                print(f"Warning: Magic number is 0x{magic:X}, expected 0x55465852")
            else:
                print("Magic Number Verified: 0x55465852")

    except Exception as e:
        print(f"Error reading file: {e}")
        return

    # 3. Create Shared Memory with CORRECT SIZE
    try:
        # Use the actual file size for the mapping so it fits perfectly
        shm = mmap.mmap(-1, file_size, tagname=MAPPING_NAME, access=mmap.ACCESS_WRITE)

        # Write the bin data into the shared memory
        shm.seek(0)
        shm.write(bin_data)

        print(f"Success! {file_size} bytes written to '{MAPPING_NAME}'")
        print("Keep this script running. Inject your DLL now.")

        # Keep the script alive
        while True:
            time.sleep(1)

    except PermissionError:
        print("Error: Access Denied. Try running as Administrator.")
    except Exception as e:
        print(f"Error creating shared memory: {e}")

if __name__ == "__main__":
    main()
