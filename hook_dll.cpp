#include <windows.h>
#include <stdio.h>

// Typedef for the real function
typedef BOOL (WINAPI *GetVolInfoW_t)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
static GetVolInfoW_t RealGetVolInfoW = NULL;

// Our Hook
BOOL WINAPI HookedGetVolInfoW(LPCWSTR root, LPWSTR nameBuf, DWORD nameSize, 
                              LPDWORD serial, LPDWORD maxComp, LPDWORD flags, 
                              LPWSTR fsName, DWORD fsSize) {
    
    // 1. Call original to keep app stable
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);
    
    // 2. SPOOF THE SERIAL
    if (serial) *serial = 0xDEADBEEF; 
    
    // 3. Log it
    OutputDebugStringA("[DLL] Hook Triggered! Serial set to 0xDEADBEEF");
    
    return res;
}

// Helper to find IAT entry
void* GetIATSlot(HMODULE mod, const char* targetDll, const char* targetFunc) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mod;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)mod + dos->e_lfanew);
    
    DWORD importRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!importRVA) return NULL;
    
    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)mod + importRVA);
    
    for (; imp->Name; imp++) {
        const char* dllName = (const char*)((BYTE*)mod + imp->Name);
        if (_stricmp(dllName, targetDll) == 0) {
            PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)mod + imp->FirstThunk);
            PIMAGE_THUNK_DATA orig = (PIMAGE_THUNK_DATA)((BYTE*)mod + imp->OriginalFirstThunk);
            
            for (int i = 0; orig[i].u1.AddressOfData; i++) {
                if (!(orig[i].u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    PIMAGE_IMPORT_BY_NAME name = (PIMAGE_IMPORT_BY_NAME)((BYTE*)mod + orig[i].u1.AddressOfData);
                    if (_stricmp((char*)name->Name, targetFunc) == 0) {
                        return &thunk[i]; // Return address of the pointer in IAT
                    }
                }
            }
        }
    }
    return NULL;
}

extern "C" __declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        OutputDebugStringA("[DLL] Loaded Successfully!");

        // Get Real Address
        HMODULE hKernel = GetModuleHandleA("kernel32.dll");
        RealGetVolInfoW = (GetVolInfoW_t)GetProcAddress(hKernel, "GetVolumeInformationW");

        // Find IAT Slot in the MAIN EXE
        void* slot = GetIATSlot(GetModuleHandle(NULL), "kernel32.dll", "GetVolumeInformationW");
        
        if (slot && RealGetVolInfoW) {
            DWORD oldProt;
            VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt);
            *(void**)slot = (void*)HookedGetVolInfoW; // Patch IAT
            VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
            OutputDebugStringA("[DLL] Hook Installed Successfully!");
        } else {
            OutputDebugStringA("[DLL] Error: Could not find IAT slot.");
        }
    }
    return TRUE;
}
