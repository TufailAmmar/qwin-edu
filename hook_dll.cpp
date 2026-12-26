#include <windows.h>
#include <stdio.h>

// ============================================================
// 1. Define the Struct (Must match your Python/C++ Writer exactly)
// ============================================================
typedef struct _HWID_SHARED_MEM {
    DWORD   Magic;              // Offset 0x00
    DWORD   Version;            // Offset 0x04
    // ... (Skipping other fields for brevity, we only care about Serial for now) ...
    // Based on previous calculation, Volume_Serial is at offset 2056
    unsigned char padding[2048];
    DWORD   Volume_Serial;      // Offset 0x808 (2056)
} HWID_SHARED_MEM, *PHWID_SHARED_MEM;

static HWID_SHARED_MEM g_cachedHwid = { 0 };
static BOOL g_hwidCached = FALSE;
static CRITICAL_SECTION g_hwidCriticalSection;

// ============================================================
// 2. Read Shared Memory Function
// ============================================================
static void ReadHwidSharedMemory()
{
    const WCHAR *targetName = L"Local\\IRFAN_HWID";

    HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, targetName);

    if (!hMap)
    {
        OutputDebugStringW(L"[DLL] Shared Memory not found.");
        g_hwidCached = FALSE;
        return;
    }

    // Map the FULL 32KB (32768 bytes) so we don't miss any data
    PHWID_SHARED_MEM pView = (PHWID_SHARED_MEM)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 32768);

    if (pView && pView->Magic == 0x55465852)
    {
        EnterCriticalSection(&g_hwidCriticalSection);

        // Copy the full 32KB into our local cache
        memcpy(&g_cachedHwid, pView, 32768);

        g_hwidCached = TRUE;
        LeaveCriticalSection(&g_hwidCriticalSection);

        OutputDebugStringW(L"[DLL] 32KB HWID Data Loaded Successfully!");

        // Log the serial we just loaded to verify
        char logBuf[100];
        sprintf(logBuf, "[DLL] Cached Serial: 0x%08X", g_cachedHwid.Volume_Serial);
        OutputDebugStringA(logBuf);
    }
    else
    {
        OutputDebugStringW(L"[DLL] Invalid Magic Number.");
        g_hwidCached = FALSE;
    }

    if (pView)
        UnmapViewOfFile(pView);
    if (hMap)
        CloseHandle(hMap);
}

// ============================================================
// 3. Hooking Logic
// ============================================================
typedef BOOL (WINAPI *GetVolInfoW_t)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
static GetVolInfoW_t RealGetVolInfoW = NULL;

BOOL WINAPI HookedGetVolInfoW(LPCWSTR root, LPWSTR nameBuf, DWORD nameSize,
                              LPDWORD serial, LPDWORD maxComp, LPDWORD flags,
                              LPWSTR fsName, DWORD fsSize) {

    // Call original first
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);

    // SPOOF LOGIC
    if (serial) {
        if (g_hwidCached) {
            *serial = g_cachedHwid.Volume_Serial; // Use value from Shared Memory
        } else {
            *serial = 0xDEADBEEF; // Fallback if no shared memory
        }
    }

    OutputDebugStringA("[DLL] Hook Triggered!");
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
                    if (_stricmp((char*)name->Name, targetFunc) == 0) return &thunk[i];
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

        // Initialize critical section before reading shared memory
        InitializeCriticalSection(&g_hwidCriticalSection);

        // 1. Read Shared Memory FIRST
        ReadHwidSharedMemory();

        // 2. Setup Hook
        HMODULE hKernel = GetModuleHandleA("kernel32.dll");
        RealGetVolInfoW = (GetVolInfoW_t)GetProcAddress(hKernel, "GetVolumeInformationW");
        void* slot = GetIATSlot(GetModuleHandle(NULL), "kernel32.dll", "GetVolumeInformationW");

        if (slot && RealGetVolInfoW) {
            DWORD oldProt;
            VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt);
            *(void**)slot = (void*)HookedGetVolInfoW;
            VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
            OutputDebugStringA("[DLL] Hook Installed!");
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        DeleteCriticalSection(&g_hwidCriticalSection);
    }
    return TRUE;
}
