#include <windows.h>
#include <stdio.h>

// ============================================================
// 1. Global Variables & Structs
// ============================================================

// Define the struct to match your 32KB bin file layout
// We use a raw byte array to ensure we capture everything from the bin
#define SHARED_MEM_SIZE 32768

typedef struct _HWID_SHARED_MEM
{
    DWORD Magic;                        // Offset 0x00
    DWORD Volume_Serial;                // Offset 0x808 (Based on previous calculation)
    BYTE Reserved[SHARED_MEM_SIZE - 8]; // Padding to fill 32KB
} HWID_SHARED_MEM, *PHWID_SHARED_MEM;

static HWID_SHARED_MEM g_cachedHwid = {0};
static BOOL g_hwidCached = FALSE;

// Critical Section for thread safety
static CRITICAL_SECTION g_hwidCriticalSection;

// Function pointer for the real API
typedef BOOL(WINAPI *GetVolInfoW_t)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
static GetVolInfoW_t RealGetVolInfoW = NULL;

// ============================================================
// 2. Read Shared Memory (Verbose Version)
// ============================================================
static void ReadHwidSharedMemory()
{
    OutputDebugStringA("[DEBUG] Starting Shared Memory Read...");

    const WCHAR *targetName = L"Local\\IRFAN_HWID";

    // 1. Try to Open
    HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, targetName);

    if (!hMap)
    {
        DWORD err = GetLastError();
        char buf[100];
        sprintf(buf, "[ERROR] OpenFileMapping failed. Error Code: %d", err);
        OutputDebugStringA(buf);
        g_hwidCached = FALSE;
        return;
    }

    OutputDebugStringA("[DEBUG] Mapping opened. Attempting MapViewOfFile...");

    // 2. Try to Map View (Full 32KB)
    LPVOID pView = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, SHARED_MEM_SIZE);

    if (!pView)
    {
        DWORD err = GetLastError();
        char buf[100];
        sprintf(buf, "[ERROR] MapViewOfFile failed. Error Code: %d", err);
        OutputDebugStringA(buf);
        CloseHandle(hMap);
        return;
    }

    OutputDebugStringA("[DEBUG] Memory Mapped. Checking Magic...");

    // 3. Check Magic
    DWORD magic = *(DWORD *)pView;
    char magicBuf[50];
    sprintf(magicBuf, "[DEBUG] Magic Found: 0x%08X", magic);
    OutputDebugStringA(magicBuf);

    if (magic == 0x55465852)
    {
        OutputDebugStringA("[SUCCESS] Valid Magic! Copying data...");

        EnterCriticalSection(&g_hwidCriticalSection);

        // Copy the full 32KB into our local cache
        memcpy(&g_cachedHwid, pView, SHARED_MEM_SIZE);

        g_hwidCached = TRUE;
        LeaveCriticalSection(&g_hwidCriticalSection);

        // Log the serial we found
        char serialBuf[50];
        sprintf(serialBuf, "[SUCCESS] Cached Serial: 0x%08X", g_cachedHwid.Volume_Serial);
        OutputDebugStringA(serialBuf);
    }
    else
    {
        OutputDebugStringA("[ERROR] Magic Number Mismatch!");
        g_hwidCached = FALSE;
    }

    UnmapViewOfFile(pView);
    CloseHandle(hMap);
}

// ============================================================
// 3. Hooked Function
// ============================================================
BOOL WINAPI HookedGetVolInfoW(LPCWSTR root, LPWSTR nameBuf, DWORD nameSize,
                              LPDWORD serial, LPDWORD maxComp, LPDWORD flags,
                              LPWSTR fsName, DWORD fsSize)
{

    // Call original first to keep the app stable
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);

    // SPOOF LOGIC
    if (serial)
    {
        if (g_hwidCached)
        {
            *serial = g_cachedHwid.Volume_Serial; // Use value from Bin File
        }
        else
        {
            *serial = 0xDEADBEEF; // Fallback if no shared memory
        }
    }

    OutputDebugStringA("[DLL] Hook Triggered!");
    return res;
}

// ============================================================
// 4. IAT Helper
// ============================================================
void *GetIATSlot(HMODULE mod, const char *targetDll, const char *targetFunc)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mod;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE *)mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;

    DWORD importRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!importRVA)
        return NULL;

    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE *)mod + importRVA);
    for (; imp->Name; imp++)
    {
        const char *dllName = (const char *)((BYTE *)mod + imp->Name);
        if (_stricmp(dllName, targetDll) == 0)
        {
            PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE *)mod + imp->FirstThunk);
            PIMAGE_THUNK_DATA orig = (PIMAGE_THUNK_DATA)((BYTE *)mod + imp->OriginalFirstThunk);

            for (int i = 0; orig[i].u1.AddressOfData; i++)
            {
                if (!(orig[i].u1.Ordinal & IMAGE_ORDINAL_FLAG))
                {
                    PIMAGE_IMPORT_BY_NAME name = (PIMAGE_IMPORT_BY_NAME)((BYTE *)mod + orig[i].u1.AddressOfData);
                    if (_stricmp((char *)name->Name, targetFunc) == 0)
                    {
                        return &thunk[i];
                    }
                }
            }
        }
    }
    return NULL;
}

// ============================================================
// 5. DllMain Entry Point
// ============================================================
extern "C" __declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hInst);

        // Initialize Critical Section BEFORE using it
        InitializeCriticalSection(&g_hwidCriticalSection);

        OutputDebugStringA("[DLL] Loaded Successfully!");

        // 1. Read Shared Memory FIRST
        ReadHwidSharedMemory();

        // 2. Setup Hook
        HMODULE hKernel = GetModuleHandleA("kernel32.dll");
        RealGetVolInfoW = (GetVolInfoW_t)GetProcAddress(hKernel, "GetVolumeInformationW");

        // Hook the MAIN EXE's IAT
        void *slot = GetIATSlot(GetModuleHandle(NULL), "kernel32.dll", "GetVolumeInformationW");

        if (slot && RealGetVolInfoW)
        {
            DWORD oldProt;
            if (VirtualProtect(slot, sizeof(void *), PAGE_READWRITE, &oldProt))
            {
                *(void **)slot = (void *)HookedGetVolInfoW;
                VirtualProtect(slot, sizeof(void *), oldProt, &oldProt);
                OutputDebugStringA("[DLL] Hook Installed!");
            }
            else
            {
                OutputDebugStringA("[DLL] Error: VirtualProtect failed");
            }
        }
        else
        {
            OutputDebugStringA("[DLL] Error: Could not find IAT slot or Real API");
        }
    }

    if (reason == DLL_PROCESS_DETACH)
    {
        DeleteCriticalSection(&g_hwidCriticalSection);
    }

    return TRUE;
}
