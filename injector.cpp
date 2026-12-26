#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>

DWORD GetProcessIdByName(const char* procName) {
    PROCESSENTRY32 entry;
    entry.dwSize = sizeof(PROCESSENTRY32);
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    
    if (Process32First(snapshot, &entry)) {
        do {
            if (_stricmp(entry.szExeFile, procName) == 0) {
                CloseHandle(snapshot);
                return entry.th32ProcessID;
            }
        } while (Process32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return 0;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: injector.exe <dll_path>\n");
        return 1;
    }

    // 1. Find Target Process
    DWORD pid = GetProcessIdByName("test_app.exe");
    if (!pid) {
        printf("Error: test_app.exe not found. Run it first!\n");
        return 1;
    }
    printf("Found test_app.exe with PID: %d\n", pid);

    // 2. Open Process
    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProcess) {
        printf("Error: Cannot open process. Run as Admin?\n");
        return 1;
    }

    // 3. Allocate Memory for DLL Path
    const char* dllPath = argv[1];
    size_t pathLen = strlen(dllPath) + 1;
    void* remoteMem = VirtualAllocEx(hProcess, NULL, pathLen, MEM_COMMIT, PAGE_READWRITE);
    
    if (!remoteMem) {
        printf("Error: VirtualAllocEx failed.\n");
        CloseHandle(hProcess);
        return 1;
    }

    // 4. Write DLL Path to Remote Process
    WriteProcessMemory(hProcess, remoteMem, dllPath, pathLen, NULL);

    // 5. Create Remote Thread to LoadLibrary
    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE loadLibAddr = (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel, "LoadLibraryA");
    
    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, loadLibAddr, remoteMem, 0, NULL);
    
    if (hThread) {
        printf("Injection successful! Waiting for thread to finish...\n");
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
        printf("Done. Check DebugView for logs.\n");
    } else {
        printf("Error: CreateRemoteThread failed.\n");
    }

    // Cleanup
    VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProcess);
    return 0;
}
