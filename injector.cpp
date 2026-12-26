#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <string.h>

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
    if (argc < 3) {
        printf("=== Universal HWID Injector ===\n");
        printf("Usage: injector.exe <TargetProcess.exe> <HookDll.dll>\n");
        printf("Example: injector.exe FenixToolPro.exe C:\\hooks\\hwid_hook.dll\n");
        return 1;
    }

    const char* targetProcess = argv[1];
    const char* dllPath = argv[2];

    printf("[*] Searching for process: %s ...\n", targetProcess);
    DWORD pid = GetProcessIdByName(targetProcess);

    if (!pid) {
        printf("[!] Error: Process '%s' not found. Is it running?\n", targetProcess);
        return 1;
    }
    printf("[+] Found PID: %d\n", pid);

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProcess) {
        printf("[!] Error: Cannot open process. Try running as Administrator.\n");
        return 1;
    }

    // Allocate memory for DLL path
    size_t pathLen = strlen(dllPath) + 1;
    void* remoteMem = VirtualAllocEx(hProcess, NULL, pathLen, MEM_COMMIT, PAGE_READWRITE);

    if (!remoteMem) {
        printf("[!] Error: VirtualAllocEx failed.\n");
        CloseHandle(hProcess);
        return 1;
    }

    // Write DLL path
    if (!WriteProcessMemory(hProcess, remoteMem, dllPath, pathLen, NULL)) {
        printf("[!] Error: WriteProcessMemory failed.\n");
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return 1;
    }

    // Create Remote Thread
    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE loadLibAddr = (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel, "LoadLibraryA");

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, loadLibAddr, remoteMem, 0, NULL);

    if (hThread) {
        printf("[+] Injection successful! Waiting for DLL to initialize...\n");
        WaitForSingleObject(hThread, INFINITE);

        DWORD exitCode = 0;
        GetExitCodeThread(hThread, &exitCode);
        if (exitCode != 0) {
            printf("[+] DLL Loaded Successfully (Return Code: %d)\n", exitCode);
        } else {
            printf("[!] DLL Load Failed or Returned False.\n");
        }

        CloseHandle(hThread);
    } else {
        printf("[!] Error: CreateRemoteThread failed.\n");
    }

    VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProcess);

    printf("[*] Done.\n");
    return 0;
}
