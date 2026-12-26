#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>

void PrintError(const char* msg) {
    DWORD err = GetLastError();
    printf("[!] ERROR: %s (Code: %d)\n", msg, err);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printf("=== Suspend-Inject-Resume Injector (Debug Mode) ===\n");
        printf("Usage: injector.exe <TargetPath.exe> <HookDll.dll>\n");
        printf("Example: injector.exe C:\\Apps\\test.exe C:\\Hooks\\dll.dll\n");
        system("pause");
        return 1;
    }

    const char* targetPath = argv[1];
    const char* dllPath = argv[2];

    printf("[*] Target: %s\n", targetPath);
    printf("[*] DLL: %s\n", dllPath);

    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi;

    // 1. Create Process in Suspended State
    printf("[*] Starting process in SUSPENDED mode...\n");
    if (!CreateProcessA(NULL, (LPSTR)targetPath, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        PrintError("CreateProcess failed");
        system("pause");
        return 1;
    }
    printf("[+] Process Started (PID: %d). Thread Suspended.\n", pi.dwProcessId);

    // 2. Allocate Memory
    size_t pathLen = strlen(dllPath) + 1;
    void* remoteMem = VirtualAllocEx(pi.hProcess, NULL, pathLen, MEM_COMMIT, PAGE_READWRITE);

    if (!remoteMem) {
        PrintError("VirtualAllocEx failed");
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        system("pause");
        return 1;
    }
    printf("[+] Memory Allocated at: 0x%p\n", remoteMem);

    // 3. Write DLL Path
    if (!WriteProcessMemory(pi.hProcess, remoteMem, dllPath, pathLen, NULL)) {
        PrintError("WriteProcessMemory failed");
        VirtualFreeEx(pi.hProcess, remoteMem, 0, MEM_RELEASE);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        system("pause");
        return 1;
    }
    printf("[+] DLL Path written to remote memory.\n");

    // 4. Get LoadLibrary Address
    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE loadLibAddr = (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel, "LoadLibraryA");

    if (!loadLibAddr) {
        printf("[!] Error: Could not find LoadLibraryA address.\n");
        system("pause");
        return 1;
    }

    // 5. Create Remote Thread
    printf("[*] Creating remote thread to load DLL...\n");
    HANDLE hThread = CreateRemoteThread(pi.hProcess, NULL, 0, loadLibAddr, remoteMem, 0, NULL);

    if (!hThread) {
        PrintError("CreateRemoteThread failed");
        VirtualFreeEx(pi.hProcess, remoteMem, 0, MEM_RELEASE);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        system("pause");
        return 1;
    }

    // Wait for the thread to finish loading the DLL
    WaitForSingleObject(hThread, INFINITE);

    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);

    if (exitCode == 0) {
        printf("[!] FAILED: DLL returned NULL (LoadLibrary failed).\n");
        printf("    Check if the DLL path is correct and accessible by the target.\n");
    } else {
        printf("[+] SUCCESS: DLL Loaded (Handle: 0x%p)\n", (void*)exitCode);
    }

    // Cleanup
    VirtualFreeEx(pi.hProcess, remoteMem, 0, MEM_RELEASE);

    // 6. RESUME
    printf("[*] Resuming process...\n");
    ResumeThread(pi.hThread);

    printf("[+] Process resumed. Injector will wait for target to exit.\n");

    // Wait for target to exit
    WaitForSingleObject(pi.hProcess, INFINITE);

    printf("[*] Target exited. Closing injector.\n");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    return 0;
}
