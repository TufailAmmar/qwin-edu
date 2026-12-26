#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printf("=== Suspend-Inject-Resume Injector (Parent-Child Mode) ===\n");
        printf("Usage: sir_injector.exe <TargetPath.exe> <HookDll.dll>\n");
        return 1;
    }

    const char* targetPath = argv[1];
    const char* dllPath = argv[2];

    printf("[*] Starting process in SUSPENDED mode: %s\n", targetPath);

    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi;

    // 1. Create Process in Suspended State
    if (!CreateProcessA(NULL, (LPSTR)targetPath, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        printf("[!] Error: Could not start process. Error: %d\n", GetLastError());
        return 1;
    }

    printf("[+] Process Started (PID: %d). Thread Suspended.\n", pi.dwProcessId);
    printf("[*] Injecting DLL: %s\n", dllPath);

    // 2. Allocate Memory for DLL Path
    size_t pathLen = strlen(dllPath) + 1;
    void* remoteMem = VirtualAllocEx(pi.hProcess, NULL, pathLen, MEM_COMMIT, PAGE_READWRITE);

    if (!remoteMem) {
        printf("[!] Error: VirtualAllocEx failed.\n");
        TerminateProcess(pi.hProcess, 0);
        return 1;
    }

    // 3. Write DLL Path
    WriteProcessMemory(pi.hProcess, remoteMem, dllPath, pathLen, NULL);

    // 4. Create Remote Thread to Load Library
    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE loadLibAddr = (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel, "LoadLibraryA");

    HANDLE hThread = CreateRemoteThread(pi.hProcess, NULL, 0, loadLibAddr, remoteMem, 0, NULL);

    if (hThread) {
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
        printf("[+] DLL Injected Successfully.\n");
    } else {
        printf("[!] Error: CreateRemoteThread failed.\n");
    }

    // Cleanup memory
    VirtualFreeEx(pi.hProcess, remoteMem, 0, MEM_RELEASE);

    // 5. RESUME THE PROCESS
    printf("[*] Resuming Process...\n");
    ResumeThread(pi.hThread);

    // We don't close handles yet because we need to wait for the process

    printf("[+] App is running. Injector will stay alive until you close the app.\n");
    printf("[*] Waiting for target process to exit...\n");

    // 6. WAIT FOR CHILD PROCESS TO EXIT
    WaitForSingleObject(pi.hProcess, INFINITE);

    printf("[*] Target process exited. Closing injector.\n");

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    return 0;
}
