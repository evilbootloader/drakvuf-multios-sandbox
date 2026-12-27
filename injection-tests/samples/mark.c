/* mark.c -> mark.dll : loaded into a process, it leaves the empty file C:\Users\Public\nv\in-<pid>-<its own file name>.
 * kernel32 only in DllMain. HookProc is for SetWindowsHookEx. Also dropped as InjectedDLL.dll for al-khaser. */
#include <windows.h>

static void leave_marker(HINSTANCE self)
{
    wchar_t module[MAX_PATH], path[MAX_PATH + 64], digits[16];
    DWORD pid = GetCurrentProcessId(), n = GetModuleFileNameW(self, module, MAX_PATH);
    const wchar_t *base = module;
    int d = 0, at;
    for (DWORD i = 0; i < n; i++)
        if (module[i] == L'\\')
            base = module + i + 1;
    lstrcpyW(path, L"C:\\Users\\Public\\nv\\in-");
    at = lstrlenW(path);
    do {
        digits[d++] = (wchar_t)(L'0' + pid % 10);
        pid /= 10;
    } while (pid);
    while (d)
        path[at++] = digits[--d];
    path[at++] = L'-';
    path[at] = 0;
    lstrcatW(path, base);
    CreateDirectoryW(L"C:\\Users\\Public\\nv", NULL);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
}

__declspec(dllexport) LRESULT CALLBACK HookProc(int code, WPARAM w, LPARAM l)
{
    return CallNextHookEx(NULL, code, w, l);
}

BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(self);
        leave_marker(self);
    }
    return TRUE;
}
