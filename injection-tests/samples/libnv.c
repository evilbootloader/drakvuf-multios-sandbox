/* libnv.c : a shared object with no libc. Loaded, it leaves /tmp/nv/in-<pid>-preload, an empty file. */
static long sys3(long nr, long a, long b, long c)
{
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return ret;
}

__attribute__((constructor)) static void loaded(void)
{
    char path[64] = "/tmp/nv/in-", digits[24];
    long pid = sys3(39 /* getpid */, 0, 0, 0);
    int n = 0, at = 11;
    do {
        digits[n++] = (char)('0' + pid % 10);
        pid /= 10;
    } while (pid);
    while (n)
        path[at++] = digits[--n];
    const char *tail = "-preload";
    while (*tail)
        path[at++] = *tail++;
    path[at] = 0;
    long fd = sys3(2 /* open */, (long)path, 0101 /* O_CREAT|O_WRONLY */, 0644);
    if (fd >= 0)
        sys3(3 /* close */, fd, 0, 0);
}
