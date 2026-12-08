/* The calls GNU tar 1.35 of Ubuntu 26.04 and Fedora 45 makes to extract a/b/c/f and the symlink a/b/l -> c/f into
 * DIR: each folder after the first is made in its parent, which tar opens with openat2(RESOLVE_BENEATH) from DIR.
 * openat2.py runs it. Freestanding, as Burrow is (make check builds it): openat2-tar DIR */

typedef unsigned long u64;

#define AT_FDCWD -100
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_EXCL 0200
#define O_DIRECTORY 040000
#define O_NOFOLLOW 0100000
#define O_CLOEXEC 02000000
#define O_PATH 010000000
#define RESOLVE_BENEATH 0x08
#define RESOLVE_IN_ROOT 0x10
#define EXDEV 18
#define ENOSYS 38

enum { NR_mkdirat = 34, NR_symlinkat = 36, NR_openat = 56, NR_close = 57, NR_read = 63, NR_write = 64, NR_exit = 93,
       NR_openat2 = 437 };

static long sys(long n, long a, long b, long c, long d) {
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return x0;
}

struct open_how {
    u64 flags, mode, resolve;
};

static long length(const char* s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}

static int failed;

static void say(int good, const char* what) {
    sys(NR_write, 1, (long) (good ? "ok   openat2-tar: " : "FAIL openat2-tar: "), 18, 0);
    sys(NR_write, 1, (long) what, length(what), 0);
    sys(NR_write, 1, (long) "\n", 1, 0);
    failed |= !good;
}

/* tar's openat2() of a parent folder */
static long parent(long dir, const char* path, u64 resolve) {
    struct open_how how = {O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_PATH | O_DIRECTORY, 0, resolve};
    return sys(NR_openat2, dir, (long) path, (long) &how, sizeof(how));
}

static int run(const char* top) {
    long dir = sys(NR_openat, AT_FDCWD, (long) top, O_RDONLY | O_CLOEXEC | O_PATH | O_DIRECTORY, 0);
    say(dir >= 0, "open the folder");
    if (dir < 0) return 1;
    say(sys(NR_mkdirat, dir, (long) "a", 0755, 0) == 0, "mkdirat a");
    long p = parent(dir, "a/", RESOLVE_BENEATH);
    say(p >= 0, "openat2 a/ beneath");
    say(p >= 0 && sys(NR_mkdirat, p, (long) "b", 0755, 0) == 0, "mkdirat b in it");
    if (p >= 0) sys(NR_close, p, 0, 0, 0);
    p = parent(dir, "a/b/", RESOLVE_BENEATH);
    say(p >= 0, "openat2 a/b/ beneath");
    say(p >= 0 && sys(NR_mkdirat, p, (long) "c", 0755, 0) == 0, "mkdirat c in it");
    if (p >= 0) sys(NR_close, p, 0, 0, 0);
    p = parent(dir, "a/b/c/", RESOLVE_BENEATH);
    say(p >= 0, "openat2 a/b/c/ beneath");
    long f = p >= 0 ? sys(NR_openat, p, (long) "f", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644) : -1;
    say(f >= 0 && sys(NR_write, f, (long) "x", 1, 0) == 1, "openat f in it, write");
    if (f >= 0) sys(NR_close, f, 0, 0, 0);
    if (p >= 0) sys(NR_close, p, 0, 0, 0);
    p = parent(dir, "a/b/", RESOLVE_BENEATH);
    say(p >= 0 && sys(NR_symlinkat, (long) "c/f", p, (long) "l", 0) == 0, "symlinkat l -> c/f");
    if (p >= 0) sys(NR_close, p, 0, 0, 0);
    struct open_how how = {O_RDONLY | O_CLOEXEC, 0, RESOLVE_BENEATH};
    f = sys(NR_openat2, dir, (long) "a/b/l", (long) &how, sizeof(how));
    char c = 0;
    say(f >= 0 && sys(NR_read, f, (long) &c, 1, 0) == 1 && c == 'x', "the link read beneath");
    if (f >= 0) sys(NR_close, f, 0, 0, 0);
    say(parent(dir, "../", RESOLVE_BENEATH) == -EXDEV, "../ is EXDEV");
    say(parent(dir, "a/../../", RESOLVE_BENEATH) == -EXDEV, "a/../../ is EXDEV");
    say(parent(dir, "a/", RESOLVE_IN_ROOT) == -ENOSYS, "RESOLVE_IN_ROOT stays ENOSYS");
    sys(NR_close, dir, 0, 0, 0);
    return failed;
}

/* the stack at entry: argc, argv... */
__attribute__((used)) static void start(long* sp) {
    long argc = sp[0];
    char** argv = (char**) (sp + 1);
    sys(NR_exit, argc == 2 ? run(argv[1]) : 2, 0, 0, 0);
}

__attribute__((naked)) void _start(void) { __asm__("mov x0, sp\n\tbl start\n"); }
