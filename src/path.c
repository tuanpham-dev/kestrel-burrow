/*
 * Guest paths to host paths and back.
 *
 * A guest path is resolved as the kernel would resolve it if the rootfs were
 * "/": one component at a time, symlink contents read as guest paths, ".."
 * stopping at the root. A binding maps a guest directory (or file) to a host
 * one; once the path enters a binding with no other binding below it, the
 * kernel resolves the rest on the host side (/proc's magic links need that).
 * Most paths have no symlink at all: one openat2(RESOLVE_NO_SYMLINKS) proves
 * it, and the walk is skipped.
 */

#include "burrow.h"

/* The binding holding the resolved guest path @p (@n bytes), if any. */
static const struct bind* binding_of(const char* p, long n) {
    const struct bind* best = 0;
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        long g = b->guest_length;
        if (g <= n && memcmp(p, b->guest, g) == 0 && (p[g] == 0 || p[g] == '/') &&
            (best == 0 || g > best->guest_length))
            best = b;
    }
    return best;
}

/* Whether a binding lies strictly below the guest directory @p (@n bytes). */
static int binds_below(const char* p, long n) {
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        if (b->guest_length > n && memcmp(b->guest, p, n) == 0 && b->guest[n] == '/') return 1;
    }
    return 0;
}

/* Joins @a (@an bytes) and the string @b into @to. */
static long join(char* to, const char* a, long an, const char* b) {
    long bn = length_of(b);
    if (an + bn >= PATH_MAX) return -ENAMETOOLONG;
    memmove(to, a, an);
    memmove(to + an, b, bn + 1);
    return an + bn;
}

/* The host path of the resolved guest path @p (@n bytes), as the kernel would
 * find it without symlinks. */
static long host_of(const char* p, long n, char* host) {
    const struct bind* b = binding_of(p, n);
    if (b != 0) return join(host, b->host, b->host_length, p + b->guest_length);
    return join(host, cfg.root, cfg.root_length, n == 1 ? "" : p);
}

/* Whether the host path @s starts with the directory @prefix (@n bytes). */
static int under(const char* s, const char* prefix, long n) {
    return n > 0 && memcmp(s, prefix, n) == 0 && (s[n] == 0 || s[n] == '/');
}

/* The guest path of @host: its directory there in @guest, the rest of it in
 * @rest, null when the guest cannot see it. */
/* @p (@n bytes) under the app data directory's other name (see set_root_alias()) in @out;
 * the length, or -1 when @p is under neither name or does not fit. */
long other_name(const char* p, long n, char* out, long size) {
    static const char* const pairs[][2] = {{"/data/user/0/", "/data/data/"}, {"/data/data/", "/data/user/0/"}};
    for (unsigned i = 0; i < 2; i++) {
        long from = length_of(pairs[i][0]), to = length_of(pairs[i][1]);
        if (n < from || memcmp(p, pairs[i][0], from) != 0) continue;
        if (to + n - from >= size) return -1;
        memcpy(out, pairs[i][1], to);
        memcpy(out + to, p + from, n - from);
        out[to + n - from] = 0;
        return to + n - from;
    }
    return -1;
}

static const char* guest_part(const char* host, const char** guest) {
    const char* rest = 0;
    long best = 0;
    *guest = "";
    if (under(host, cfg.root, cfg.root_length)) best = cfg.root_length, rest = host + best;
    if (cfg.root_alias_length > best && under(host, cfg.root_alias, cfg.root_alias_length))
        best = cfg.root_alias_length, rest = host + best;
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        long n = b->host_length;
        if (n > best && under(host, b->host, n)) {
            best = n, rest = host + n, *guest = b->guest;
        } else {
            /* The binding's directory named by the data directory's other path: Android shows
             * the app's data both as /data/user/0/<package> and /data/data/<package>, and the
             * kernel may give either (getcwd() inside the session gave the other one for a
             * binding beside the rootfs, so relative paths there resolved outside it). */
            char alias[PATH_MAX];
            long a = other_name(b->host, n, alias, sizeof(alias));
            if (a > best && under(host, alias, a)) best = a, rest = host + a, *guest = b->guest;
        }
    }
    return rest;
}

/* Whether @host is @dir (@n bytes) or below it, or the same under the data directory's other name. */
static int under_either(const char* host, const char* dir, long n) {
    char alias[PATH_MAX];
    if (under(host, dir, n)) return 1;
    long a = other_name(dir, n, alias, sizeof(alias));
    return a > 0 && under(host, alias, a);
}

/* The launch's read-only folders (cfg.ro_hosts, under both names of the app's data directory, as
 * fd_path() may give either) stay, whatever the guest does to its bindings; the bindings a guest's
 * mount() made from them are read-only too. */
static int under_read_only(const char* host) {
    for (int i = 0; i < cfg.ro_count; i++)
        if (under(host, cfg.ro_hosts[i], length_of(cfg.ro_hosts[i]))) return 1;
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        if (b->readonly && under_either(host, b->host, b->host_length)) return 1;
    }
    return 0;
}

/* Whether @host is in a read-only binding. A /proc path through a descriptor, the working
 * directory or the root (/proc/self/fd/N, .../cwd, .../root, with a rest or not) is judged by
 * the file it leads to. */
int read_only_host(const char* host) {
    if (under_read_only(host)) return 1;
    if (!starts_with(host, "/proc/")) return 0;
    const char* p = host + 6;
    while (*p && *p != '/') p++; /* the pid or "self" */
    if (*p != '/') return 0;
    p++;
    const char* end = p;
    if (starts_with(p, "fd/")) {
        end = p + 3;
        while (*end && *end != '/') end++;
    } else if (starts_with(p, "cwd") && (p[3] == 0 || p[3] == '/')) {
        end = p + 3;
    } else if (starts_with(p, "root") && (p[4] == 0 || p[4] == '/')) {
        end = p + 4;
    } else {
        return 0;
    }
    long prefix = end - host, rest = length_of(end);
    if (prefix >= PATH_MAX) return 0;
    char link[PATH_MAX], target[PATH_MAX];
    memcpy(link, host, prefix);
    link[prefix] = 0;
    long n = sys(NR_readlinkat, AT_FDCWD, link, target, sizeof(target) - 1);
    if (n <= 0 || target[0] != '/' || n + rest >= PATH_MAX) return 0;
    memcpy(target + n, end, rest + 1);
    return under_read_only(target);
}

/* Whether descriptor @fd is a file in a read-only binding (the host path of its file). */
int read_only_fd(long fd) {
    char host[PATH_MAX];
    return fd_path(fd, host, PATH_MAX) > 0 && host[0] == '/' && under_read_only(host);
}

long ro_guard(const char* host) { return read_only_host(host) ? -EROFS : 0; }

int guest_sees(const char* host) {
    const char* guest;
    return guest_part(host, &guest) != 0;
}

long host_to_guest(const char* host, char* out, long size) {
    const char* guest;
    const char* rest = guest_part(host, &guest);
    if (rest == 0) return copy(out, size, host);
    long g = length_of(guest), r = length_of(rest);
    if (g == 0 && r == 0) return copy(out, size, "/");
    if (g + r >= size) return -ENAMETOOLONG;
    memmove(out, guest, g); /* guest is never out */
    memmove(out + g, rest, r + 1);
    return g + r;
}

/* Symlink content naming a host path in the rootfs (link2symlink's links)
 * becomes the guest path, in place. */
static long unhost(char* t, long n) {
    const char* roots[] = {cfg.root, cfg.root_alias};
    long lengths[] = {cfg.root_length, cfg.root_alias_length};
    for (int i = 0; i < 2; i++) {
        long l = lengths[i];
        if (l > 0 && n >= l && memcmp(t, roots[i], l) == 0 && (n == l || t[l] == '/')) {
            if (n == l) {
                t[0] = '/';
                t[1] = 0;
                return 1;
            }
            memmove(t, t + l, n - l + 1);
            return n - l;
        }
    }
    return n;
}

/* Drops the empty and "." components of the absolute path @p, in place:
 * they mean the same whatever the symlinks. A "." at the end leaves a slash,
 * which keeps its meaning (a directory). */
static int only_slashes(const char* s) {
    while (*s == '/') s++;
    return *s == 0;
}

static void tidy(char* p) {
    long to = 1;
    for (long at = 1; p[at];) {
        if (p[at] == '/') {
            at++;
            continue;
        }
        int dot = p[at] == '.' && (p[at + 1] == '/' || p[at + 1] == 0);
        if (!dot) {
            if (to > 1) p[to++] = '/';
            while (p[at] && p[at] != '/') p[to++] = p[at++];
        } else {
            at++;
        }
        if (only_slashes(p + at) && (p[at] == '/' || dot) && to > 1) p[to++] = '/';
        if (only_slashes(p + at)) break;
    }
    p[to] = 0;
}

/* -- Working directory cache (Kestrel) ----------------------------------------------------
 * A relative path cost a getcwd() and its translation to a guest path on every call. Each thread's
 * guest working directory is kept (a slot per thread id: threads made without CLONE_FS, and vfork()
 * children, which share the memory, have working directories of their own), valid while nothing
 * that can move it has happened: chdir() and fchdir() (both trapped) and chroot() forget every slot,
 * a bump of the path cache's counter (a rename, rmdir, mount...) makes them stale, and a process
 * sharing its working directory with another one without sharing the memory (clone(CLONE_FS)
 * without CLONE_VM) or a thread that unshared it never uses the cache. Without -g there is none. */
#define CWD_SLOTS 16
struct cwdslot {
    uint64_t seq; /* odd: being written */
    uint64_t epoch, gen;
    long tid, length;
    char guest[PATH_MAX];
};
static struct cwdslot cwdcache[CWD_SLOTS];
static uint64_t cwd_epoch;
static int cwd_off;

void cwd_forget(void) { __atomic_add_fetch(&cwd_epoch, 1, __ATOMIC_ACQ_REL); }
void cwd_disable(void) {
    __atomic_store_n(&cwd_off, 1, __ATOMIC_RELAXED);
    cwd_forget();
}

static uint64_t gen_now(void);
static uint64_t* gen_counter(void);

/* The guest working directory into @out (PATH_MAX), its length; -1 if not known. */
static long cwd_get(long tid, char* out) {
    if (__atomic_load_n(&cwd_off, __ATOMIC_RELAXED) || !gen_counter()) return -1;
    struct cwdslot* c = &cwdcache[(unsigned long) tid % CWD_SLOTS];
    uint64_t q = __atomic_load_n(&c->seq, __ATOMIC_ACQUIRE);
    if ((q & 1) || __atomic_load_n(&c->tid, __ATOMIC_RELAXED) != tid ||
        __atomic_load_n(&c->epoch, __ATOMIC_RELAXED) != __atomic_load_n(&cwd_epoch, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&c->gen, __ATOMIC_RELAXED) != gen_now())
        return -1;
    long n = __atomic_load_n(&c->length, __ATOMIC_RELAXED);
    if (n <= 0 || n >= PATH_MAX) return -1;
    memcpy(out, c->guest, (size_t) n + 1);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&c->seq, __ATOMIC_RELAXED) != q) return -1;
    out[n] = 0;
    return n;
}

/* @epoch and @gen: read before the getcwd() that gave @guest. */
static void cwd_put(long tid, uint64_t epoch, uint64_t gen, const char* guest, long n) {
    if (__atomic_load_n(&cwd_off, __ATOMIC_RELAXED) || !gen_counter() || n <= 0 || n >= PATH_MAX) return;
    struct cwdslot* c = &cwdcache[(unsigned long) tid % CWD_SLOTS];
    uint64_t q = __atomic_load_n(&c->seq, __ATOMIC_RELAXED);
    if ((q & 1) || !__atomic_compare_exchange_n(&c->seq, &q, q + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    __atomic_store_n(&c->tid, tid, __ATOMIC_RELAXED);
    __atomic_store_n(&c->epoch, epoch, __ATOMIC_RELAXED);
    __atomic_store_n(&c->gen, gen, __ATOMIC_RELAXED);
    __atomic_store_n(&c->length, n, __ATOMIC_RELAXED);
    memcpy(c->guest, guest, (size_t) n + 1);
    __atomic_store_n(&c->seq, q + 2, __ATOMIC_RELEASE);
}

/* -- Directory descriptor cache (Kestrel) ---------------------------------------------------
 * A path relative to a directory descriptor (openat(dirfd, ...), fstatat(dirfd, ...): fts, find, rm -r, git)
 * cost a readlink() of /proc/self/fd/N for the directory's path, a procfs lookup. Each process keeps the
 * host path of the directories it has looked up, keyed by descriptor, device and inode (checked with one
 * fstat() of the descriptor, so a descriptor closed and reused for another directory never matches) and
 * the path cache's counter (a rename or rmdir in the guest makes them stale). Changes made outside the
 * guest are not seen, as for the path cache. Without -g there is none. */
#define FDDIR_SLOTS 64
#define FDDIR_TEXT 480
struct fddirslot {
    uint64_t seq; /* odd: being written */
    uint64_t dev, ino, gen;
    long fd, length;
    char host[FDDIR_TEXT];
};
static struct fddirslot fddircache[FDDIR_SLOTS];

/* fd_path() of the descriptor @fd, PATH_MAX bytes. */
static long dirfd_path(long fd, char* host) {
    struct kstat st;
    if (!gen_counter() || sys(NR_fstat, fd, &st, 0, 0) < 0 || (st.mode & S_IFMT) != S_IFDIR) return fd_path(fd, host, PATH_MAX);
    struct fddirslot* c = &fddircache[(unsigned long) fd % FDDIR_SLOTS];
    uint64_t gen = gen_now(), q = __atomic_load_n(&c->seq, __ATOMIC_ACQUIRE);
    if (!(q & 1) && __atomic_load_n(&c->fd, __ATOMIC_RELAXED) == fd && __atomic_load_n(&c->dev, __ATOMIC_RELAXED) == st.dev &&
        __atomic_load_n(&c->ino, __ATOMIC_RELAXED) == st.ino && __atomic_load_n(&c->gen, __ATOMIC_RELAXED) == gen) {
        long n = __atomic_load_n(&c->length, __ATOMIC_RELAXED);
        if (n > 0 && n < FDDIR_TEXT) {
            memcpy(host, c->host, (size_t) n);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&c->seq, __ATOMIC_RELAXED) == q) {
                host[n] = 0;
                return n;
            }
        }
    }
    long n = fd_path(fd, host, PATH_MAX);
    if (n <= 0 || n >= FDDIR_TEXT || host[0] != '/') return n;
    q = __atomic_load_n(&c->seq, __ATOMIC_RELAXED);
    if ((q & 1) || !__atomic_compare_exchange_n(&c->seq, &q, q + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return n;
    __atomic_store_n(&c->fd, fd, __ATOMIC_RELAXED);
    __atomic_store_n(&c->dev, st.dev, __ATOMIC_RELAXED);
    __atomic_store_n(&c->ino, st.ino, __ATOMIC_RELAXED);
    __atomic_store_n(&c->gen, gen, __ATOMIC_RELAXED);
    __atomic_store_n(&c->length, n, __ATOMIC_RELAXED);
    memcpy(c->host, host, (size_t) n);
    __atomic_store_n(&c->seq, q + 2, __ATOMIC_RELEASE);
    return n;
}

/* guest_absolute(); with @outside, a path relative to a directory the guest
 * cannot see (opened before a chroot(): Chromium's sandbox keeps /proc so)
 * becomes its host path in @out, which the kernel resolves as from that
 * directory, and *@outside is 1. */
static long absolute(long dirfd, const char* path, char* out, int* outside) {
    if (outside) *outside = 0;
    if (path[0] == '/') {
        long r = copy(out, PATH_MAX, path);
        if (r >= 0) tidy(out);
        return r < 0 ? r : 0;
    }
    char host[PATH_MAX];
    long r;
    if (dirfd == AT_FDCWD) {
        int cached = !__atomic_load_n(&cwd_off, __ATOMIC_RELAXED) && gen_counter();
        long tid = cached ? current_tid() : 0;
        long n = cached ? cwd_get(tid, out) : -1;
        if (n > 0) {
            if (n > 1) out[n++] = '/';
            r = join(out, out, n, path);
            if (r >= 0) tidy(out);
            return r < 0 ? r : 0;
        }
        uint64_t epoch = __atomic_load_n(&cwd_epoch, __ATOMIC_ACQUIRE), gen = gen_now();
        r = sys(NR_getcwd, host, PATH_MAX, 0, 0);
        if (r < 0) return r;
        n = host_to_guest(host, out, PATH_MAX);
        if (n < 0) return n;
        if (cached) cwd_put(tid, epoch, gen, out, n);
        if (n > 1) out[n++] = '/';
        r = join(out, out, n, path);
        if (r >= 0) tidy(out);
        return r < 0 ? r : 0;
    } else {
        if ((int) dirfd < 0) return -EBADF;
        r = dirfd_path((int) dirfd, host);
        if (r < 0) return -EBADF;
        if (host[0] != '/') return -ENOTDIR; /* a pipe, a socket... */
    }
    const char* guest;
    if (outside && dirfd != AT_FDCWD && guest_part(host, &guest) == 0) {
        long n = length_of(host);
        if (n > 1) host[n++] = '/';
        *outside = 1;
        return join(out, host, n, path) < 0 ? -ENAMETOOLONG : 0;
    }
    long n = host_to_guest(host, out, PATH_MAX);
    if (n < 0) return n;
    if (n > 1) out[n++] = '/';
    r = join(out, out, n, path);
    if (r >= 0) tidy(out);
    return r < 0 ? r : 0;
}

long guest_absolute(long dirfd, const char* path, char* out) { return absolute(dirfd, path, out, 0); }

/* Whether the absolute guest path @p has no empty, "." or ".." component (a
 * trailing slash apart): the kernel resolves it as we would, symlinks apart. */
static int plain(const char* p) {
    if (p[0] != '/') return 0;
    for (long i = 1; p[i];) {
        long start = i;
        while (p[i] != 0 && p[i] != '/') i++;
        long n = i - start;
        if (n == 0 || (n == 1 && p[start] == '.') || (n == 2 && p[start] == '.' && p[start + 1] == '.')) return 0;
        if (p[i] == '/') i++;
    }
    return 1;
}

/* Android 14 and 15 (some devices at least) trap openat2 in apps: the SIGSYS
 * handler makes it ENOSYS, and every path then takes the walk. */
static int no_openat2;

/* openat2() of @host, -ELOOP (walk it) where the kernel or Android lacks it. */
static long open_how_host(const char* host, struct open_how* how) {
    if (no_openat2) return -ELOOP;
    long r = sys(NR_openat2, AT_FDCWD, host, how, sizeof(*how));
    if (r != -ENOSYS) return r;
    no_openat2 = 1;
    return -ELOOP;
}

/* Whether the host path @host exists without any symlink (the last component
 * is not followed unless @follow). */
static long no_symlinks(const char* host, int follow, long extra) {
    struct open_how how = {O_PATH | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW) | extra, 0, RESOLVE_NO_SYMLINKS};
    long fd = open_how_host(host, &how);
    if (fd >= 0) sys(NR_close, fd, 0, 0, 0);
    return fd < 0 ? fd : 0;
}

/* to_host() of the absolute guest path @guest when the kernel resolves it
 * as we would: a plain path, no binding left to the kernel, no symlink.
 * -ELOOP if not. */
static long probe(const char* guest, int follow, char* host, char* resolved) {
    long n = length_of(guest);
    const struct bind* b = plain(guest) ? binding_of(guest, n) : 0;
    if (!plain(guest) || (b != 0 && !b->walked)) return -ELOOP;
    long h = host_of(guest, n, host);
    if (h < 0) return h;
    long r = no_symlinks(host, follow, 0);
    if (r == -ENOENT) {
        /* Missing: fine if its directory has no symlink (a file to create). */
        long slash = h - 1; /* past a trailing slash */
        while (host[slash] != '/' || slash == h - 1) slash--;
        if (slash <= cfg.root_length) {
            r = 0;
        } else {
            char kept = host[slash];
            host[slash] = 0;
            r = no_symlinks(host, 1, O_DIRECTORY);
            host[slash] = kept;
        }
    }
    /* ENOENT, ENOTDIR: met before any symlink, so the walk would too. */
    if (r == 0) memcpy(resolved, guest, n + 1);
    return r == 0 || r == -ENOENT || r == -ENOTDIR || r == -EACCES ? r : -ELOOP;
}

/* to_host() of the plain guest path @guest outside the bindings, its symlinks
 * followed by the kernel as from the guest's root (RESOLVE_IN_ROOT): soname
 * links, /lib -> usr/lib, icon themes. -ELOOP for the walk: a missing file
 * (maybe one to create, or behind a binding), a result in a binding, a link
 * written as a host path. shortcut: a link inside the rootfs directory that a
 * binding hides (an image's own /dev/stdin) is followed; the walk would take
 * the binding's. */
static long in_root(const char* guest, int follow, char* host, char* resolved) {
    long n = length_of(guest);
    if (no_openat2 || n < 2 || guest[n - 1] == '/' || binding_of(guest, n) != 0) return -ELOOP;
    long root = sys(NR_openat, AT_FDCWD, cfg.root, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    if (root < 0) return -ELOOP;
    struct open_how how = {O_PATH | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW), 0, RESOLVE_IN_ROOT};
    long fd = sys(NR_openat2, root, guest, &how, sizeof(how));
    sys(NR_close, root, 0, 0, 0);
    if (fd < 0) return -ELOOP;
    long h = fd_path(fd, host, PATH_MAX);
    sys(NR_close, fd, 0, 0, 0);
    const char* g = host + cfg.root_length;
    if (h <= cfg.root_length || memcmp(host, cfg.root, cfg.root_length) != 0 || *g != '/' ||
        binding_of(g, h - cfg.root_length) != 0)
        return -ELOOP;
    memcpy(resolved, g, h - cfg.root_length + 1);
    return 0;
}

/* Whether @rest has a ".." component: it may leave a binding (/sdcard/..)
 * or reach another (/dev/pts/../shm), which the host would not know. */
static int has_parent(const char* rest) {
    for (long i = 0; rest[i]; i++)
        if (rest[i] == '.' && rest[i + 1] == '.' && (i == 0 || rest[i - 1] == '/') && (rest[i + 2] == 0 || rest[i + 2] == '/'))
            return 1;
    return 0;
}

/* -- Directory cache (Kestrel) ------------------------------------------------------------
 * The walk checks every component with lstat(). Each process remembers the resolved guest
 * directories it has already seen to be real directories (no symlink, no binding), and skips
 * their lstat() while a counter shared by all guest processes is unchanged. Anything that can
 * turn a directory into something else bumps the counter: renaming a directory or symlink,
 * removing a directory, mount, umount, chroot. Changes made from outside the guest (another app,
 * Android's Files) are not seen; they are rare for directories. */
#define DIRCACHE_SLOTS 4096
struct dirslot { uint64_t key, meta, check; }; /* meta: generation << 16 | length */
static struct dirslot dircache[DIRCACHE_SLOTS];
#define LINKCACHE_SLOTS 1024
#define LINKCACHE_TEXT 112
struct linkslot {
    uint64_t seq; /* odd: being written */
    uint64_t key, meta; /* meta: generation << 16 | path length */
    uint16_t length; /* of the text */
    char text[LINKCACHE_TEXT];
};
static struct linkslot linkcache[LINKCACHE_SLOTS];
static uint64_t* volatile pathgen; /* shared counter; 0 until mapped, (uint64_t*) 1 if unavailable */

/* The counter lives in a file given with -g (the app's private state directory, outside the
 * rootfs, so no guest program can truncate or remove it). Without -g there is no cache. */
static uint64_t* map_counter(void) {
    if (cfg.pathgen[0] == 0) return 0;
    long fd = sys(NR_openat, AT_FDCWD, (long) cfg.pathgen, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    struct kstat st;
    if (sys(NR_fstat, fd, &st, 0, 0) < 0 || (st.size < 4096 && sys(46 /* NR_ftruncate */, fd, 4096, 0, 0) < 0)) {
        sys(NR_close, fd, 0, 0, 0);
        return 0;
    }
    long m = sys6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    sys(NR_close, fd, 0, 0, 0);
    return m < 0 && m > -4096 ? 0 : (uint64_t*) m;
}

static uint64_t* gen_counter(void) {
    uint64_t* g = pathgen;
    if (g == (uint64_t*) 1) return 0;
    if (g) return g;
    g = map_counter();
    pathgen = g ? g : (uint64_t*) 1; /* no cache in this process if the counter cannot be mapped */
    return g;
}

/* Bumps reach every process: one that cannot map the counter retries here (bumps are rare). */
void pathcache_invalidate(void) {
    uint64_t* g = gen_counter();
    if (!g && cfg.pathgen[0]) {
        g = map_counter();
        if (g) pathgen = g;
        else say("burrow: cannot update the path cache counter ", cfg.pathgen, 0);
    }
    if (g) __atomic_add_fetch(g, 1, __ATOMIC_RELEASE);
}

/* Kestrel: the shared counter page (second word: the owner store's counter, see trap.c), 0 if none. */
uint64_t* pathcache_page(void) { return gen_counter(); }

void pathcache_reset_local(void) {
    memset(dircache, 0, sizeof(dircache));
    memset(linkcache, 0, sizeof(linkcache));
}

/* In the child of a fork() (own copy of the memory): a slot the parent's other thread was writing at that moment
 * stays odd for ever, and would never be cached again; no thread of this process writes it, so it is emptied. */
void pathcache_fork_child(void) {
    for (int i = 0; i < LINKCACHE_SLOTS; i++)
        if (linkcache[i].seq & 1) memset(&linkcache[i], 0, sizeof(linkcache[i]));
    for (int i = 0; i < CWD_SLOTS; i++)
        if (cwdcache[i].seq & 1) cwdcache[i].seq = 0, cwdcache[i].tid = 0;
    for (int i = 0; i < FDDIR_SLOTS; i++)
        if (fddircache[i].seq & 1) fddircache[i].seq = 0, fddircache[i].fd = -1;
}

static uint64_t gen_now(void) {
    uint64_t* g = gen_counter();
    return g ? __atomic_load_n(g, __ATOMIC_ACQUIRE) : 0;
}

static uint64_t fnv(const char* s, long n) {
    uint64_t h = 1469598103934665603ull;
    for (long i = 0; i < n; i++) h = (h ^ (unsigned char) s[i]) * 1099511628211ull;
    return h;
}

static int dircache_has(const char* p, long n) {
    uint64_t* g = gen_counter();
    if (!g) return 0;
    uint64_t key = fnv(p, n), gen = __atomic_load_n(g, __ATOMIC_ACQUIRE);
    struct dirslot* s = &dircache[key % DIRCACHE_SLOTS];
    uint64_t k = __atomic_load_n(&s->key, __ATOMIC_RELAXED), m = __atomic_load_n(&s->meta, __ATOMIC_RELAXED),
             c = __atomic_load_n(&s->check, __ATOMIC_RELAXED);
    return k == key && c == (k ^ m ^ 0x9e3779b97f4a7c15ull) && m == (gen << 16 | (uint64_t) (n & 0xffff));
}

/* @gen: the counter read BEFORE the lstat() that saw the directory, so a change racing with
 * that lstat() (bumped after it) makes this entry stale at once. */
static void dircache_put(const char* p, long n, uint64_t gen) {
    if (!gen_counter()) return;
    uint64_t key = fnv(p, n), meta = gen << 16 | (uint64_t) (n & 0xffff);
    struct dirslot* s = &dircache[key % DIRCACHE_SLOTS];
    __atomic_store_n(&s->check, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&s->key, key, __ATOMIC_RELAXED);
    __atomic_store_n(&s->meta, meta, __ATOMIC_RELAXED);
    __atomic_store_n(&s->check, key ^ meta ^ 0x9e3779b97f4a7c15ull, __ATOMIC_RELEASE);
}

/* Whether the folders of the absolute, tidy guest path @p are all known real directories (the directory
 * cache, or the root): the kernel then resolves its last component as the walk would, a symlink apart. */
static int parent_cached(const char* p) {
    long slash = length_of(p) - 1;
    if (slash > 0 && p[slash] == '/') return 0; /* a trailing slash: the kernel follows the last component */
    while (slash > 0 && p[slash] != '/') slash--;
    return slash <= 0 || dircache_has(p, slash);
}

/* -- Symlink cache (Kestrel) --------------------------------------------------------------
 * The walk reads every symlink on a path again (lstat() and readlink()) however many times a
 * program meets it; a theme whose "actions/actions" links to "." gives paths with up to forty
 * such links and the walk made two host calls and a restart for each. A process remembers the
 * text of the symlinks it has read (guest path of the link and its content as the walk uses
 * it, "unhost"ed, of a link outside every binding that is no faked hard link), under the rules
 * of the directory cache: an entry is valid while the shared counter equals the one read before
 * the lstat() that saw the link. Anything that can make a name a different link or no link
 * bumps the counter: unlink of a symlink, rename of or over one, symlink(), the bumps of the
 * directory cache (rename of a directory, rmdir, mount, umount, chroot). A slot is guarded by
 * a sequence word (odd while written), so a reader never sees half of a text. */

/* The text of the symlink at the guest path @p (@n bytes) into @text, its length, or -1. */
static long linkcache_get(const char* p, long n, char* text) {
    uint64_t* g = gen_counter();
    if (!g) return -1;
    uint64_t key = fnv(p, n) ^ 0x5bd1e9955bd1e995ull, gen = __atomic_load_n(g, __ATOMIC_ACQUIRE);
    struct linkslot* s = &linkcache[key % LINKCACHE_SLOTS];
    uint64_t q = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
    if ((q & 1) || __atomic_load_n(&s->key, __ATOMIC_RELAXED) != key ||
        __atomic_load_n(&s->meta, __ATOMIC_RELAXED) != (gen << 16 | (uint64_t) (n & 0xffff)))
        return -1;
    long len = __atomic_load_n(&s->length, __ATOMIC_RELAXED);
    if (len <= 0 || len >= LINKCACHE_TEXT) return -1;
    memcpy(text, s->text, (size_t) len + 1);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&s->seq, __ATOMIC_RELAXED) != q) return -1;
    text[len] = 0;
    return len;
}

/* @gen: the counter read before the lstat() that saw the link (as for dircache_put()). */
static void linkcache_put(const char* p, long n, uint64_t gen, const char* text, long len) {
    if (!gen_counter() || len <= 0 || len >= LINKCACHE_TEXT) return;
    uint64_t key = fnv(p, n) ^ 0x5bd1e9955bd1e995ull;
    struct linkslot* s = &linkcache[key % LINKCACHE_SLOTS];
    uint64_t q = __atomic_load_n(&s->seq, __ATOMIC_RELAXED);
    if ((q & 1) || !__atomic_compare_exchange_n(&s->seq, &q, q + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    __atomic_store_n(&s->key, key, __ATOMIC_RELAXED);
    __atomic_store_n(&s->meta, gen << 16 | (uint64_t) (n & 0xffff), __ATOMIC_RELAXED);
    __atomic_store_n(&s->length, (uint16_t) len, __ATOMIC_RELAXED);
    memcpy(s->text, text, (size_t) len);
    s->text[len] = 0;
    __atomic_store_n(&s->seq, q + 2, __ATOMIC_RELEASE);
}

/* The slow path: resolves @path one component at a time. */
static long walk(const char* path, int follow, char* host, char* out) {
    char rest[PATH_MAX], target[PATH_MAX];
    long rest_length = copy(rest, PATH_MAX, path);
    if (rest_length < 0) return rest_length;
    int slash = rest_length > 1 && rest[rest_length - 1] == '/'; /* the last component must be a directory */
    if (slash) follow = 1;
    long n = 1, at = 0, links = 0;
    out[0] = '/';
    out[1] = 0;
    for (;;) {
        while (rest[at] == '/') at++;
        if (rest[at] == 0) break;
        long start = at;
        while (rest[at] != 0 && rest[at] != '/') at++;
        long length = at - start;
        const char* c = rest + start;
        if (length == 1 && c[0] == '.') continue;
        if (length == 2 && c[0] == '.' && c[1] == '.') {
            while (n > 1 && out[n - 1] != '/') n--;
            if (n > 1) n--;
            out[n] = 0;
            continue;
        }
        if (n + 1 + length >= PATH_MAX) return -ENAMETOOLONG;
        long previous = n;
        if (n > 1) out[n++] = '/';
        memcpy(out + n, c, length);
        n += length;
        out[n] = 0;
        long after = at;
        while (rest[after] == '/') after++;
        int last = rest[after] == 0;

        const struct bind* b = binding_of(out, n);
        if (b != 0 && !b->walked && !binds_below(out, n) && !has_parent(rest + at)) {
            /* The host resolves the rest: /proc's magic links, /dev's... */
            long h = join(host, b->host, b->host_length, out + b->guest_length);
            if (h < 0) return h;
            h = join(host, host, h, rest + at);
            if (h < 0) return h;
            return join(out, out, n, rest + at) < 0 ? -ENAMETOOLONG : 0;
        }
        if (last && !follow) break;
        if (!last && b == 0 && dircache_has(out, n)) continue; /* a directory seen before */

        struct kstat st;
        long r = host_of(out, n, host);
        if (r < 0) return r;
        uint64_t gen = gen_now();
        long t = b == 0 ? linkcache_get(out, n, target) : -1;
        int cached = t > 0;
        if (!cached) {
            r = sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW);
            if (r == -ENOENT && last) break; /* to be created */
            if (r < 0) return r;
        }
        if (cached || (st.mode & S_IFMT) == S_IFLNK) {
            if (++links > 40) return -ELOOP;
            long u = t;
            if (!cached) {
                t = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
                if (t < 0) return t;
                target[t] = 0;
                u = unhost(target, t);
                if (u == t && !under_read_only(host) && l2s_target(target)) {
                    /* A faked hard link made under another root (a walked binding
                     * after chroot): its file is a host path, and no directory. */
                    return join(host, target, t, rest + at) < 0 || join(out, out, n, rest + at) < 0 ? -ENAMETOOLONG : 0;
                }
                if (b == 0) linkcache_put(out, n, gen, target, u);
            }
            t = u;
            long tail = rest_length - at;
            if (t + tail >= PATH_MAX) return -ENAMETOOLONG;
            memcpy(target + t, rest + at, tail + 1);
            rest_length = t + tail;
            memcpy(rest, target, rest_length + 1);
            at = 0;
            n = target[0] == '/' ? 1 : previous;
            out[n] = 0;
            /* What is left most often has no symlink (/lib -> usr/lib): try it whole, after the first link
             * of the walk and after one that ends the path (a file link's target), not after each link of a
             * chain of folder links, which the next link would defeat. */
            long w = rest[0] == '/' ? 0 : n;
            if ((links == 1 || only_slashes(rest + t)) && w + rest_length < PATH_MAX) {
                memcpy(target, out, w);
                if (w > 1) target[w++] = '/';
                memcpy(target + w, rest, rest_length + 1);
                tidy(target);
                long whole = probe(target, follow, host, out);
                if (whole != -ELOOP) return whole;
            }
            continue;
        }
        if (!last && (st.mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
        if (!last && b == 0) dircache_put(out, n, gen);
        if (last) break;
    }
    long h = host_of(out, n, host);
    if (h < 0) return h;
    if (slash && n > 1) {
        if (h + 1 >= PATH_MAX) return -ENAMETOOLONG;
        host[h] = '/';
        host[h + 1] = 0;
    }
    return 0;
}

/* /proc/self/exe, while the root has /proc bound (not after a chroot() into a
 * directory without it: Chromium tells its sandbox's chroot() by this). */
static int is_self_exe(const char* p) {
    if (!same(p, "/proc/self/exe") && !same(p, "/proc/thread-self/exe")) return 0;
    for (int i = 0; i < cfg.bind_count; i++)
        if (same(cfg.binds[i].guest, "/proc")) return 1;
    return 0;
}

/* The rest of @p after /proc/<pid>/root (self and thread-self too), "" if
 * none; 0 if @p is no such path. */
static const char* proc_root_rest(const char* p) {
    if (!starts_with(p, "/proc/")) return 0;
    const char* q = p + 6;
    if (starts_with(q, "self/")) {
        q += 5;
    } else if (starts_with(q, "thread-self/")) {
        q += 12;
    } else {
        const char* digits = q;
        while (*q >= '0' && *q <= '9') q++;
        if (q == digits || *q++ != '/') return 0;
    }
    if (!starts_with(q, "root") || (q[4] != 0 && q[4] != '/')) return 0;
    return q + 4;
}

/* Fields 4 (parent) and 22 (start time) of /proc/<@pid>/stat, "self" for 0. */
static int pid_stat(unsigned long pid, unsigned long* parent, unsigned long* start) {
    char path[40] = "/proc/self";
    memcpy(pid ? format_unsigned(path + 6, pid) : path + 10, "/stat", 6);
    static const int fields[] = {4, 22}; /* the parent, the start time */
    unsigned long values[2];
    if (!stat_fields(path, 2, fields, values)) return 0;
    *parent = values[0], *start = values[1];
    return 1;
}

/* The record of a chroot()ed process, <first root>/tmp/.burrow-roots/<pid>-<start
 * time>, a symlink to its root (host path): the start time tells a reused pid. */
static long root_record(char* out, unsigned long pid, unsigned long start) {
    long n = length_of(cfg.ipc) - 3; /* "/tmp/.burrow-ipc" -> "/tmp/.burrow-" */
    if (n < 0 || n + 6 + 48 > PATH_MAX) return -ENAMETOOLONG;
    memcpy(out, cfg.ipc, n);
    memcpy(out + n, "roots", 6);
    if (pid == 0) return 0;
    char* e = out + n + 5;
    *e++ = '/';
    e = format_unsigned(e, pid);
    *e++ = '-';
    format_unsigned(e, start);
    return 0;
}

void record_root(void) {
    unsigned long parent, start;
    char path[PATH_MAX];
    if (!pid_stat(0, &parent, &start) || root_record(path, 0, 0) < 0) return;
    sys(NR_mkdirat, AT_FDCWD, path, 0700, 0);
    root_record(path, (unsigned long) sys(NR_getpid, 0, 0, 0, 0), start);
    sys(NR_unlinkat, AT_FDCWD, path, 0, 0);
    sys(NR_symlinkat, cfg.root, AT_FDCWD, path, 0);
}

/* The record of the root a child of clone(CLONE_FS) chroot()ed into, for its
 * parent: <first root>/tmp/.burrow-roots/fs-<pid>, a symlink to it. */
static long shared_root_record(char* out, unsigned long pid) {
    long r = root_record(out, 0, 0);
    if (r < 0) return r;
    char* e = out + length_of(out);
    memcpy(e, "/fs-", 4);
    format_unsigned(e + 4, pid);
    return 0;
}

void record_shared_root(void) {
    char path[PATH_MAX];
    if (shared_root_record(path, 0) < 0) return;
    path[length_of(path) - 5] = 0; /* the directory, without "/fs-0" */
    sys(NR_mkdirat, AT_FDCWD, path, 0700, 0);
    shared_root_record(path, (unsigned long) sys(NR_getpid, 0, 0, 0, 0));
    sys(NR_unlinkat, AT_FDCWD, path, 0, 0);
    sys(NR_symlinkat, cfg.root, AT_FDCWD, path, 0);
}

long take_shared_root(long pid, char* root, long size) {
    char path[PATH_MAX];
    if (shared_root_record(path, (unsigned long) pid) < 0) return 0;
    long n = sys(NR_readlinkat, AT_FDCWD, path, root, size - 1);
    if (n <= 0 || n >= size - 1) return 0;
    root[n] = 0;
    sys(NR_unlinkat, AT_FDCWD, path, 0, 0);
    return n;
}

/* The guest path, in this process's root, of the root of process @pid (or of
 * its nearest ancestor that called chroot()) into @out; 0 if none is known or
 * this root does not hold it. shortcut: bindings of that root are not seen
 * below it; enough for the files chroot()'s caller put there (.flatpak-info). */
static int other_root(unsigned long pid, char* out) {
    char path[PATH_MAX], root[PATH_MAX];
    for (int depth = 0; depth < 32 && pid > 1; depth++) {
        unsigned long parent = 0, start = 0;
        if (!pid_stat(pid, &parent, &start) || root_record(path, pid, start) < 0) return 0;
        long n = sys(NR_readlinkat, AT_FDCWD, path, root, sizeof(root) - 1);
        if (n > 0) {
            root[n] = 0;
            if (n <= cfg.root_length || memcmp(root, cfg.root, cfg.root_length) != 0 || root[cfg.root_length] != '/')
                return 0;
            return copy(out, PATH_MAX, root + cfg.root_length) >= 0;
        }
        pid = parent;
    }
    return 0;
}

long to_host(const char* guest, int follow, char* host, char* resolved) {
    char scratch[PATH_MAX];
    if (resolved == 0) resolved = scratch;
    /* A guest process's root is the rootfs, not Android's "/", or the directory
     * it chroot()ed into (xdg-desktop-portal and flatpak-portal open it to tell
     * sandboxed apps by their /.flatpak-info). The link itself stays one:
     * readlink() gives "/". shortcut: Android's own processes get the rootfs too. */
    const char* rest = proc_root_rest(guest);
    if (rest != 0 && (rest[0] != 0 || follow)) {
        char from_root[PATH_MAX];
        const char* q = guest + 6;
        long n = 0;
        if (*q >= '0' && *q <= '9' && other_root(parse_unsigned(&q), from_root)) n = length_of(from_root);
        if (n + length_of(rest) + 2 > PATH_MAX) return -ENAMETOOLONG;
        memcpy(from_root + n, rest[0] ? rest : "/", length_of(rest[0] ? rest : "/") + 1);
        return to_host(from_root, follow, host, resolved);
    }
    if (is_self_exe(guest) && follow) {
        long r = copy(host, PATH_MAX, cfg.host_exe);
        if (r >= 0) r = copy(resolved, PATH_MAX, cfg.exe);
        return r < 0 ? r : 0;
    }
    uint64_t start = stats_start();
    long r = probe(guest, follow, host, resolved);
    if (r != -ELOOP) {
        stats_step(STATS_PROBE, start);
        return r;
    }
    r = in_root(guest, follow, host, resolved);
    if (r != -ELOOP) {
        stats_step(STATS_PROBE, start);
        return r;
    }
    r = walk(guest, follow, host, resolved);
    stats_step(STATS_WALK, start);
    return r;
}

/* Whether the kernel resolves the absolute guest path @guest as we would:
 * no binding, no "." or "..", and symlinks refused (RESOLVE_NO_SYMLINKS). */
static int direct(const char* guest) {
    return plain(guest) && !starts_with(guest, "/proc/") && binding_of(guest, length_of(guest)) == 0;
}

long host_fd(long dirfd, const char* path, int follow, char* host, long* fd) {
    char guest[PATH_MAX], resolved[PATH_MAX];
    *fd = -1;
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    int outside;
    long r = absolute(dirfd, path, guest, &outside);
    if (r < 0) return r;
    if (outside) return copy(host, PATH_MAX, guest) < 0 ? -ENAMETOOLONG : 0;
    if (!direct(guest)) return to_host(guest, follow, host, 0);
    uint64_t start = stats_start();
    r = host_of(guest, length_of(guest), host);
    if (r < 0) return r;
    /* Kestrel: a last component in a known folder, not followed: the caller's own call on @host is the answer. */
    if (!follow && parent_cached(guest)) {
        stats_step(STATS_PROBE, start);
        return 0;
    }
    struct open_how how = {O_PATH | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW), 0, RESOLVE_NO_SYMLINKS};
    r = open_how_host(host, &how);
    if (r != -ELOOP) {
        /* ENOENT, ENOTDIR, EACCES: met before any symlink, so the walk would too. */
        if (r >= 0) *fd = r;
        stats_step(STATS_PROBE, start);
        return r < 0 ? r : 0;
    }
    r = walk(guest, follow, host, resolved);
    stats_step(STATS_WALK, start);
    return r;
}

long open_direct(long dirfd, const char* path, long flags, long mode) {
    char guest[PATH_MAX], host[PATH_MAX];
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    int outside;
    long r = absolute(dirfd, path, guest, &outside);
    if (r < 0) return r;
    if (outside || !direct(guest)) return -ELOOP; /* host_path() then */
    uint64_t start = stats_start();
    r = host_of(guest, length_of(guest), host);
    if (r < 0) return r;
    /* No binding here, but after a chroot() the root may be, or hold, a read-only folder: ro_open() judges it. */
    if (under_read_only(host)) return -ELOOP;
    /* Kestrel: without openat2 (Android 14 and 15 apps), a file in a known folder is opened in one call, refused
     * if it is a symlink (O_NOFOLLOW: ELOOP, then the walk). Not for O_PATH, which opens the symlink itself. */
    char known[LINKCACHE_TEXT];
    if (no_openat2 && !(flags & O_PATH) && parent_cached(guest) && linkcache_get(guest, length_of(guest), known) < 0) {
        r = sys(NR_openat, AT_FDCWD, host, flags | O_NOFOLLOW, flags & (O_CREAT | 020000000) ? mode & 07777 : 0);
        stats_step(STATS_OPEN, start);
        /* With O_DIRECTORY the kernel says ENOTDIR, not ELOOP, for a symlink (opendir("/lib")): the walk decides. */
        return r == -ENOTDIR && (flags & O_DIRECTORY) ? -ELOOP : r;
    }
    struct open_how how = {(uint64_t) flags, flags & O_CREAT ? (uint64_t) mode & 07777 : 0, RESOLVE_NO_SYMLINKS};
    r = open_how_host(host, &how);
    stats_step(STATS_OPEN, start);
    return r;
}

long host_path(long dirfd, const char* path, int follow, char* host) {
    char guest[PATH_MAX];
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    int outside;
    long r = absolute(dirfd, path, guest, &outside);
    if (r < 0) return r;
    if (outside) return copy(host, PATH_MAX, guest) < 0 ? -ENAMETOOLONG : 0;
    return to_host(guest, follow, host, 0);
}

/* The symlinks of /proc that are plain ones (their content is a path); the others are magic links. */
static int proc_plain_link(const char* p) {
    const char* rest = p + 6; /* after "/proc/" */
    return same(rest, "self") || same(rest, "thread-self") || same(rest, "mounts") || same(rest, "net");
}

/* One component at a time, as the kernel's scoped lookup: a ".." stops at the directory (-EXDEV past it), the
 * content of a symlink continues the walk where the link was. The checks and the open that follows are two steps:
 * a path changed in between is not caught (Burrow is not a sandbox). */
long beneath(long dirfd, const char* path, int follow, int no_magic, int no_xdev, char* out) {
    char rest[PATH_MAX], target[PATH_MAX], host[PATH_MAX];
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    if (path[0] == '/') return -EXDEV;
    int outside;
    long r = absolute(dirfd, ".", out, &outside);
    if (r < 0) return r;
    if (outside) return -ENOSYS;
    long n = length_of(out);
    if (n > 1 && out[n - 1] == '/') out[--n] = 0;
    const struct bind* home = binding_of(out, n);
    long rest_length = copy(rest, PATH_MAX, path);
    if (rest_length < 0) return rest_length;
    int slash = rest[rest_length - 1] == '/'; /* the last component must be a directory */
    if (slash) follow = 1;
    long at = 0, depth = 0, links = 0;
    for (;;) {
        while (rest[at] == '/') at++;
        if (rest[at] == 0) break;
        long start = at;
        while (rest[at] != 0 && rest[at] != '/') at++;
        long length = at - start;
        const char* c = rest + start;
        if (length == 1 && c[0] == '.') continue;
        if (length == 2 && c[0] == '.' && c[1] == '.') {
            if (depth == 0) return -EXDEV;
            depth--;
            while (n > 1 && out[n - 1] != '/') n--;
            if (n > 1) n--;
            out[n] = 0;
            continue;
        }
        if (n + 1 + length >= PATH_MAX) return -ENAMETOOLONG;
        long previous = n;
        if (n > 1) out[n++] = '/';
        memcpy(out + n, c, length);
        n += length;
        out[n] = 0;
        depth++;
        long after = at;
        while (rest[after] == '/') after++;
        int last = rest[after] == 0;
        if (no_xdev && binding_of(out, n) != home) return -EXDEV;
        if (last && !follow) break;
        r = host_of(out, n, host);
        if (r < 0) return r;
        struct kstat st;
        r = sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW);
        if (r == -ENOENT && last) break; /* to be created */
        if (r < 0) return r;
        if ((st.mode & S_IFMT) == S_IFLNK) {
            long t = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
            if (t < 0) return t;
            target[t] = 0;
            if (l2s_target(target)) { /* a faked hard link: a file */
                if (!last) return -ENOTDIR;
                break;
            }
            if (starts_with(out, "/proc/") && !proc_plain_link(out)) return no_magic ? -ELOOP : -EXDEV;
            if (++links > 40) return -ELOOP;
            t = unhost(target, t);
            if (target[0] == '/') return -EXDEV;
            long tail = rest_length - at;
            if (t + tail >= PATH_MAX) return -ENAMETOOLONG;
            memcpy(target + t, rest + at, tail + 1);
            rest_length = t + tail;
            memcpy(rest, target, rest_length + 1);
            at = 0;
            n = previous; /* the link's content is read from its directory */
            out[n] = 0;
            depth--;
            continue;
        }
        if (!last && (st.mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
        if (last) break;
    }
    if (slash && n > 1) {
        if (n + 1 >= PATH_MAX) return -ENAMETOOLONG;
        out[n++] = '/';
        out[n] = 0;
    }
    return 0;
}
