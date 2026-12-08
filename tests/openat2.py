# openat2() with RESOLVE_BENEATH, resolved for the guest path as the kernel would: a path below the directory opens,
# an absolute path, a ".." above it, a symlink whose content is absolute or leads above it and a magic link do not;
# the other resolve flags are ENOSYS (callers fall back). O_TMPFILE is EOPNOTSUPP and a non-root creator's new file is
# theirs, as with openat(). openat2-tar (built by make check) makes tar's own calls.
import ctypes
import errno
import os
import shutil
import tempfile

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


libc = ctypes.CDLL(None, use_errno=True)
syscall = libc.syscall
syscall.restype = ctypes.c_long
NR_OPENAT2 = 437
NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH, IN_ROOT, CACHED = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
O_PATH = 0o10000000


def openat2(dirfd, path, flags=os.O_RDONLY, resolve=BENEATH, mode=0):
    """The fd, or -errno."""
    how = (ctypes.c_uint64 * 3)(flags | os.O_CLOEXEC, mode, resolve)
    ctypes.set_errno(0)
    r = syscall(NR_OPENAT2, dirfd, path.encode(), ctypes.byref(how), 24)
    return r if r >= 0 else -ctypes.get_errno()


def read_at(dirfd, path, resolve=BENEATH):
    fd = openat2(dirfd, path, resolve=resolve)
    if fd < 0:
        return fd
    try:
        return os.read(fd, 100).decode()
    finally:
        os.close(fd)


d = os.path.realpath(tempfile.mkdtemp(prefix="burrow-openat2."))
os.makedirs(d + "/a/b/c")
with open(d + "/a/b/c/f", "w") as out:
    out.write("data")
with open(d + "/outside", "w") as out:
    out.write("out")
os.symlink("c/f", d + "/a/b/rel")
os.symlink("../b/c", d + "/a/b/up-in")
os.symlink("/etc", d + "/a/b/abs")
os.symlink(d + "/a/b/c", d + "/a/b/abs-in")
os.symlink("../../outside", d + "/a/b/up-out")
os.symlink("loop", d + "/a/b/loop")
os.link(d + "/a/b/c/f", d + "/a/b/hard")
dfd = os.open(d + "/a", os.O_RDONLY | os.O_DIRECTORY)

ok(read_at(dfd, "b/c/f") == "data", "a path below the directory opens")
ok(read_at(dfd, "./b//c/./f") == "data", "with . and empty components")
fd = openat2(dfd, "b/", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | O_PATH)
ok(fd >= 0 and os.path.samestat(os.fstat(fd), os.stat(d + "/a/b")), "tar's call: O_PATH|O_DIRECTORY|O_NOFOLLOW of \"b/\"")
if fd >= 0:
    ok(read_at(fd, "c/f") == "data", "below the directory opened so")
    os.close(fd)
ok(read_at(dfd, "b/../b/c/f") == "data", "a .. that stays below")
ok(read_at(dfd, "b/rel") == "data", "a relative symlink below")
ok(read_at(dfd, "b/up-in/f") == "data", "a symlink through .. that stays below")
ok(read_at(dfd, "b/hard") == "data", "a hard link")
ok(read_at(dfd, "/etc/hostname") == -errno.EXDEV, "an absolute path is EXDEV")
ok(read_at(dfd, "../outside") == -errno.EXDEV, "a .. above the directory is EXDEV")
ok(read_at(dfd, "b/../../outside") == -errno.EXDEV, "a later .. above the directory is EXDEV")
ok(read_at(dfd, "b/abs/hostname") == -errno.EXDEV, "a symlink to an absolute path is EXDEV")
ok(read_at(dfd, "b/abs-in/f") == -errno.EXDEV, "a symlink to an absolute path below is EXDEV too")
ok(read_at(dfd, "b/up-out") == -errno.EXDEV, "a symlink leading above is EXDEV")
ok(read_at(dfd, "b/loop") == -errno.ELOOP, "a symlink loop is ELOOP")
ok(read_at(dfd, "b/nothing") == -errno.ENOENT, "a missing file is ENOENT")
ok(read_at(dfd, "b/c/f/x") == -errno.ENOTDIR, "a file as a directory is ENOTDIR")
ok(read_at(dfd, "") == -errno.ENOENT, "an empty path is ENOENT")
fd = openat2(dfd, "b/rel", os.O_RDONLY | os.O_NOFOLLOW | O_PATH)
ok(fd >= 0 and os.path.islink("/proc/self/fd/%d" % fd) and os.readlink("/proc/self/fd/%d" % fd).endswith("/a/b/rel"),
   "O_NOFOLLOW|O_PATH opens the symlink itself")
if fd >= 0:
    os.close(fd)
ok(openat2(dfd, "b/rel", os.O_RDONLY | os.O_NOFOLLOW) == -errno.ELOOP, "O_NOFOLLOW on a symlink is ELOOP")
fd = openat2(dfd, "b/new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=0o640)
ok(fd >= 0 and os.path.isfile(d + "/a/b/new"), "O_CREAT makes the file")
if fd >= 0:
    os.write(fd, b"new")
    os.close(fd)
ok(openat2(dfd, "b/new", os.O_WRONLY | os.O_CREAT | os.O_EXCL) == -errno.EEXIST, "O_CREAT|O_EXCL of an existing file")
ok(openat2(dfd, "b/up-out", os.O_WRONLY | os.O_CREAT) == -errno.EXDEV, "O_CREAT through a symlink leading above")
ok(not os.path.exists(d + "/new"), "and nothing is made above")
ok(openat2(dfd, "b", os.O_RDWR | 0o20000000 | os.O_DIRECTORY) == -errno.EOPNOTSUPP,
   "O_TMPFILE is EOPNOTSUPP, as from openat() (programs fall back to a named file)")


def created_as_user():
    """A new file made through RESOLVE_BENEATH by a user other than root is that user's, as openat() makes it."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        res = "no"
        try:
            os.setresgid(1000, 1000, 1000)
            os.setresuid(1000, 1000, 1000)
            fd = openat2(dfd, "u/mine", os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=0o644)
            if fd >= 0:
                os.close(fd)
                res = "%d %d" % (os.stat(d + "/a/u/mine").st_uid, os.stat(d + "/a/u/mine").st_gid)
            else:
                res = "errno %d" % -fd
        finally:
            os.write(w, res.encode())
            os._exit(0)
    os.close(w)
    out = os.read(r, 100).decode()
    os.waitpid(pid, 0)
    return out


os.makedirs(d + "/a/u")
os.chmod(d, 0o755)
os.chmod(d + "/a/u", 0o777)
ok(created_as_user() == "1000 1000", "O_CREAT by a user other than root: the file is that user's")

# NO_MAGICLINKS and NO_XDEV alongside BENEATH
ok(read_at(dfd, "b/c/f", BENEATH | NO_MAGICLINKS | NO_XDEV) == "data", "with NO_MAGICLINKS and NO_XDEV")
pfd = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY)
ok(isinstance(read_at(pfd, "self/status"), str), "/proc/self is a plain symlink")
ok(read_at(pfd, "self/fd/%d" % dfd) == -errno.EXDEV, "a magic link is EXDEV")
ok(read_at(pfd, "self/fd/%d" % dfd, BENEATH | NO_MAGICLINKS) == -errno.ELOOP, "with NO_MAGICLINKS, ELOOP")
os.close(pfd)
rfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
ok(isinstance(read_at(rfd, "proc/self/status"), str), "into a binding (/proc)")
ok(read_at(rfd, "proc/self/status", BENEATH | NO_XDEV) == -errno.EXDEV, "into a binding with NO_XDEV is EXDEV")
os.close(rfd)

# the other resolve flags: missing, as before
for name, res in (("IN_ROOT", IN_ROOT), ("NO_SYMLINKS", NO_SYMLINKS), ("CACHED", CACHED), ("NO_XDEV alone", NO_XDEV),
                  ("BENEATH|NO_SYMLINKS", BENEATH | NO_SYMLINKS), ("BENEATH|IN_ROOT", BENEATH | IN_ROOT)):
    ok(read_at(dfd, "b/c/f", res) == -errno.ENOSYS, name + " is ENOSYS")
ok(read_at(dfd, "b/c/f", 0) == "data", "no resolve flag opens as openat()")

os.close(dfd)
shutil.rmtree(d)

# tar's own calls (GNU tar 1.35 of Ubuntu 26.04 and Fedora 45), when make check built the program
prog = os.path.join(os.path.dirname(os.path.abspath(__file__)), "openat2-tar")
if os.path.exists(prog):
    t = os.path.realpath(tempfile.mkdtemp(prefix="burrow-openat2-tar."))
    os.chmod(prog, 0o755)
    ok(os.spawnv(os.P_WAIT, prog, [prog, t]) == 0, "openat2-tar: tar's calls")
    ok(open(t + "/a/b/c/f").read() == "x" and os.readlink(t + "/a/b/l") == "c/f", "openat2-tar: what it made")
    shutil.rmtree(t)

raise SystemExit(1 if fails else 0)
