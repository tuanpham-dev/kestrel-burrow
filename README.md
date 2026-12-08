> This is Burrow modified for Kestrel (https://github.com/tuanpham-dev/kestrel). Changes since November 2026 are the commits after `305b759`. Unmodified source: https://github.com/RickyTr99/burrow.

<p align="center">
  <img src=".github/banner.png" alt="Burrow" width="640">
</p>

Burrow runs the programs of a Linux rootfs (Debian, Arch, ...) as an
unprivileged user, without root, user namespaces or ptrace. It was written for
[DroidNux](https://github.com/RickyTr99/droidnux), which runs a KDE Plasma
desktop on Android this way, and is usable wherever proot is: Android apps,
Termux, locked-down arm64 Linux machines.

Like proot, it shows the guest a rootfs as `/`, bindings of host directories
and a fake root user. Unlike proot, it does not stop the process for every
syscall: a seccomp filter traps them with `SIGSYS` and a handler emulates them
in the guest process itself, about 50 times faster.

## How it works

Burrow is one freestanding static binary (no libc), linked at a fixed address.

- **Launcher.** It installs a seccomp filter that traps the syscalls Burrow
  emulates (paths, ids, exec, a few socket and SysV IPC calls) with `SIGSYS`,
  unless they come from Burrow's own syscall gadget, then executes the guest
  command.
- **Loader.** Every guest `execve()` is emulated as an `execve()` of Burrow
  itself, with Burrow's state in an environment variable. Burrow maps the guest
  program and its ELF interpreter, fixes the auxiliary vector and jumps to it.
  Its image stays mapped: the `SIGSYS` handler lives there.
- **Handler.** It runs on the trapping thread, on a stack of its own. Guest
  paths are resolved in the rootfs (symlinks are guest paths, `..` stops at the
  root); when the kernel can resolve a path the same way, one
  `openat2(RESOLVE_NO_SYMLINKS)` does it.

## Performance

Measured on a Samsung Galaxy Tab S9+ (Snapdragon 8 Gen 2, Android 16, kernel
5.15), October 2026.

| Cost of one intercepted syscall                          | Time        |
|----------------------------------------------------------|-------------|
| proot: one ptrace stop (microbenchmark)                  | ~56 us      |
| proot: one stop in real programs (path resolution too)   | 40-64 us    |
| seccomp user notification, supervisor on the same core   | 9.5 us      |
| seccomp user notification, supervisor on another core    | ~104 us     |
| Burrow: one trap                                         | ~1.1 us     |

Of Burrow's 1.1 us, about 0.4 us is the kernel delivering `SIGSYS` and
returning; a path syscall adds one walk of the path that the kernel would not
do natively (about 1.5 us when the dentries are cached).

In DroidNux, which moved from proot to Burrow:

- Opening Dolphin took ~20,600 stops and 1.0-1.3 s of proot's CPU time, more
  than Dolphin's own 0.9 s. Under Burrow it traps ~9,000 syscalls.
- Starting Plasma traps ~90,000 syscalls: 2-3% of the CPU time of the start.
- Loading a web page in Firefox traps ~16,000 syscalls, ~0.15 s of CPU.

The proot figures come from DroidNux's earlier X11 version: the per-syscall
costs compare directly, the others give the order of magnitude.

## What is emulated

- Paths: every syscall that takes one, `/proc/<pid>/{exe,cwd,fd,maps,root}`
  with guest paths, Unix socket paths (`bind`, `connect`, `sendto`, `sendmsg`,
  `getsockname`, `getpeername`), `chroot`.
- Mounts, as bwrap's sandboxes use them: `unshare()` of a user or mount
  namespace lets a process mount and `chroot`; a bind mount becomes a binding of
  the process and its children (walked like the rootfs when its source is in
  it, so its symlinks are guest paths); other mounts and namespaces pretend.
  The new mount API (`open_tree`...) is `ENOSYS`, and programs fall back.
- `/proc/<pid>/mounts` and `mountinfo` as the guest sees them: `/` is the
  filesystem holding the rootfs, each binding a mount at its guest path, with
  the host's mounts below its source (`df`, `findmnt`, file managers). `..`
  out of a binding goes back to the guest's tree (`/sdcard/..` is `/`).
- An executable stack, which `ld.so` asks for libraries that want one: Android
  refuses it, the request succeeds and the stack stays as it is.
- Ids: proot's fake_id0. The guest starts as root, `setuid()` and friends,
  supplementary groups and `SO_PEERCRED` work, and files owned by the real user
  show as the saved set-user-ID's: root's until a program drops its ids; so do
  the `Uid:` and `Gid:` lines of `/proc/<pid>/status` (`ps`, system monitors). Root
  gets read and write access to the real user's files whatever their mode.
- Hard links, where the host refuses them (Android), as symlinks in proot's
  link2symlink format (rootfses written by proot keep working). They behave as
  files: `readlink()` fails and `O_NOFOLLOW` opens them (ostree, Flatpak).
- SysV shared memory, semaphores and message queues, as files in the rootfs's
  `/tmp/.burrow-ipc` (`fakeroot-sysv` works).
- On Android: the files of `/proc` SELinux refuses to apps, made up
  (`/proc/version`, `/proc/stat`, `/proc/uptime`...); the guest's nameserver
  127.0.0.53 sent to a DNS proxy of the app (`-d`); `DRM_IOCTL_VERSION` on the
  KGSL device; netlink route sockets (`bind()` and `RTM_GETLINK`, which Android
  refuses: `ip`, `getifaddrs()`).
- The host name: `uname()` gives the guest's `/etc/hostname`, read when Burrow
  starts, as a system sets it at boot (Android's is `localhost`).
- Debuggers: `/proc/<pid>/auxv` is the guest program's (its entry and program
  headers, the interpreter's base), so `gdb -p` finds its libraries; a
  `vfork()` child's `PTRACE_TRACEME` waits for its `execve()`, and the program
  stops once loaded (gdb's `run`).
- Go programs (goroutine stacks, async preemption) and programs with their own
  seccomp filters or `SIGSYS` handlers (Firefox, Chromium, Electron apps).

## Requirements

- arm64 (aarch64) only.
- Linux 5.10 or later (`openat2`, `faccessat2`); on Android, a device with such
  a kernel.

## Build

```sh
make                                   # clang and lld
make CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang
```

On Android the binary must be in a directory the app may execute from: its
native library directory, so DroidNux ships it as `libburrow.so`.

## Use

```sh
burrow -r ROOTFS [-b HOST[:GUEST]]... [-w GUEST_DIR] [-d DNS_PORT] [-s STATS_FILE] [--] PROGRAM [ARG]...
```

- `-r ROOTFS`: the rootfs directory.
- `-b HOST[:GUEST]`: a binding (`-b /dev -b /proc -b /sys` for most programs).
- `-w GUEST_DIR`: the working directory (`/` by default).
- `-d DNS_PORT`: send DNS queries to 127.0.0.53 to `127.0.0.1:DNS_PORT`.
- `-s STATS_FILE`: count the traps and the handler's time per syscall, for all
  the guest's processes; `tools/stats.py STATS_FILE` prints them.

Burrow stays the parent of the guest's process tree: when the program exits,
or Burrow gets `SIGTERM`, it kills what is left and exits with the program's
status.

```sh
burrow -r ~/debian -b /dev -b /proc -b /sys -w /root -- /usr/bin/env -i HOME=/root \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -l
```

## Not a sandbox

Burrow is not a security boundary, no more than proot. The syscall gadget is at
a fixed address and a guest program can call it, or map the rootfs's host
paths, to reach the host as the real user. Use it to run programs you would run
as that user anyway.

## Limits

- `sethostname()` is the host's (`EPERM`): the name changes with `/etc/hostname`
  and a new start.
- `SEM_UNDO` is not kept: a process killed holding a semaphore leaves it taken.
- `O_TMPFILE` is refused (`EOPNOTSUPP`): programs fall back. `openat2()` with
  `RESOLVE_BENEATH` (also with `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`)
  is resolved for the guest path as the kernel would, in a check before the
  open: a path changed in between is not caught. Its other resolve flags are
  `ENOSYS`: programs fall back.
- Chromium's sandbox works through its set-user-ID helper (`chrome-sandbox`,
  shown as root's), without PID or network namespaces: `clone(CLONE_NEWPID)` is
  `EINVAL`, as from a kernel without them. Its `chroot()` is Burrow's, so it
  confines nothing; the seccomp filters of its processes are the kernel's. User
  namespaces are missing, so a helper without the set-user-ID bit (AppImages)
  needs `--no-sandbox`.
- A traced program stops at each trapped syscall (`SIGSYS`): gdb needs
  `handle SIGSYS nostop noprint pass`. An `execve()` of a program already
  traced stops before the new program is loaded, so gdb's `run` needs
  `set startup-with-shell off`, and following an `execve()` sees no libraries.
- Mounts are bindings of the process: read-only mounts and tmpfs sizes are not
  enforced, `/proc/<pid>/mountinfo` shows bindings only (no tmpfs), and every
  process reads its own there, whichever pid it asks for.

## Tests

```sh
make check ROOTFS=/path/to/rootfs      # perl and python3 in the rootfs
```

The tests run inside a guest (`tests/run.sh`): paths, ids, exec, sockets,
chroot, mounts, `openat2()` (with `tests/openat2-tar`, tar's calls, which
`make check` builds), debuggers, SysV IPC, and a Go program when `tests/go/burrowtest`
is built (`GOOS=linux GOARCH=arm64 go build -o burrowtest main.go` in
`tests/go`). The CI runs them on GitHub's arm64 runners with a Debian rootfs.

## License

GPL-3.0, see [LICENSE](LICENSE).
