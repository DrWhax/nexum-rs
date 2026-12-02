//! Pure-Rust Linux in-process sandboxing: **Landlock LSM** + **strict x86_64 Seccomp-BPF allowlist**.
//!
//! Zero external C dependencies — invokes the Linux kernel Landlock (`444..=446`) and
//! `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC)` syscalls directly via `libc`.
//!
//! Explicitly kills the process (`SECCOMP_RET_KILL_PROCESS`) on dangerous syscalls
//! (`execve`, `execveat`, `fork`, `vfork`, `ptrace`, `mount`, `bpf`, `io_uring_setup`, etc.),
//! allows only a tight per-profile syscall allowlist, and returns `EPERM` on any other unlisted call.

#[cfg(target_os = "linux")]
use anyhow::bail;
use anyhow::Result;
use std::path::Path;
#[cfg(target_os = "linux")]
use tracing::{info, warn};

/// Filesystem access right for Landlock path allowlisting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockAccess {
    ReadOnly,
    ReadWrite,
}

/// Strictness profile for the in-process x86_64 Seccomp-BPF syscall allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompProfile {
    /// Strictest profile: `nexum-netd --worker` (single-threaded untrusted DHCP/IPv6 parser).
    /// Kills `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`, `open`, `openat`,
    /// `openat2`, `ioctl`, `socket`, `connect`, `bind`, `accept*`, `setsockopt`, `ptrace`, `mount`,
    /// `bpf`, etc. Killing `setsockopt` stops a compromised worker from detaching/replacing the
    /// inherited sockets' BPF/ICMPv6 filters or enabling promiscuous mode (`PACKET_ADD_MEMBERSHIP`).
    NetWorkerStrict,
    /// `nexum-dnsd` (encrypted DoT/DoH stub resolver after config, CAs, and control socket are ready).
    /// Kills `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`, `ptrace`, `open`, `openat`,
    /// `openat2`, `unlink`, `rename`, `chmod`, `chown`, `mount`, `bpf`, `io_uring_setup`, etc.
    DnsResolver,
    /// `nexum-netd` supervisor (holds `CAP_NET_ADMIN` only after spawning worker & dropping `CAP_NET_RAW`).
    /// Kills `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`, `ptrace`, `mount`, `bpf`, etc.
    NetSupervisor,
    /// `nexum-wifi` (VT-d VFIO AX201 userspace Wi-Fi driver after opening VFIO/TAP/firmware/socket).
    /// Allows VFIO/TAP `ioctl`, Unix control socket, and atomic writes confined by Landlock to
    /// `/run/nexum-wifi` & `/var/lib/nexum-wifi`. Kills `execve`, `execveat`, `fork`, `vfork`,
    /// `ptrace`, `mount`, `bpf`, `io_uring_setup`, `setuid`/`setgid`/`capset`, etc.
    WifiVfio,
    /// `nexum-bt` (USB Bluetooth driver + HCI/L2CAP firewall after opening USB/vhci/firmware/socket).
    /// Allows usbfs/vhci `ioctl`, Unix control socket, and atomic allowlist writes confined by
    /// Landlock to `/run/nexum-bt` & `/var/lib/nexum-bt`. Kills `execve`, `fork`, `ptrace`, etc.
    BtVhci,
    /// `nexum-bthost` (zero-`bluetooth.ko` pure-Rust Classic BR/EDR host AFTER opening USB, SCO ISO,
    /// pre-bound control/audio Unix sockets, and device store). Kills `chmod`/`fchmod`/`fchmodat`
    /// (preventing Landlock permission-weakening bypass) and kills `socket`/`connect`/`bind`/`listen`
    /// while permitting `accept`/`accept4` on pre-bound sockets and usbfs `ioctl`.
    BtHost,
    /// `nexum-ble` (Travel Mode kernel-free BLE HID host after opening USB/uhid/firmware/bonds).
    /// Zero sockets allowed: kills `socket`, `connect`, `bind`, `listen`, `accept`, `accept4`,
    /// plus `execve`, `execveat`, `fork`, `vfork`, `ptrace`, `mount`, `bpf`, `io_uring_setup`.
    BleHost,
    /// `nexum-eth` (USB CDC-ECM Gigabit Ethernet driver after opening USB device, TAP `eth-rs0`,
    /// and `/run/nexum-eth/control.sock`). Allows usbfs/TAP `ioctl`, Unix control socket, and
    /// Landlock-confined writes in `/run/nexum-eth`. Kills `execve`, `fork`, `ptrace`, `bpf`, etc.
    EthUsb,
}

/// Disable core dumps and ptrace attachment (`PR_SET_DUMPABLE = 0`).
pub fn harden_process_dumpable() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Drop all Linux capabilities (`Effective`, `Permitted`, `Inheritable`, `Ambient`, and `Bounding` set).
/// Used by `nexum-netd --worker` after inheriting pre-opened packet/ICMPv6 sockets.
#[cfg(target_os = "linux")]
pub fn drop_all_capabilities() -> Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAPBSET_DROP: libc::c_int = 24;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

    unsafe {
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        for cap in 0..64 {
            let _ = libc::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
        let hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        let rc = libc::syscall(libc::SYS_capset, &hdr, data.as_ptr());
        if rc != 0 {
            bail!(
                "capset(0) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

/// Retain ONLY `CAP_NET_ADMIN` (cap 12) in effective/permitted and drop `CAP_NET_RAW` + everything else.
/// Used by `nexum-netd` supervisor immediately after opening packet sockets and handing them to the worker.
#[cfg(target_os = "linux")]
pub fn drop_to_net_admin_only() -> Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const CAP_NET_ADMIN: u32 = 12;
    const PR_CAPBSET_DROP: libc::c_int = 24;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

    unsafe {
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        for cap in 0..64 {
            if cap != CAP_NET_ADMIN as libc::c_ulong {
                let _ = libc::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
            }
        }
        let mask = 1u32 << CAP_NET_ADMIN;
        let hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapData {
                effective: mask,
                permitted: mask,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        let rc = libc::syscall(libc::SYS_capset, &hdr, data.as_ptr());
        if rc != 0 {
            bail!(
                "capset(CAP_NET_ADMIN) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn drop_all_capabilities() -> Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn drop_to_net_admin_only() -> Result<()> {
    Ok(())
}

/// Apply Linux Landlock LSM filesystem confinement.
///
/// Passing an empty `allowed_paths` slice creates an **empty ruleset** that denies **100% of
/// filesystem access** (cannot open, execute, create, unlink, or list any path on the host).
#[cfg(target_os = "linux")]
pub fn apply_landlock(allowed_paths: &[(&Path, LandlockAccess)]) -> Result<u32> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RESTRICT_SELF_TSYNC: u32 = 1 << 3; // ABI v8+
    const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0; // ABI v6+

    // Access bits (Linux include/uapi/linux/landlock.h)
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13; // ABI v2+
    const FS_TRUNCATE: u64 = 1 << 14; // ABI v3+
    const FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5+

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let err = std::io::Error::last_os_error();
        // Fail closed: running without the filesystem sandbox must be an explicit decision, not
        // something a kernel without Landlock (or `lsm=` without it) silently causes.
        if std::env::var_os("NEXUM_ALLOW_NO_LANDLOCK").is_some_and(|v| v == "1") {
            warn!(err = %err, "Landlock LSM not available; continuing WITHOUT Landlock (NEXUM_ALLOW_NO_LANDLOCK=1)");
            return Ok(0);
        }
        bail!(
            "Landlock LSM is not available on this kernel ({err}); refusing to run unconfined. \
             Enable Landlock (lsm=...,landlock) or set NEXUM_ALLOW_NO_LANDLOCK=1 to override."
        );
    }
    let abi = abi as u32;

    let mut handled: u64 = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        handled |= FS_REFER;
    }
    if abi >= 3 {
        handled |= FS_TRUNCATE;
    }
    if abi >= 5 {
        handled |= FS_IOCTL_DEV;
    }

    // ABI v6+ scopes: block connecting to abstract Unix domain sockets created outside this
    // Landlock domain (critical for daemons sharing the host network namespace like nexum-wifi/eth).
    let scoped = if abi >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
    } else {
        0
    };
    let attr = RulesetAttr {
        handled_access_fs: handled,
        handled_access_net: 0,
        scoped,
    };
    let attr_size = if abi >= 6 {
        std::mem::size_of::<RulesetAttr>()
    } else if abi >= 4 {
        2 * std::mem::size_of::<u64>()
    } else {
        std::mem::size_of::<u64>()
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        bail!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let ruleset_fd = ruleset_fd as i32;

    for (path, access) in allowed_paths {
        let c_path = CString::new(path.as_os_str().as_bytes())?;
        let dir_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if dir_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            unsafe { libc::close(ruleset_fd) };
            bail!("Landlock open({}) failed: {err}", path.display());
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_fd, &mut st) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(dir_fd);
                libc::close(ruleset_fd);
            }
            bail!("Landlock fstat({}) failed: {err}", path.display());
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            unsafe {
                libc::close(dir_fd);
                libc::close(ruleset_fd);
            }
            bail!(
                "SECURITY: Refusing symlink in Landlock allowlist: {}",
                path.display()
            );
        }
        let is_dir = ftype == libc::S_IFDIR;
        let mut allowed = match access {
            LandlockAccess::ReadOnly => {
                if is_dir {
                    FS_READ_FILE | FS_READ_DIR
                } else {
                    FS_READ_FILE
                }
            }
            LandlockAccess::ReadWrite => {
                if is_dir {
                    let mut m = FS_READ_FILE
                        | FS_WRITE_FILE
                        | FS_READ_DIR
                        | FS_MAKE_SOCK
                        | FS_MAKE_REG
                        | FS_REMOVE_FILE;
                    if abi >= 2 {
                        m |= FS_REFER;
                    }
                    if abi >= 3 {
                        m |= FS_TRUNCATE;
                    }
                    m
                } else {
                    let mut m = FS_READ_FILE | FS_WRITE_FILE;
                    if abi >= 3 {
                        m |= FS_TRUNCATE;
                    }
                    m
                }
            }
        };
        allowed &= handled;
        let rule = PathBeneathAttr {
            allowed_access: allowed,
            parent_fd: dir_fd,
        };
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            )
        };
        unsafe { libc::close(dir_fd) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(ruleset_fd) };
            bail!("landlock_add_rule({}) failed: {err}", path.display());
        }
    }

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(ruleset_fd) };
        bail!("prctl(PR_SET_NO_NEW_PRIVS) failed: {err}");
    }

    // ABI v8+ LANDLOCK_RESTRICT_SELF_TSYNC atomically restricts EVERY thread in the process
    // (including pre-existing background threads like nusb's event thread) and propagates no_new_privs.
    let restrict_flags = if abi >= 8 {
        LANDLOCK_RESTRICT_SELF_TSYNC
    } else {
        if let Ok(status_txt) = std::fs::read_to_string("/proc/self/status")
            && let Some(threads) = status_txt
                .lines()
                .find_map(|l| l.strip_prefix("Threads:"))
                .and_then(|v| v.trim().parse::<u32>().ok())
            && threads > 1
        {
            warn!(
                abi,
                threads,
                "Applying per-thread Landlock on a multi-threaded process without ABI v8 TSYNC; pre-existing sibling threads remain unconfined"
            );
        }
        0u32
    };

    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, restrict_flags) };
    unsafe { libc::close(ruleset_fd) };
    if rc < 0 {
        bail!(
            "landlock_restrict_self(flags=0x{restrict_flags:x}) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    info!(
        abi,
        tsync = abi >= 8,
        abstract_unix_scoped = abi >= 6,
        allowed_paths = allowed_paths.len(),
        "Applied in-process Landlock LSM confinement"
    );
    Ok(abi)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock(_allowed_paths: &[(&Path, LandlockAccess)]) -> Result<u32> {
    Ok(0)
}

/// Install a strict x86_64 Seccomp-BPF syscall allowlist across all threads (`TSYNC`).
///
/// - Rejects non-x86_64 syscall ABIs (`SECCOMP_RET_KILL_PROCESS`).
/// - Immediately kills (`SECCOMP_RET_KILL_PROCESS`) on dangerous syscalls (`execve`, `execveat`,
///   `fork`, `vfork`, `ptrace`, `mount`, `bpf`, `io_uring_setup`, `userfaultfd`, `keyctl`, etc.).
/// - Allows only the tight per-profile syscall set.
/// - Returns `EPERM` for any other unlisted syscall.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn apply_seccomp(profile: SeccompProfile) -> Result<()> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_ALU: u16 = 0x04;
    const BPF_AND: u16 = 0x50;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JGE: u16 = 0x30;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0000 | (libc::ENOSYS as u32);
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    // `clone(flags, ...)` argument filters: forbid namespaces, ptrace, untraced; require thread bits.
    // CLONE_NEWNS(0x20000) | CLONE_PTRACE(0x2000) | CLONE_UNTRACED(0x800000) |
    // CLONE_NEWCGROUP(0x2000000) | CLONE_NEWUTS(0x4000000) | CLONE_NEWIPC(0x8000000) |
    // CLONE_NEWUSER(0x10000000) | CLONE_NEWPID(0x20000000) | CLONE_NEWNET(0x40000000)
    const CLONE_FORBIDDEN_MASK: u32 = 0x7e82_2000;
    // CLONE_VM(0x100) | CLONE_SIGHAND(0x800) | CLONE_THREAD(0x10000)
    const CLONE_REQUIRED_THREAD_MASK: u32 = 0x0001_0900;
    const PROT_EXEC_BIT: u32 = 0x4;

    const SYS_SECCOMP: libc::c_long = 317;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;

    // Always KILL on these dangerous syscalls (x86_64 numbers)
    let mut kill_nrs: Vec<u32> = vec![
        57,  // fork
        58,  // vfork
        59,  // execve
        101, // ptrace
        105, // setuid
        106, // setgid
        113, // setreuid
        114, // setregid
        117, // setresuid
        119, // setresgid
        126, // capset
        155, // pivot_root
        161, // chroot
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        175, // init_module
        176, // delete_module
        246, // kexec_load
        250, // keyctl
        272, // unshare
        308, // setns
        310, // process_vm_readv
        311, // process_vm_writev
        313, // finit_module
        320, // kexec_file_load
        321, // bpf
        322, // execveat
        323, // userfaultfd
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ];

    // Minimal common runtime syscalls for Tokio / Rust std.
    // Note: mmap(9) and mprotect(10) are validated by the PROT_EXEC argument guard below;
    // sendmsg(46)/recvmsg(47) are added only to profiles that need ancillary/datagram socket ops
    // (blocking SCM_RIGHTS device-FD exfiltration in WifiVfio/EthUsb/BleHost).
    let mut allow_nrs: Vec<u32> = vec![
        0,   // read
        1,   // write
        3,   // close
        5,   // fstat
        7,   // poll
        11,  // munmap
        12,  // brk
        13,  // rt_sigaction
        14,  // rt_sigprocmask
        15,  // rt_sigreturn
        19,  // readv
        20,  // writev
        24,  // sched_yield
        25,  // mremap
        28,  // madvise
        35,  // nanosleep
        39,  // getpid
        44,  // sendto
        45,  // recvfrom
        48,  // shutdown
        51,  // getsockname
        52,  // getpeername
        54,  // setsockopt
        55,  // getsockopt
        60,  // exit
        72,  // fcntl
        96,  // gettimeofday
        102, // getuid
        104, // getgid
        107, // geteuid
        108, // getegid
        131, // sigaltstack
        186, // gettid
        202, // futex
        204, // sched_getaffinity
        219, // restart_syscall
        228, // clock_gettime
        230, // clock_nanosleep
        231, // exit_group
        232, // epoll_wait
        233, // epoll_ctl
        271, // ppoll
        281, // epoll_pwait
        283, // timerfd_create
        286, // timerfd_settime
        287, // timerfd_gettime
        290, // eventfd2
        291, // epoll_create1
        318, // getrandom
        334, // rseq
        441, // epoll_pwait2
    ];

    let allow_filtered_thread_clone = matches!(
        profile,
        SeccompProfile::WifiVfio
            | SeccompProfile::BtVhci
            | SeccompProfile::BtHost
            | SeccompProfile::BleHost
            | SeccompProfile::EthUsb
    );

    match profile {
        SeccompProfile::NetWorkerStrict => {
            // Worker is single-threaded with pre-opened sockets & zero FS access:
            // KILL ioctl/open/openat/openat2/socket/connect/bind/accept/clone/clone3 too!
            kill_nrs.extend_from_slice(&[
                2,   // open
                16,  // ioctl
                41,  // socket
                42,  // connect
                43,  // accept
                49,  // bind
                50,  // listen
                54,  // setsockopt (no filter detach / PACKET_MR_PROMISC / ICMP6_FILTER reset)
                56,  // clone
                257, // openat
                288, // accept4
                435, // clone3
                437, // openat2
            ]);
            allow_nrs.extend_from_slice(&[
                47, // recvmsg (ICMPv6 IPV6_HOPLIMIT cmsg)
            ]);
        }
        SeccompProfile::DnsResolver => {
            // Single-threaded Tokio resolver: needs outbound sockets (DoT/DoH/Split-DNS) & accept4
            // (control.sock). KILL filesystem open/unlink/rename/chmod/chown AND clone/clone3!
            kill_nrs.extend_from_slice(&[
                2,   // open
                56,  // clone
                82,  // rename
                87,  // unlink
                90,  // chmod
                92,  // chown
                257, // openat
                263, // unlinkat
                264, // renameat
                316, // renameat2
                435, // clone3
                437, // openat2
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (FIONBIO on sockets)
                41,  // socket
                42,  // connect
                43,  // accept
                46,  // sendmsg
                47,  // recvmsg
                49,  // bind
                50,  // listen
                53,  // socketpair
                262, // newfstatat
                288, // accept4
                293, // pipe2
                332, // statx
            ]);
        }
        SeccompProfile::NetSupervisor => {
            // Single-threaded supervisor AFTER spawning --worker and dropping CAP_NET_RAW:
            // uses rtnetlink + Unix control sockets only. KILL clone/clone3 too!
            kill_nrs.extend_from_slice(&[
                56,  // clone
                435, // clone3
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (FIONBIO on sockets)
                41,  // socket
                42,  // connect
                43,  // accept
                46,  // sendmsg (rtnetlink)
                47,  // recvmsg (rtnetlink)
                49,  // bind
                50,  // listen
                53,  // socketpair
                61,  // wait4 (reap worker on shutdown)
                87,  // unlink (clean up control.sock)
                257, // openat (confined by Landlock to /run/nexum-netd & /run/nexum-dnsd)
                262, // newfstatat
                263, // unlinkat
                288, // accept4
                293, // pipe2
                332, // statx
            ]);
        }
        SeccompProfile::WifiVfio => {
            // VT-d VFIO Wi-Fi daemon AFTER opening /dev/vfio/*, /dev/net/tun, firmware, and pre-bound control.sock:
            // Landlock restricts filesystem ops strictly to /run/nexum-wifi & /var/lib/nexum-wifi.
            // Kills socket/connect/bind/listen & chmod* (all files created via O_CREAT|O_EXCL mode 0600).
            // clone3 returns ENOSYS so thread creation falls back to argument-filtered clone (thread-only, no namespaces).
            kill_nrs.extend_from_slice(&[
                41,  // socket
                42,  // connect
                46,  // sendmsg (no SCM_RIGHTS exfiltration of /dev/vfio or /dev/net/tun)
                49,  // bind
                50,  // listen
                90,  // chmod
                91,  // fchmod
                268, // fchmodat
                307, // sendmmsg (also carries msghdr.msg_control / SCM_RIGHTS!)
                452, // fchmodat2
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (VFIO DMA/IRQ/reset & TAP)
                17,  // pread64 (PCI config space on VFIO device fd)
                18,  // pwrite64 (PCI config space on VFIO device fd)
                43,  // accept (pre-bound control.sock)
                53,  // socketpair
                74,  // fsync (atomic profiles.json durability)
                82,  // rename (atomic status.json & profiles.json)
                87,  // unlink
                218, // set_tid_address
                257, // openat (confined by Landlock)
                262, // newfstatat
                263, // unlinkat
                264, // renameat
                273, // set_robust_list
                288, // accept4 (pre-bound control.sock)
                293, // pipe2
                316, // renameat2
                332, // statx
            ]);
        }
        SeccompProfile::BtVhci => {
            // USB Bluetooth + HCI/L2CAP firewall AFTER opening USB device, /dev/vhci, firmware, pre-bound control.sock:
            // Landlock restricts filesystem ops strictly to /run/nexum-bt & /var/lib/nexum-bt.
            // Kills socket/connect/bind/listen & chmod* post-sandbox.
            kill_nrs.extend_from_slice(&[
                41,  // socket
                42,  // connect
                46,  // sendmsg (no SCM_RIGHTS exfiltration of /dev/vhci or usbfs FD)
                49,  // bind
                50,  // listen
                90,  // chmod
                91,  // fchmod
                268, // fchmodat
                307, // sendmmsg
                452, // fchmodat2
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (USBDEVFS_* on pre-opened usbfs FD + FIONBIO)
                43,  // accept (pre-bound control.sock)
                53,  // socketpair
                74,  // fsync
                82,  // rename (atomic allowlist.txt)
                87,  // unlink
                218, // set_tid_address
                257, // openat (confined by Landlock)
                262, // newfstatat
                263, // unlinkat
                264, // renameat
                273, // set_robust_list
                288, // accept4 (pre-bound control.sock)
                293, // pipe2
                316, // renameat2
                332, // statx
            ]);
        }
        SeccompProfile::BtHost => {
            // Zero-bluetooth.ko Classic BR/EDR host AFTER opening USB, SCO ISO, pre-bound Unix
            // sockets, and store dir: kills chmod* (no Landlock mode bypass) & new socket/connect/bind!
            kill_nrs.extend_from_slice(&[
                41,  // socket
                42,  // connect
                46,  // sendmsg (no SCM_RIGHTS exfiltration of usbfs or /dev/uhid FD)
                49,  // bind
                50,  // listen
                90,  // chmod
                91,  // fchmod
                268, // fchmodat
                307, // sendmmsg
                452, // fchmodat2
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (USBDEVFS_* on pre-opened usbfs FDs)
                43,  // accept (pre-bound control/audio sockets)
                53,  // socketpair
                74,  // fsync
                82,  // rename
                87,  // unlink
                218, // set_tid_address
                257, // openat (confined by Landlock)
                262, // newfstatat
                263, // unlinkat
                264, // renameat
                273, // set_robust_list
                288, // accept4 (pre-bound control/audio sockets)
                293, // pipe2
                316, // renameat2
                332, // statx
            ]);
        }
        SeccompProfile::BleHost => {
            // Travel Mode kernel-free BLE HID host AFTER opening USB device, /dev/uhid, firmware, bonds:
            // ZERO sockets of any kind (matches systemd RestrictAddressFamilies=none) and kills chmod*!
            kill_nrs.extend_from_slice(&[
                41,  // socket
                42,  // connect
                43,  // accept
                46,  // sendmsg
                49,  // bind
                50,  // listen
                90,  // chmod
                91,  // fchmod
                268, // fchmodat
                288, // accept4
                307, // sendmmsg
                452, // fchmodat2
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (USBDEVFS_* on pre-opened usbfs FD)
                74,  // fsync
                82,  // rename (atomic status.json & bonds.json)
                87,  // unlink
                218, // set_tid_address
                257, // openat (confined by Landlock to /run/nexum-ble & /var/lib/nexum-ble)
                262, // newfstatat
                263, // unlinkat
                264, // renameat
                273, // set_robust_list
                293, // pipe2
                316, // renameat2
                332, // statx
            ]);
        }
        SeccompProfile::EthUsb => {
            // Pure-Rust USB CDC-NCM/ECM Ethernet driver AFTER opening usbfs FD, TAP eth-rs0, and pre-bound control.sock:
            // Never opens files post-sandbox (only unlinks control.sock on exit) -> kill open/openat/openat2 too,
            // guaranteeing filesystem isolation on ALL threads even on kernels with Landlock ABI < 8!
            kill_nrs.extend_from_slice(&[
                2,   // open
                41,  // socket
                42,  // connect
                46,  // sendmsg (no SCM_RIGHTS exfiltration of usbfs or /dev/net/tun)
                49,  // bind
                50,  // listen
                90,  // chmod
                91,  // fchmod
                257, // openat
                268, // fchmodat
                307, // sendmmsg
                437, // openat2
                452, // fchmodat2
            ]);
            allow_nrs.extend_from_slice(&[
                8,   // lseek
                16,  // ioctl (USBDEVFS_* on pre-opened usbfs FD + TUNSETCARRIER + FIONBIO)
                43,  // accept (pre-bound control.sock)
                53,  // socketpair
                87,  // unlink (clean up control.sock on exit)
                218, // set_tid_address
                262, // newfstatat
                263, // unlinkat
                273, // set_robust_list
                288, // accept4 (pre-bound control.sock)
                293, // pipe2
                332, // statx
            ]);
        }
    }

    kill_nrs.sort_unstable();
    kill_nrs.dedup();
    allow_nrs.sort_unstable();
    allow_nrs.dedup();
    // Ensure no overlap: kill wins
    allow_nrs.retain(|nr| !kill_nrs.contains(nr));

    let mut prog: Vec<SockFilter> = Vec::with_capacity(kill_nrs.len() + allow_nrs.len() + 32);
    // 0: load seccomp_data.arch (offset 4)
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    // 1: if arch == AUDIT_ARCH_X86_64 skip kill
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    // 2: wrong arch -> KILL_PROCESS
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // 3: load seccomp_data.nr (offset 0)
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // 4-5: kill x32 ABI syscalls (nr >= X32_SYSCALL_BIT) immediately
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JGE | BPF_K,
        jt: 0,
        jf: 1,
        k: X32_SYSCALL_BIT,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // Block B: mmap(9) and mprotect(10) — enforce W^X / no PROT_EXEC (args[2] at offsets 32..36).
    // On fallthrough (nr != 9 && nr != 10), accumulator A still holds nr.
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1, // jump to LD args[2]_lo
        jf: 0,
        k: 9, // mmap
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0, // fall into LD args[2]_lo
        jf: 6, // skip the 6-instruction prot check block
        k: 10, // mprotect
    });
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 32, // args[2] low 32 bits (prot)
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt: 2, // PROT_EXEC set -> RET KILL_PROCESS
        jf: 0,
        k: PROT_EXEC_BIT,
    });
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 36, // args[2] high 32 bits
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1, // high bits == 0 -> RET ALLOW
        jf: 0,
        k: 0,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    // Block C: For thread-spawning profiles, return ENOSYS on clone3(435) (forcing glibc/std to fall
    // back to clone(56)) and validate clone(56) flags (args[0] at offsets 16..20) to permit ONLY
    // in-process threads (CLONE_THREAD|CLONE_VM|CLONE_SIGHAND) and KILL fork/CLONE_NEW*/PTRACE!
    // On fallthrough (nr != 435 && nr != 56), accumulator A still holds nr.
    if allow_filtered_thread_clone {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: 435, // clone3
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_ENOSYS,
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0, // enter clone args[0] check
            jf: 8, // skip 8-instruction clone check block
            k: 56, // clone
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 20, // args[0] high 32 bits
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4, // non-zero high bits -> RET KILL_PROCESS
            k: 0,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] low 32 bits (flags)
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 2, // any CLONE_NEW*/PTRACE/UNTRACED -> RET KILL_PROCESS
            jf: 0,
            k: CLONE_FORBIDDEN_MASK,
        });
        prog.push(SockFilter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: CLONE_REQUIRED_THREAD_MASK,
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1, // has CLONE_THREAD|CLONE_VM|CLONE_SIGHAND -> RET ALLOW
            jf: 0,
            k: CLONE_REQUIRED_THREAD_MASK,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }

    let kill_checks_start = prog.len();
    let allow_checks_start = kill_checks_start + kill_nrs.len();
    let ret_eperm_idx = allow_checks_start + allow_nrs.len();
    let ret_kill_idx = ret_eperm_idx + 1;
    let ret_allow_idx = ret_eperm_idx + 2;

    if ret_allow_idx - kill_checks_start > u8::MAX as usize {
        bail!(
            "Seccomp BPF jump offset exceeds u8::MAX ({})",
            ret_allow_idx - kill_checks_start
        );
    }

    for (i, &nr) in kill_nrs.iter().enumerate() {
        let cur = kill_checks_start + i;
        let jt = (ret_kill_idx - cur - 1) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf: 0,
            k: nr,
        });
    }
    for (i, &nr) in allow_nrs.iter().enumerate() {
        let cur = allow_checks_start + i;
        let jt = (ret_allow_idx - cur - 1) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf: 0,
            k: nr,
        });
    }

    // Default: EPERM
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    // Kill target
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // Allow target
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        bail!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::syscall(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &fprog as *const SockFprog,
        )
    };
    if rc != 0 {
        bail!(
            "seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    info!(
        ?profile,
        allowed = allow_nrs.len(),
        killed = kill_nrs.len(),
        "Installed strict in-process x86_64 Seccomp-BPF allowlist (TSYNC)"
    );
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub fn apply_seccomp(profile: SeccompProfile) -> Result<()> {
    if std::env::var_os("NEXUM_ALLOW_NO_SECCOMP").is_some_and(|v| v == "1") {
        warn!(?profile, "Seccomp-BPF not implemented for this Linux arch; continuing WITHOUT seccomp (NEXUM_ALLOW_NO_SECCOMP=1)");
        return Ok(());
    }
    bail!(
        "In-process Seccomp-BPF is only implemented for x86_64 Linux; refusing to run {profile:?} unconfined. \
         Set NEXUM_ALLOW_NO_SECCOMP=1 to override."
    );
}

#[cfg(not(target_os = "linux"))]
pub fn apply_seccomp(_profile: SeccompProfile) -> Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn landlock_and_seccomp_profiles_enforce_fs_execve_x32_and_ble_socket_kills() {
        // Test 1: Fork child, apply empty Landlock, verify open("/etc/passwd") -> EACCES
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            if let Ok(abi) = apply_landlock(&[])
                && abi > 0
            {
                let res = std::fs::File::open("/etc/passwd");
                assert!(res.is_err(), "empty Landlock must deny /etc/passwd");
            }
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

        // Test 2: NetWorkerStrict kills execve with SIGSYS
        let pid2 = unsafe { libc::fork() };
        assert!(pid2 >= 0);
        if pid2 == 0 {
            let _ = apply_seccomp(SeccompProfile::NetWorkerStrict);
            let prog = std::ffi::CString::new("/bin/true").unwrap();
            let argv = [prog.as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null()];
            unsafe { libc::execve(prog.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            unsafe { libc::_exit(99) };
        }
        let mut status2 = 0;
        unsafe { libc::waitpid(pid2, &mut status2, 0) };
        assert!(
            libc::WIFSIGNALED(status2) && libc::WTERMSIG(status2) == libc::SIGSYS,
            "execve under NetWorkerStrict must be killed with SIGSYS (status={status2})"
        );

        // Test 3: DnsResolver kills x32 ABI syscall (nr | 0x40000000) with SIGSYS
        let pid3 = unsafe { libc::fork() };
        assert!(pid3 >= 0);
        if pid3 == 0 {
            let _ = apply_seccomp(SeccompProfile::DnsResolver);
            unsafe { libc::syscall(0x4000_0000 | 39) };
            unsafe { libc::_exit(99) };
        }
        let mut status3 = 0;
        unsafe { libc::waitpid(pid3, &mut status3, 0) };
        assert!(
            libc::WIFSIGNALED(status3) && libc::WTERMSIG(status3) == libc::SIGSYS,
            "x32 syscall bit must be killed with SIGSYS (status={status3})"
        );

        // Test 3b: NetWorkerStrict kills setsockopt() with SIGSYS (inherited socket filters stay put)
        let pid3b = unsafe { libc::fork() };
        assert!(pid3b >= 0);
        if pid3b == 0 {
            let _ = apply_seccomp(SeccompProfile::NetWorkerStrict);
            let one: libc::c_int = 1;
            unsafe {
                libc::setsockopt(
                    0,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            unsafe { libc::_exit(99) };
        }
        let mut status3b = 0;
        unsafe { libc::waitpid(pid3b, &mut status3b, 0) };
        assert!(
            libc::WIFSIGNALED(status3b) && libc::WTERMSIG(status3b) == libc::SIGSYS,
            "setsockopt under NetWorkerStrict must be killed with SIGSYS (status={status3b})"
        );

        // Test 4: BleHost kills socket() with SIGSYS (zero networking)
        let pid4 = unsafe { libc::fork() };
        assert!(pid4 >= 0);
        if pid4 == 0 {
            let _ = apply_seccomp(SeccompProfile::BleHost);
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            unsafe { libc::_exit(99) };
        }
        let mut status4 = 0;
        unsafe { libc::waitpid(pid4, &mut status4, 0) };
        assert!(
            libc::WIFSIGNALED(status4) && libc::WTERMSIG(status4) == libc::SIGSYS,
            "socket() under BleHost must be killed with SIGSYS (status={status4})"
        );

        // Test 5: WifiVfio, BtVhci, BtHost, and EthUsb all install cleanly & kill execve with SIGSYS
        for prof in [
            SeccompProfile::WifiVfio,
            SeccompProfile::BtVhci,
            SeccompProfile::BtHost,
            SeccompProfile::EthUsb,
        ] {
            let pid5 = unsafe { libc::fork() };
            assert!(pid5 >= 0);
            if pid5 == 0 {
                apply_seccomp(prof).expect("seccomp install");
                let prog = std::ffi::CString::new("/bin/true").unwrap();
                let argv = [prog.as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null()];
                unsafe { libc::execve(prog.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
                unsafe { libc::_exit(99) };
            }
            let mut status5 = 0;
            unsafe { libc::waitpid(pid5, &mut status5, 0) };
            assert!(
                libc::WIFSIGNALED(status5) && libc::WTERMSIG(status5) == libc::SIGSYS,
                "execve under {prof:?} must be killed with SIGSYS (status={status5})"
            );
        }

        // Test 6: WifiVfio, BtVhci, BtHost, BleHost, and EthUsb all explicitly kill socket() and chmod() with SIGSYS
        for prof in [
            SeccompProfile::WifiVfio,
            SeccompProfile::BtVhci,
            SeccompProfile::BtHost,
            SeccompProfile::BleHost,
            SeccompProfile::EthUsb,
        ] {
            for kill_chmod in [false, true] {
                let pid6 = unsafe { libc::fork() };
                assert!(pid6 >= 0);
                if pid6 == 0 {
                    apply_seccomp(prof).expect("seccomp install");
                    if kill_chmod {
                        let p = std::ffi::CString::new("/tmp/nonexistent").unwrap();
                        unsafe { libc::chmod(p.as_ptr(), 0o600) };
                    } else {
                        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
                    }
                    unsafe { libc::_exit(99) };
                }
                let mut status6 = 0;
                unsafe { libc::waitpid(pid6, &mut status6, 0) };
                assert!(
                    libc::WIFSIGNALED(status6) && libc::WTERMSIG(status6) == libc::SIGSYS,
                    "{prof:?} must kill {} with SIGSYS (status={status6})",
                    if kill_chmod { "chmod" } else { "socket" }
                );
            }
        }

        // Test 7: On Landlock ABI v8+, LANDLOCK_RESTRICT_SELF_TSYNC restricts pre-existing sibling threads too!
        let pid7 = unsafe { libc::fork() };
        assert!(pid7 >= 0);
        if pid7 == 0 {
            let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();
            let (tx_go, rx_go) = std::sync::mpsc::channel::<()>();
            let worker = std::thread::spawn(move || {
                let _ = tx_ready.send(());
                let _ = rx_go.recv();
                std::fs::File::open("/etc/passwd").is_err()
            });
            rx_ready.recv().unwrap();
            let abi = apply_landlock(&[]).expect("apply_landlock TSYNC");
            let _ = tx_go.send(());
            let sibling_blocked = worker.join().unwrap();
            if abi >= 8 {
                assert!(
                    sibling_blocked,
                    "Landlock ABI v8+ TSYNC must restrict pre-existing sibling threads"
                );
            }
            unsafe { libc::_exit(0) };
        }
        let mut status7 = 0;
        unsafe { libc::waitpid(pid7, &mut status7, 0) };
        assert!(libc::WIFEXITED(status7) && libc::WEXITSTATUS(status7) == 0);

        // Test 8: clone3 -> ENOSYS fallback lets std::thread::spawn work under WifiVfio, while
        // fork via clone(SIGCHLD), namespace via clone(CLONE_NEWUSER|SIGCHLD), and PROT_EXEC mmap
        // are all killed with SIGSYS; EthUsb also kills openat().
        let pid8a = unsafe { libc::fork() };
        assert!(pid8a >= 0);
        if pid8a == 0 {
            apply_seccomp(SeccompProfile::WifiVfio).expect("WifiVfio seccomp");
            let h = std::thread::spawn(|| 42u32);
            assert_eq!(h.join().unwrap(), 42);
            unsafe { libc::_exit(0) };
        }
        let mut status8a = 0;
        unsafe { libc::waitpid(pid8a, &mut status8a, 0) };
        assert!(
            libc::WIFEXITED(status8a) && libc::WEXITSTATUS(status8a) == 0,
            "std::thread::spawn must succeed via clone3->ENOSYS->clone fallback (status={status8a})"
        );

        for case in 0..4u8 {
            let pid8b = unsafe { libc::fork() };
            assert!(pid8b >= 0);
            if pid8b == 0 {
                let prof = if case == 3 {
                    SeccompProfile::EthUsb
                } else {
                    SeccompProfile::WifiVfio
                };
                apply_seccomp(prof).expect("seccomp");
                match case {
                    0 => {
                        // fork bypass via raw clone(SIGCHLD, 0, ...)
                        unsafe {
                            libc::syscall(
                                libc::SYS_clone,
                                libc::SIGCHLD as libc::c_ulong,
                                0usize,
                                0usize,
                                0usize,
                                0usize,
                            );
                        }
                    }
                    1 => {
                        // user namespace bypass via raw clone(CLONE_NEWUSER | SIGCHLD, 0, ...)
                        unsafe {
                            libc::syscall(
                                libc::SYS_clone,
                                (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong,
                                0usize,
                                0usize,
                                0usize,
                                0usize,
                            );
                        }
                    }
                    2 => {
                        // RWX / PROT_EXEC mmap must be killed
                        unsafe {
                            libc::mmap(
                                std::ptr::null_mut(),
                                4096,
                                libc::PROT_READ | libc::PROT_EXEC,
                                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                                -1,
                                0,
                            );
                        }
                    }
                    _ => {
                        // EthUsb kills openat
                        let p = std::ffi::CString::new("/etc/passwd").unwrap();
                        unsafe { libc::openat(libc::AT_FDCWD, p.as_ptr(), libc::O_RDONLY) };
                    }
                }
                unsafe { libc::_exit(99) };
            }
            let mut status8b = 0;
            unsafe { libc::waitpid(pid8b, &mut status8b, 0) };
            assert!(
                libc::WIFSIGNALED(status8b) && libc::WTERMSIG(status8b) == libc::SIGSYS,
                "Seccomp kill case {case} must die with SIGSYS (status={status8b})"
            );
        }
    }
}
