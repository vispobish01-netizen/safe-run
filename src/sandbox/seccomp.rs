//! Minimal zero-dependency seccomp-BPF guard blocking `TIOCSTI` and `TIOCLINUX`
//! terminal injection ioctls on kernels that still allow legacy `TIOCSTI`.

/// Returns `true` if the `TIOCSTI`/`TIOCLINUX` seccomp-BPF filter is supported
/// on this target architecture.
pub fn is_supported_arch() -> bool {
    cfg!(all(
        target_os = "linux",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
}

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn block_tiocsti() -> bool {
    #[repr(C)]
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
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

    // `seccomp_data` offsets on Linux ABI:
    //   0: nr (int)
    //   4: arch (u32)
    //  24: low 32 bits of args[1] (ioctl request cmd on little-endian 64-bit)
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG1_LOW: u32 = 24;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;

    const SYS_IOCTL: u32 = libc::SYS_ioctl as u32;
    const TIOCSTI: u32 = 0x5412;
    const TIOCLINUX: u32 = 0x541C;
    const RET_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    let filter = [
        // 0: load seccomp_data.arch
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        },
        // 1: if arch != AUDIT_ARCH -> jump to ALLOW (7)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: AUDIT_ARCH,
        },
        // 2: load seccomp_data.nr
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        },
        // 3: if nr != SYS_ioctl -> jump to ALLOW (7)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 3,
            k: SYS_IOCTL,
        },
        // 4: load low 32 bits of ioctl cmd (args[1])
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG1_LOW,
        },
        // 5: if cmd == TIOCSTI -> jump to EPERM (8)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: TIOCSTI,
        },
        // 6: if cmd == TIOCLINUX -> jump to EPERM (8)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: TIOCLINUX,
        },
        // 7: allow syscall
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 8: deny with EPERM
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: RET_EPERM,
        },
    ];

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // SAFETY: `PR_SET_NO_NEW_PRIVS` with arg 1 enables unprivileged seccomp filters
    // for the current process without affecting siblings or parent processes.
    let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp != 0 {
        return false;
    }

    // SAFETY: `prog` points to a valid, properly aligned 9-instruction classic BPF
    // filter living for the duration of the synchronous `prctl` syscall.
    let rc = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog, 0, 0) };
    rc == 0
}

#[cfg(not(all(
    target_os = "linux",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn block_tiocsti() -> bool {
    false
}
