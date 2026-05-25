/*
 * ransom_shield - eBPF Kernel Probe Module
 * Module 1: Kernel-Level System Call Monitoring
 *
 * Project: Ransom Shield - Intelligent Ransomware Detection
 *          through Real-Time Behavioral Analysis
 * College: LBS College of Engineering
 * Dept   : BTech Information Technology
 *
 * NOTE: rs_event_t is > 512 bytes so it cannot live on the BPF stack.
 *       We use a BPF_PERCPU_ARRAY as a per-CPU scratch buffer instead.
 */

#include <uapi/linux/ptrace.h>
#include <uapi/linux/in.h>
#include <uapi/linux/in6.h>
#include <uapi/linux/socket.h>

#ifndef O_WRONLY
#define O_WRONLY        00000001
#define O_RDWR          00000002
#define O_CREAT         00000100
#define O_TRUNC         00001000
#endif
#ifndef PROT_WRITE
#define PROT_WRITE      0x2
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS   0x20
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD    0x00010000
#endif

#define PATH_LEN  256
#define COMM_LEN   16

enum event_type {
    EVT_OPEN      = 1,
    EVT_WRITE     = 2,
    EVT_RENAME    = 3,
    EVT_UNLINK    = 4,
    EVT_CONNECT   = 5,
    EVT_TRUNCATE  = 6,
    EVT_CHMOD     = 7,
    EVT_MMAP      = 8,
    EVT_SENDFILE  = 9,
    EVT_CLONE     = 10,
    EVT_KILL      = 11,
};

struct rs_event_t {
    u32  pid;
    u32  uid;
    u32  ppid;
    u32  event_type;
    char comm[COMM_LEN];
    char path_src[PATH_LEN];
    char path_dst[PATH_LEN];
    u64  bytes_written;
    int  open_flags;
    u32  dst_ip4;
    u16  dst_port;
    u8   ip_version;
    u32  chmod_mode;
    u64  mmap_len;
    u32  target_pid;
    int  kill_sig;
    u64  ts_ns;
};

BPF_PERF_OUTPUT(rs_events);
BPF_PERCPU_ARRAY(rs_scratch, struct rs_event_t, 1);
BPF_HASH(write_total,       u32, u64);
BPF_HASH(stash_open_path,   u64, u64);
BPF_HASH(stash_open_flags,  u64, int);
BPF_HASH(stash_write_count, u64, u64);
BPF_HASH(stash_write_fd,    u64, int);
BPF_HASH(stash_pwrite_count, u64, u64);
BPF_HASH(stash_pwrite_fd,   u64, int);
BPF_HASH(stash_close_fd,    u64, int);
BPF_HASH(stash_trunc_path,  u64, u64);
BPF_HASH(stash_chmod_path,  u64, u64);
BPF_HASH(stash_chmod_mode,  u64, u32);

struct fd_key_t {
    u32 pid;
    int fd;
};

struct path_value_t {
    char path[PATH_LEN];
};

BPF_HASH(fd_paths, struct fd_key_t, struct path_value_t);

static __always_inline struct rs_event_t *rs_get_event(u32 type) {
    u32 key = 0;
    struct rs_event_t *ev = rs_scratch.lookup(&key);
    if (!ev) return NULL;
    __builtin_memset(ev, 0, sizeof(*ev));
    u64 id        = bpf_get_current_pid_tgid();
    ev->pid        = id >> 32;
    ev->uid        = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev->event_type = type;
    ev->ts_ns      = bpf_ktime_get_ns();
    bpf_get_current_comm(ev->comm, COMM_LEN);
    return ev;
}

/* openat */
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    int flags = args->flags;
    if (!(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC))) return 0;
    u64 id  = bpf_get_current_pid_tgid();
    u64 ptr = (u64)args->filename;
    stash_open_path.update(&id, &ptr);
    stash_open_flags.update(&id, &flags);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 *pp = stash_open_path.lookup(&id);
    int *fp = stash_open_flags.lookup(&id);
    if (!pp || !fp) return 0;
    stash_open_path.delete(&id);
    stash_open_flags.delete(&id);
    if (args->ret < 0) return 0;
    int fd = (int)args->ret;
    u32 pid = id >> 32;
    struct fd_key_t key = {};
    struct path_value_t val = {};
    key.pid = pid;
    key.fd = fd;
    bpf_probe_read_user_str(val.path, PATH_LEN, (void *)*pp);
    fd_paths.update(&key, &val);

    struct rs_event_t *ev = rs_get_event(EVT_OPEN);
    if (!ev) return 0;
    ev->open_flags = *fp;
    __builtin_memcpy(ev->path_src, val.path, PATH_LEN);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* write */
#define WRITE_BURST_BYTES (512 * 1024ULL)
TRACEPOINT_PROBE(syscalls, sys_enter_write) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 cnt = (u64)args->count;
    int fd  = (int)args->fd;
    stash_write_count.update(&id, &cnt);
    stash_write_fd.update(&id, &fd);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_write) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 *sc = stash_write_count.lookup(&id);
    int *fdp = stash_write_fd.lookup(&id);
    if (!sc) return 0;
    int fd = fdp ? *fdp : -1;
    stash_write_count.delete(&id);
    stash_write_fd.delete(&id);
    long ret = args->ret;
    if (ret <= 0) return 0;
    u32 pid    = id >> 32;
    u64 n      = (u64)ret;
    u64 *total = write_total.lookup(&pid);
    u64  newt  = total ? *total + n : n;
    write_total.update(&pid, &newt);
    if (newt / WRITE_BURST_BYTES != (newt - n) / WRITE_BURST_BYTES) {
        struct rs_event_t *ev = rs_get_event(EVT_WRITE);
        if (!ev) return 0;
        ev->bytes_written = newt;
        if (fd >= 0) {
            struct fd_key_t key = {};
            key.pid = pid;
            key.fd = fd;
            struct path_value_t *val = fd_paths.lookup(&key);
            if (val) {
                __builtin_memcpy(ev->path_src, val->path, PATH_LEN);
            }
        }
        rs_events.perf_submit(args, ev, sizeof(*ev));
    }
    return 0;
}

/* pwrite64 */
TRACEPOINT_PROBE(syscalls, sys_enter_pwrite64) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 cnt = (u64)args->count;
    int fd  = (int)args->fd;
    stash_pwrite_count.update(&id, &cnt);
    stash_pwrite_fd.update(&id, &fd);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_pwrite64) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 *sc = stash_pwrite_count.lookup(&id);
    int *fdp = stash_pwrite_fd.lookup(&id);
    if (!sc) return 0;
    int fd = fdp ? *fdp : -1;
    stash_pwrite_count.delete(&id);
    stash_pwrite_fd.delete(&id);
    long ret = args->ret;
    if (ret <= 0) return 0;
    u32 pid    = id >> 32;
    u64 n      = (u64)ret;
    u64 *total = write_total.lookup(&pid);
    u64  newt  = total ? *total + n : n;
    write_total.update(&pid, &newt);
    if (newt / WRITE_BURST_BYTES != (newt - n) / WRITE_BURST_BYTES) {
        struct rs_event_t *ev = rs_get_event(EVT_WRITE);
        if (!ev) return 0;
        ev->bytes_written = newt;
        if (fd >= 0) {
            struct fd_key_t key = {};
            key.pid = pid;
            key.fd = fd;
            struct path_value_t *val = fd_paths.lookup(&key);
            if (val) {
                __builtin_memcpy(ev->path_src, val->path, PATH_LEN);
            }
        }
        rs_events.perf_submit(args, ev, sizeof(*ev));
    }
    return 0;
}

/* close — remove stale fd-to-path entries */
TRACEPOINT_PROBE(syscalls, sys_enter_close) {
    u64 id = bpf_get_current_pid_tgid();
    int fd = (int)args->fd;
    stash_close_fd.update(&id, &fd);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_close) {
    u64 id = bpf_get_current_pid_tgid();
    int *fdp = stash_close_fd.lookup(&id);
    if (!fdp) return 0;
    int fd = *fdp;
    stash_close_fd.delete(&id);
    if (args->ret < 0) return 0;
    struct fd_key_t key = {};
    key.pid = id >> 32;
    key.fd = fd;
    fd_paths.delete(&key);
    return 0;
}

/* rename — used by Python/glibc on some kernels */
TRACEPOINT_PROBE(syscalls, sys_enter_rename) {
    struct rs_event_t *ev = rs_get_event(EVT_RENAME);
    if (!ev) return 0;
    bpf_probe_read_user_str(ev->path_src, PATH_LEN, (void *)args->oldname);
    bpf_probe_read_user_str(ev->path_dst, PATH_LEN, (void *)args->newname);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* renameat — used by Python/glibc on many kernels */
TRACEPOINT_PROBE(syscalls, sys_enter_renameat) {
    struct rs_event_t *ev = rs_get_event(EVT_RENAME);
    if (!ev) return 0;
    bpf_probe_read_user_str(ev->path_src, PATH_LEN, (void *)args->oldname);
    bpf_probe_read_user_str(ev->path_dst, PATH_LEN, (void *)args->newname);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* renameat2 — used by some C programs and newer glibc */
TRACEPOINT_PROBE(syscalls, sys_enter_renameat2) {
    struct rs_event_t *ev = rs_get_event(EVT_RENAME);
    if (!ev) return 0;
    bpf_probe_read_user_str(ev->path_src, PATH_LEN, (void *)args->oldname);
    bpf_probe_read_user_str(ev->path_dst, PATH_LEN, (void *)args->newname);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* unlinkat */
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    struct rs_event_t *ev = rs_get_event(EVT_UNLINK);
    if (!ev) return 0;
    bpf_probe_read_user_str(ev->path_src, PATH_LEN, (void *)args->pathname);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* connect */
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct sockaddr *sa = (struct sockaddr *)args->uservaddr;
    if (!sa) return 0;
    u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), &sa->sa_family);
    struct rs_event_t *ev = rs_get_event(EVT_CONNECT);
    if (!ev) return 0;
    if (family == AF_INET) {
        struct { u16 fam; u16 port; u32 addr; } sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), sa);
        ev->dst_ip4    = sin.addr;
        ev->dst_port   = __builtin_bswap16(sin.port);
        ev->ip_version = 4;
        rs_events.perf_submit(args, ev, sizeof(*ev));
    } else if (family == AF_INET6) {
        struct { u16 fam; u16 port; } sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), sa);
        ev->dst_port   = __builtin_bswap16(sin6.port);
        ev->ip_version = 6;
        rs_events.perf_submit(args, ev, sizeof(*ev));
    }
    return 0;
}

/* ftruncate */
TRACEPOINT_PROBE(syscalls, sys_enter_ftruncate) {
    struct rs_event_t *ev = rs_get_event(EVT_TRUNCATE);
    if (!ev) return 0;
    ev->bytes_written = (u64)args->length;
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* truncate (by path) */
TRACEPOINT_PROBE(syscalls, sys_enter_truncate) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 ptr = (u64)args->path;
    stash_trunc_path.update(&id, &ptr);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_truncate) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 *pp = stash_trunc_path.lookup(&id);
    if (!pp) return 0;
    stash_trunc_path.delete(&id);
    if (args->ret < 0) return 0;
    struct rs_event_t *ev = rs_get_event(EVT_TRUNCATE);
    if (!ev) return 0;
    bpf_probe_read_user_str(ev->path_src, PATH_LEN, (void *)*pp);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* fchmodat */
TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat) {
    u32 mode = (u32)args->mode;
    if (mode > 0444) return 0;
    u64 id  = bpf_get_current_pid_tgid();
    u64 ptr = (u64)args->filename;
    stash_chmod_path.update(&id, &ptr);
    stash_chmod_mode.update(&id, &mode);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_fchmodat) {
    u64 id  = bpf_get_current_pid_tgid();
    u64 *pp = stash_chmod_path.lookup(&id);
    u32 *mp = stash_chmod_mode.lookup(&id);
    if (!pp || !mp) return 0;
    stash_chmod_path.delete(&id);
    stash_chmod_mode.delete(&id);
    if (args->ret < 0) return 0;
    struct rs_event_t *ev = rs_get_event(EVT_CHMOD);
    if (!ev) return 0;
    ev->chmod_mode = *mp;
    bpf_probe_read_user_str(ev->path_src, PATH_LEN, (void *)*pp);
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* mmap — writable file-backed mapping */
TRACEPOINT_PROBE(syscalls, sys_enter_mmap) {
    if (!(args->prot & PROT_WRITE))  return 0;
    if (args->flags & MAP_ANONYMOUS) return 0;
    if ((int)args->fd < 0)           return 0;
    struct rs_event_t *ev = rs_get_event(EVT_MMAP);
    if (!ev) return 0;
    ev->mmap_len = (u64)args->len;
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* sendfile */
TRACEPOINT_PROBE(syscalls, sys_enter_sendfile64) {
    struct rs_event_t *ev = rs_get_event(EVT_SENDFILE);
    if (!ev) return 0;
    ev->bytes_written = (u64)args->count;
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* clone — new process only (skip thread creates) */
TRACEPOINT_PROBE(syscalls, sys_enter_clone) {
    if (args->clone_flags & CLONE_THREAD) return 0;
    struct rs_event_t *ev = rs_get_event(EVT_CLONE);
    if (!ev) return 0;
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* kill — termination signals to other processes */
TRACEPOINT_PROBE(syscalls, sys_enter_kill) {
    pid_t target = (pid_t)args->pid;
    int   sig    = (int)args->sig;
    u32   self   = bpf_get_current_pid_tgid() >> 32;
    if (target <= 0 || (u32)target == self) return 0;
    if (sig != 9 && sig != 15 && sig != 1)  return 0;
    struct rs_event_t *ev = rs_get_event(EVT_KILL);
    if (!ev) return 0;
    ev->target_pid = (u32)target;
    ev->kill_sig   = sig;
    rs_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}
