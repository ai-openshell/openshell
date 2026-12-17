// SPDX-License-Identifier: Apache-2.0

// Boot-once BPF LSM for privileged (true guest root) VM sandboxes.
//
// Enforces three planes inside a hardened Linux 6.12+ VM kernel:
// 1. Shim seal: protects openshell-sandbox (guest PID 1 + launcher), its
//    /run/openshell superblock, its freezer cgroup, AF_VSOCK, init_net, and
//    the bpf() syscall itself against guest UID 0.
// 2. Workload filesystem_policy: enforces Landlock-style allowlists across
//    mounts, denies unlisted paths on the filesystems the workload started
//    with, and blocks read-write remount / shadow bypasses.
// 3. Workload telemetry: tracks task lineage in BPF_MAP_TYPE_TASK_STORAGE, and
//    streams kernel-sourced events over a BPF ringbuf.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;
typedef long long __s64;
typedef int pid_t;
typedef __u32 dev_t;
typedef __u16 umode_t;

#define EPERM 1
#define ENOMEM 12
#define EACCES 13
#define AF_UNIX 1
#define AF_VSOCK 40
#define O_ACCMODE 00000003
#define O_WRONLY 00000001
#define O_RDWR 00000002
#define O_CREAT 00000100
#define O_TRUNC 00001000
#define O_APPEND 00002000
#define MS_RDONLY 1UL
#define MS_REMOUNT 32UL
#define MS_BIND 4096UL
#define MS_MOVE 8192UL
#define MS_UNBINDABLE (1UL << 17)
#define MS_PRIVATE (1UL << 18)
#define MS_SLAVE (1UL << 19)
#define MS_SHARED (1UL << 20)
#define SB_NOUSER (1UL << 31)
#define S_PRIVATE (1U << 9)
#define CLONE_THREAD 0x00010000UL
#define CGROUP2_SUPER_MAGIC 0x63677270UL
#define PROC_SUPER_MAGIC 0x9fa0UL
#define SYSFS_MAGIC 0x62656572UL
#define S_IFMT 0170000U
#define S_IFDIR 0040000U
#define S_IFCHR 0020000U
#define S_IFBLK 0060000U
#define S_IFSOCK 0140000U

// Safe per-socket ioctls permitted on broker-injected init_net sockets.
#define FIONREAD 0x541BU
#define TIOCOUTQ 0x5411U
#define FIONBIO 0x5421U
#define FIOASYNC 0x5452U
#define SIOCATMARK 0x8905U
#define SIOCGSTAMP_OLD 0x8906U
#define SIOCGSTAMPNS_OLD 0x8907U
#define FIOSETOWN 0x8901U
#define SIOCSPGRP 0x8902U
#define FIOGETOWN 0x8903U
#define SIOCGPGRP 0x8904U

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_MAP_TYPE_TASK_STORAGE 29
#define BPF_F_NO_PREALLOC (1U << 0)
#define BPF_LOCAL_STORAGE_GET_F_CREATE (1ULL << 0)

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __always_inline inline __attribute__((always_inline))

// The verdict of earlier programs on this hook. Kernels with BPF LSM return
// value checks reject a program unless every return is provably in [-4095, 0],
// and the context value is unbounded, so an earlier denial becomes -EPERM.
static __always_inline int prior_verdict(unsigned long long raw) {
    return (int)raw != 0 ? -EPERM : 0;
}

// Minimal CO-RE kernel struct definitions (relocated against /sys/kernel/btf/vmlinux).
struct ns_common {
    unsigned int inum;
} __attribute__((preserve_access_index));

struct net {
    struct ns_common ns;
} __attribute__((preserve_access_index));

struct nsproxy {
    struct net *net_ns;
} __attribute__((preserve_access_index));

struct cred {
    struct { __u32 val; } euid;
    struct { __u32 val; } egid;
} __attribute__((preserve_access_index));

struct task_struct {
    const struct cred *cred;
    pid_t tgid;
    struct task_struct *real_parent;
    struct nsproxy *nsproxy;
} __attribute__((preserve_access_index));

struct super_block {
    dev_t s_dev;
    unsigned long s_magic;
    unsigned long s_flags;
} __attribute__((preserve_access_index));

struct inode {
    umode_t i_mode;
    dev_t i_rdev;
    unsigned int i_flags;
    struct super_block *i_sb;
    unsigned long i_ino;
} __attribute__((preserve_access_index));

struct dentry {
    struct dentry *d_parent;
    struct inode *d_inode;
    struct super_block *d_sb;
} __attribute__((preserve_access_index));

struct vfsmount {
    struct dentry *mnt_root;
    struct super_block *mnt_sb;
} __attribute__((preserve_access_index));

struct mount {
    struct mount *mnt_parent;
    struct dentry *mnt_mountpoint;
    struct vfsmount mnt;
} __attribute__((preserve_access_index));

struct path {
    struct vfsmount *mnt;
    struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
    struct path f_path;
    struct inode *f_inode;
    unsigned int f_flags;
    void *private_data;
} __attribute__((preserve_access_index));

typedef struct {
    struct net *net;
} __attribute__((preserve_access_index)) possible_net_t;

struct sock_common {
    possible_net_t skc_net;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct socket {
    struct sock *sk;
} __attribute__((preserve_access_index));

struct linux_binprm {
    struct file *file;
} __attribute__((preserve_access_index));

// BPF helpers (stable Linux UAPI helper IDs).
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *, __u32, const void *) = (void *)115;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static struct task_struct *(*bpf_get_current_task_btf)(void) = (void *)158;
static void *(*bpf_task_storage_get)(void *map, struct task_struct *task, void *value, __u64 flags) = (void *)156;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

#define CORE_READ(dst, ptr, field) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(ptr)->field))

// Frozen seal configuration populated once at startup before workload launch.
struct seal_config {
    __u32 active;
    __u32 shim_tgid;
    __u32 holder_tgid;
    __u32 runtime_sb_dev;
    __u32 runtime_root_dev;
    __u32 runtime_tls_dev;
    __u32 state_sb_dev;
    __u32 init_net_inum;
    __u64 freezer_cgroup_ino;
    __u32 cgroup_sb_dev;
    __u32 guest_parent_tgid;
    __u64 proc_sys_ino;
    __u64 proc_sysrq_ino;
    __u32 runtime_providers_dev;
    __u32 _pad;
};

struct policy_config {
    __u32 fs_enabled;
};

struct inode_key {
    __u32 dev;
    __u32 _pad;
    __u64 ino;
};

// Filesystem rule verdicts. FS_RULE_NONE means no rule covers the path.
#define FS_RULE_NONE 0U
#define FS_RULE_RW 1U
#define FS_RULE_RO 2U
#define FS_RULE_DENY 3U

// Upper bound on dentries and mounts visited per policy lookup.
#define FS_WALK_MAX 64

// Only shim setup may bypass filesystem policy. Both setup and exec must
// be protected against other tasks until the kernel commits credentials.
enum task_phase {
    SHIM_THREAD,
    SHIM_SETUP,
    SHIM_EXEC,
    WORKLOAD,
};

struct task_lineage {
    __u32 parent_tgid;
    enum task_phase phase;
};

// Telemetry event types streamed over telemetry_rb.
#define EVT_EXEC 1U
#define EVT_DENY_SEAL 2U
#define EVT_DENY_FS 3U
#define EVT_TASK_EXIT 5U

// Seal denial sub-reasons.
#define SEAL_REASON_BPF 1U
#define SEAL_REASON_PTRACE 2U
#define SEAL_REASON_PERF 3U
#define SEAL_REASON_KILL 4U
#define SEAL_REASON_RLIMIT 5U
#define SEAL_REASON_VSOCK 6U
#define SEAL_REASON_INIT_NET 7U
#define SEAL_REASON_RUNTIME_FS 8U
#define SEAL_REASON_FREEZER 9U
#define SEAL_REASON_MOUNT 10U
#define SEAL_REASON_LOCKDOWN 11U

struct telemetry_event {
    __u32 event_type;
    __u32 reason;
    __u32 pid;
    __u32 tgid;
    __u32 ppid;
    __u32 uid;
    __u32 euid;
    __u32 egid;
    __u32 dev;
    __u32 _pad;
    __u64 ino;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct seal_config);
} seal_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} shim_id SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct policy_config);
} policy_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct inode_key);
    __type(value, __u32);
} fs_rules SEC(".maps");

// Superblocks visible to the workload when the runtime started. Unlisted paths
// on these are denied; filesystems the workload mounts later are not.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} policy_sbs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, __u64);
    __type(value, __u8);
} socket_options SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} guest_devices SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, char[16]);
    __type(value, __u8);
} guest_fs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct task_lineage);
} task_meta SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} telemetry_rb SEC(".maps");

// Events that did not fit in telemetry_rb, counted per CPU so the runtime can
// report the loss instead of dropping events silently.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} telemetry_drops SEC(".maps");

static __always_inline const struct seal_config *get_seal_cfg(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&seal_cfg, &zero);
}

static __always_inline const struct policy_config *get_policy_cfg(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&policy_cfg, &zero);
}

static __always_inline int is_shim_tgid(const struct seal_config *cfg, __u32 tgid) {
    if (!cfg || tgid == 0) {
        return 0;
    }
    return tgid == cfg->shim_tgid;
}

static __always_inline int current_is_shim(const struct seal_config *cfg) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    return is_shim_tgid(cfg, tgid);
}

// Guest PID 1 and the shim's guest parent own teardown in a nested PID
// namespace. Protect exactly the same identities we exempt.
static __always_inline int is_guest_init_tgid(const struct seal_config *cfg, __u32 tgid) {
    return cfg->shim_tgid > 1 &&
           (tgid == 1 || (cfg->guest_parent_tgid != 0 && tgid == cfg->guest_parent_tgid));
}

// Only for hooks that exempt both the shim and guest init.
static __always_inline const struct seal_config *workload_seal(void) {
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active)
        return 0;
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    return is_shim_tgid(cfg, tgid) || is_guest_init_tgid(cfg, tgid) ? 0 : cfg;
}

static __always_inline int task_is_protected(const struct seal_config *cfg, struct task_struct *task) {
    if (!cfg || !task) {
        return 0;
    }
    pid_t tgid = 0;
    CORE_READ(tgid, task, tgid);
    if (is_shim_tgid(cfg, tgid) || is_guest_init_tgid(cfg, tgid) ||
        (cfg->holder_tgid != 0 && (__u32)tgid == cfg->holder_tgid)) {
        return 1;
    }
    struct task_lineage *meta = bpf_task_storage_get(&task_meta, task, 0, 0);
    return meta && (meta->phase == SHIM_SETUP || meta->phase == SHIM_EXEC);
}

static __always_inline struct task_lineage *current_lineage(void) {
    struct task_struct *cur = bpf_get_current_task_btf();
    return cur ? bpf_task_storage_get(&task_meta, cur, 0, 0) : 0;
}

static __always_inline int in_shim_setup(void) {
    struct task_lineage *meta = current_lineage();
    return meta && meta->phase == SHIM_SETUP;
}

static __always_inline __u32 real_parent_tgid(struct task_struct *task) {
    struct task_struct *parent = 0;
    pid_t tgid = 0;
    if (task && !CORE_READ(parent, task, real_parent) && parent)
        CORE_READ(tgid, parent, tgid);
    return tgid > 0 ? (__u32)tgid : 0;
}

// A hook can deny at several points. Keep one copy of the ring-buffer
// writer per program, off the successful access path.
static __attribute__((noinline)) void emit_event(__u32 event_type, __u32 reason, __u32 dev, __u64 ino) {
    struct telemetry_event *evt = bpf_ringbuf_reserve(&telemetry_rb, sizeof(*evt), 0);
    if (!evt) {
        __u32 zero = 0;
        __u64 *drops = bpf_map_lookup_elem(&telemetry_drops, &zero);
        if (drops) {
            __sync_fetch_and_add(drops, 1);
        }
        return;
    }
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    evt->event_type = event_type;
    evt->reason = reason;
    evt->pid = (__u32)pid_tgid;
    evt->tgid = (__u32)(pid_tgid >> 32);
    struct task_struct *task = bpf_get_current_task_btf();
    struct task_lineage *meta = task ? bpf_task_storage_get(&task_meta, task, 0, 0) : 0;
    evt->ppid = meta && meta->parent_tgid ? meta->parent_tgid : real_parent_tgid(task);
    evt->uid = (__u32)bpf_get_current_uid_gid();
    const struct cred *cred = 0;
    __u32 euid = ~0U, egid = ~0U;
    if (task && !CORE_READ(cred, task, cred) && cred) {
        CORE_READ(euid, cred, euid.val);
        CORE_READ(egid, cred, egid.val);
    }
    evt->euid = euid;
    evt->egid = egid;
    evt->dev = dev;
    evt->_pad = 0;
    evt->ino = ino;
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));
    bpf_ringbuf_submit(evt, 0);
}

static __always_inline __u32 current_net_inum(void) {
    struct task_struct *cur = bpf_get_current_task_btf();
    struct nsproxy *nsp = 0;
    struct net *net = 0;
    unsigned int inum = 0;
    if (!cur || CORE_READ(nsp, cur, nsproxy) || !nsp ||
        CORE_READ(net, nsp, net_ns) || !net || CORE_READ(inum, net, ns.inum))
        return 0;
    return inum;
}

static __always_inline unsigned long inode_number(struct inode *inode) {
    unsigned long ino = 0;
    if (inode)
        CORE_READ(ino, inode, i_ino);
    return ino;
}

static __always_inline int dentry_has_ino(struct dentry *dentry, __u64 ino) {
    struct inode *inode = 0;
    return dentry && !CORE_READ(inode, dentry, d_inode) && inode_number(inode) == ino;
}

static __always_inline int private_runtime_dev(const struct seal_config *cfg, dev_t dev) {
    return dev && (dev == cfg->runtime_sb_dev || dev == cfg->state_sb_dev);
}

static __always_inline int runtime_files_dev(const struct seal_config *cfg, dev_t dev) {
    return dev && (dev == cfg->runtime_tls_dev || dev == cfg->runtime_providers_dev);
}

static __always_inline int is_protected_runtime_dentry(
    const struct seal_config *cfg,
    struct dentry *dentry,
    int is_write,
    __u32 *out_dev,
    __u64 *out_ino
) {
    if (!cfg || !dentry) {
        return 0;
    }
    struct super_block *sb = 0;
    CORE_READ(sb, dentry, d_sb);
    if (!sb) {
        return 0;
    }
    dev_t s_dev = 0;
    unsigned long s_magic = 0;
    CORE_READ(s_dev, sb, s_dev);
    CORE_READ(s_magic, sb, s_magic);
    *out_dev = (__u32)s_dev;

    struct inode *inode = 0;
    CORE_READ(inode, dentry, d_inode);
    unsigned long ino = inode_number(inode);
    *out_ino = ino;

    // Block ALL access (reads and writes) to the runtime-private tmpfs
    // (/run/openshell) and Kata bootstrap state superblock (/.openshell/state)
    // so bootstrap secrets cannot be read via open_by_handle_at.
    if (private_runtime_dev(cfg, s_dev)) {
        return SEAL_REASON_RUNTIME_FS;
    }
    if (!is_write)
        return 0;
    if ((s_dev && s_dev == cfg->runtime_root_dev) || runtime_files_dev(cfg, s_dev)) {
        return SEAL_REASON_RUNTIME_FS;
    }
    // Block workload writes to sysfs (uevent_helper, device unbind, etc.).
    // cgroup2 under /sys/fs/cgroup has CGROUP2_SUPER_MAGIC and stays unaffected.
    if (s_magic == SYSFS_MAGIC) {
        return SEAL_REASON_RUNTIME_FS;
    }
    // Block workload writes to /proc/sys/* (core_pattern, modprobe, sysctls)
    // and /proc/sysrq-trigger while keeping /proc/<pid>/{uid_map,gid_map,...} writable.
    if (s_magic == PROC_SUPER_MAGIC) {
        if (cfg->proc_sysrq_ino != 0 && ino == cfg->proc_sysrq_ino) {
            return SEAL_REASON_RUNTIME_FS;
        }
        struct dentry *cur = dentry;
        for (int i = 0; cfg->proc_sys_ino && i < 8; i++) {
            if (dentry_has_ino(cur, cfg->proc_sys_ino))
                return SEAL_REASON_RUNTIME_FS;
            struct dentry *parent = 0;
            CORE_READ(parent, cur, d_parent);
            if (!parent || parent == cur)
                break;
            cur = parent;
        }
    }

    // Protect the runtime-owned workload freezer cgroup directory itself
    // (`openshell-workload`) and its direct control files (`cgroup.freeze`,
    // `cgroup.procs`, `cgroup.kill`, etc.), while allowing the workload's
    // cgroupns root directory (`openshell-workload/init`, S_IFDIR, e.g. for
    // `bwrap --ro-bind / /` remounting `/sys/fs/cgroup`) and everything under
    // `openshell-workload/init/*`.
    if (cfg->freezer_cgroup_ino != 0 && s_magic == CGROUP2_SUPER_MAGIC) {
        if (ino == cfg->freezer_cgroup_ino) {
            return SEAL_REASON_FREEZER;
        }
        umode_t mode = 0;
        if (inode) {
            CORE_READ(mode, inode, i_mode);
        }
        if ((mode & S_IFMT) != S_IFDIR) {
            struct dentry *parent = 0;
            CORE_READ(parent, dentry, d_parent);
            if (parent != dentry && dentry_has_ino(parent, cfg->freezer_cgroup_ino))
                return SEAL_REASON_FREEZER;
        }
    }
    return 0;
}

static __always_inline __u32 dentry_fs_rule(struct dentry *dentry, __u32 *matched_dev, __u64 *matched_ino) {
    struct inode *inode = 0;
    CORE_READ(inode, dentry, d_inode);
    if (!inode) {
        return FS_RULE_NONE;
    }
    struct super_block *sb = 0;
    CORE_READ(sb, dentry, d_sb);
    if (!sb) {
        return FS_RULE_NONE;
    }
    dev_t s_dev = 0;
    CORE_READ(s_dev, sb, s_dev);
    struct inode_key key = { .dev = s_dev, .ino = inode_number(inode) };
    __u32 *rule = bpf_map_lookup_elem(&fs_rules, &key);
    if (!rule) {
        return FS_RULE_NONE;
    }
    *matched_dev = key.dev;
    *matched_ino = key.ino;
    return *rule;
}

static __always_inline int on_policy_sb(struct dentry *dentry) {
    struct super_block *sb = 0;
    CORE_READ(sb, dentry, d_sb);
    if (!sb) {
        return 1;
    }
    dev_t s_dev = 0;
    CORE_READ(s_dev, sb, s_dev);
    __u32 key = (__u32)s_dev;
    return bpf_map_lookup_elem(&policy_sbs, &key) != 0;
}

// Pipes, sockets, and other kernel-internal inodes reopened through
// /proc/self/fd have no filesystem location. Landlock exempts them too.
static __always_inline int is_internal_dentry(struct dentry *dentry) {
    struct super_block *sb = 0;
    CORE_READ(sb, dentry, d_sb);
    if (sb) {
        unsigned long s_flags = 0;
        CORE_READ(s_flags, sb, s_flags);
        if (s_flags & SB_NOUSER) {
            return 1;
        }
    }
    struct inode *inode = 0;
    CORE_READ(inode, dentry, d_inode);
    if (inode) {
        unsigned int i_flags = 0;
        CORE_READ(i_flags, inode, i_flags);
        if (i_flags & S_PRIVATE) {
            return 1;
        }
    }
    return 0;
}

// Walk to the superblock root so bind mounts keep their source policy.
// Inode hooks have no mount and stop there. Path hooks can cross from a
// workload-created filesystem to the mountpoint whose policy it inherits.
static __always_inline __u32 lookup_fs_rule(
    struct mount *mnt, struct dentry *dentry, __u32 *matched_dev, __u64 *matched_ino
) {
    struct dentry *cur = dentry;
    for (int i = 0; i < FS_WALK_MAX; i++) {
        if (!cur) {
            return FS_RULE_NONE;
        }
        __u32 rule = dentry_fs_rule(cur, matched_dev, matched_ino);
        if (rule != FS_RULE_NONE) {
            return rule;
        }
        struct dentry *parent = 0;
        CORE_READ(parent, cur, d_parent);
        if (parent && parent != cur) {
            cur = parent;
            continue;
        }
        if (!mnt || on_policy_sb(cur)) {
            return FS_RULE_NONE;
        }
        struct dentry *mnt_root = 0;
        CORE_READ(mnt_root, mnt, mnt.mnt_root);
        if (cur != mnt_root) {
            return FS_RULE_NONE;
        }
        struct mount *up = 0;
        CORE_READ(up, mnt, mnt_parent);
        if (!up || up == mnt) {
            return FS_RULE_NONE;
        }
        CORE_READ(cur, mnt, mnt_mountpoint);
        mnt = up;
    }
    // At the walk bound, deny writes for inode hooks and all path access.
    return mnt ? FS_RULE_DENY : FS_RULE_RO;
}

static __always_inline __u32 lookup_path_rule(
    struct vfsmount *vfsmnt, struct dentry *dentry, __u32 *dev, __u64 *ino
) {
    if (!vfsmnt)
        return FS_RULE_NONE;
    struct mount *mnt =
        (struct mount *)((char *)vfsmnt - __builtin_preserve_field_info(((struct mount *)0)->mnt, 0));
    return lookup_fs_rule(mnt, dentry, dev, ino);
}

// Shared prologue for filesystem checks. Returns 1 when the caller is exempt,
// -EPERM on a seal violation, and 0 when workload filesystem policy applies.
static __always_inline int check_fs_seal(struct dentry *dentry, int is_write, __u32 *dev, __u64 *ino) {
    const struct seal_config *cfg = workload_seal();
    if (!cfg) {
        return 1;
    }
    int seal_reason = is_protected_runtime_dentry(cfg, dentry, is_write, dev, ino);
    if (seal_reason != 0) {
        emit_event(EVT_DENY_SEAL, (__u32)seal_reason, *dev, *ino);
        return -EPERM;
    }
    const struct policy_config *pcfg = get_policy_cfg();
    if (!pcfg || !pcfg->fs_enabled || in_shim_setup()) {
        return 1;
    }
    return 0;
}

// Explicit read-only and denied rules for inode hooks, which also see
// kernel-internal operations such as overlayfs copy-up.
static __always_inline int check_inode_write(struct dentry *dentry) {
    __u32 dev = 0;
    __u64 ino = 0;
    int ret = check_fs_seal(dentry, 1, &dev, &ino);
    if (ret != 0) {
        return ret < 0 ? ret : 0;
    }
    __u32 rule = lookup_fs_rule(0, dentry, &dev, &ino);
    if (rule == FS_RULE_DENY || rule == FS_RULE_RO) {
        emit_event(EVT_DENY_FS, rule, dev, ino);
        return -EACCES;
    }
    return 0;
}

// Allowlist check for path-based hooks: anything not granted is denied.
static __always_inline int check_path_access(struct vfsmount *mnt, struct dentry *dentry, int is_write) {
    if (!dentry) {
        return 0;
    }
    __u32 dev = 0;
    __u64 ino = 0;
    int ret = check_fs_seal(dentry, is_write, &dev, &ino);
    if (ret != 0) {
        return ret < 0 ? ret : 0;
    }
    if (is_internal_dentry(dentry)) {
        return 0;
    }
    __u32 rule = lookup_path_rule(mnt, dentry, &dev, &ino);
    if (rule == FS_RULE_RW || (rule == FS_RULE_RO && !is_write)) {
        return 0;
    }
    if (rule == FS_RULE_NONE) {
        if (!on_policy_sb(dentry)) {
            return 0;
        }
        rule = FS_RULE_DENY;
    }
    emit_event(EVT_DENY_FS, rule, dev, ino);
    return -EACCES;
}

static __always_inline int check_dir_child(const struct path *dir, struct dentry *dentry) {
    if (!dir) {
        return 0;
    }
    struct vfsmount *mnt = 0;
    CORE_READ(mnt, dir, mnt);
    return check_path_access(mnt, dentry, 1);
}

// Mounting over a path needs write access to it. Propagation changes and
// read-only remounts never widen access.
static __always_inline int check_mount_target(
    const struct seal_config *cfg, const struct path *path, unsigned long flags
) {
    if (!path) {
        return 0;
    }
    struct dentry *target = 0;
    struct vfsmount *mnt = 0;
    CORE_READ(target, path, dentry);
    CORE_READ(mnt, path, mnt);
    if (!target) {
        return 0;
    }
    __u32 dev = 0;
    __u64 ino = 0;
    if (is_protected_runtime_dentry(cfg, target, 1, &dev, &ino) != 0) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_MOUNT, dev, ino);
        return -EPERM;
    }
    if (!(flags & (MS_REMOUNT | MS_BIND | MS_MOVE)) &&
        (flags & (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE))) {
        return 0;
    }
    const struct policy_config *pcfg = get_policy_cfg();
    if (!pcfg || !pcfg->fs_enabled || in_shim_setup()) {
        return 0;
    }
    __u32 rule = lookup_path_rule(mnt, target, &dev, &ino);
    if (rule == FS_RULE_RW) {
        return 0;
    }
    // Linux ignores MS_RDONLY on a plain MS_BIND, so only an explicit
    // read-only remount counts.
    if (rule != FS_RULE_DENY && (flags & MS_REMOUNT) && (flags & MS_RDONLY) && !(flags & MS_MOVE)) {
        return 0;
    }
    if (rule == FS_RULE_NONE) {
        if (!on_policy_sb(target)) {
            return 0;
        }
        rule = FS_RULE_DENY;
    }
    emit_event(EVT_DENY_FS, rule, dev, ino);
    return -EPERM;
}

// ---------------------------------------------------------------------------
// Plane 1: Shim seal hooks
// ---------------------------------------------------------------------------

SEC("lsm/bpf")
int openshell_lsm_bpf(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[3]);
    if (ret)
        return ret;
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active) {
        __u32 k0 = 0;
        __u32 *recorded = bpf_map_lookup_elem(&shim_id, &k0);
        if (recorded && *recorded == 0) {
            *recorded = (__u32)(bpf_get_current_pid_tgid() >> 32);
        }
        __u32 k1 = 1;
        __u32 *rec_parent = bpf_map_lookup_elem(&shim_id, &k1);
        if (rec_parent && *rec_parent == 0) {
            *rec_parent = real_parent_tgid(bpf_get_current_task_btf());
        }
        return 0;
    }
    if (current_is_shim(cfg)) {
        return 0;
    }
    emit_event(EVT_DENY_SEAL, SEAL_REASON_BPF, 0, (__u64)ctx[0]);
    return -EPERM;
}

SEC("lsm/ptrace_access_check")
int openshell_lsm_ptrace(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[2]);
    if (ret)
        return ret;
    struct task_struct *child = (struct task_struct *)ctx[0];
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active) {
        // Pre-seal helper: when the shim reads /proc/<holder_pid>/environ
        // before sealing, record the holder's root-PID-namespace TGID in
        // shim_id[2] so Kata Containers (child PID ns) protects workload-hold.
        __u32 k0 = 0;
        __u32 *rec_shim = bpf_map_lookup_elem(&shim_id, &k0);
        __u32 k2 = 2;
        __u32 *rec_holder = bpf_map_lookup_elem(&shim_id, &k2);
        __u32 cur_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (rec_shim && *rec_shim != 0 && cur_tgid == *rec_shim &&
            rec_holder && *rec_holder == 0 && child) {
            pid_t ctgid = 0;
            CORE_READ(ctgid, child, tgid);
            if (ctgid > 0 && (__u32)ctgid != cur_tgid) {
                *rec_holder = (__u32)ctgid;
            }
        }
        return 0;
    }
    if (current_is_shim(cfg)) {
        return 0;
    }
    if (task_is_protected(cfg, child)) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_PTRACE, 0, (__u64)ctx[1]);
        return -EACCES;
    }
    return 0;
}

SEC("lsm/perf_event_alloc")
int openshell_lsm_perf(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[1]);
    if (ret)
        return ret;
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active || current_is_shim(cfg)) {
        return 0;
    }
    emit_event(EVT_DENY_SEAL, SEAL_REASON_PERF, 0, 0);
    return -EACCES;
}

SEC("lsm/task_kill")
int openshell_lsm_task_kill(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[4]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    if (!cfg) {
        return 0;
    }
    struct task_struct *target = (struct task_struct *)ctx[0];
    if (task_is_protected(cfg, target)) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_KILL, 0, (__u64)ctx[2]);
        return -EPERM;
    }
    return 0;
}

SEC("lsm/task_setrlimit")
int openshell_lsm_task_setrlimit(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[3]);
    if (ret)
        return ret;
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active || current_is_shim(cfg)) {
        return 0;
    }
    struct task_struct *target = (struct task_struct *)ctx[0];
    if (task_is_protected(cfg, target)) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_RLIMIT, 0, (__u64)ctx[1]);
        return -EPERM;
    }
    return 0;
}

SEC("lsm/socket_create")
int openshell_lsm_socket_create(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[4]);
    if (ret)
        return ret;
    int kern = (int)ctx[3];
    if (kern != 0) {
        return 0;
    }
    const struct seal_config *cfg = workload_seal();
    if (!cfg) {
        return 0;
    }
    int family = (int)ctx[0];
    if (family == AF_VSOCK) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_VSOCK, 0, (__u64)family);
        return -EPERM;
    }
    if (cfg->init_net_inum != 0 && family != AF_UNIX) {
        __u32 net_inum = current_net_inum();
        if (net_inum == cfg->init_net_inum) {
            emit_event(EVT_DENY_SEAL, SEAL_REASON_INIT_NET, net_inum, (__u64)family);
            return -EPERM;
        }
    }
    return 0;
}

static __always_inline int check_mount_superblock(const struct seal_config *cfg, struct super_block *sb) {
    dev_t dev = 0;
    if (!sb || CORE_READ(dev, sb, s_dev))
        return 0;
    if (private_runtime_dev(cfg, dev) || runtime_files_dev(cfg, dev) ||
        (dev && dev == cfg->runtime_root_dev)) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_MOUNT, dev, 0);
        return -EPERM;
    }
    return 0;
}

SEC("lsm/sb_remount")
int openshell_lsm_sb_remount(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[2]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    return cfg ? check_mount_superblock(cfg, (struct super_block *)ctx[0]) : 0;
}

SEC("lsm/sb_umount")
int openshell_lsm_sb_umount(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[2]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    struct vfsmount *mnt = (struct vfsmount *)ctx[0];
    if (!cfg || !mnt)
        return 0;
    struct super_block *sb = 0;
    CORE_READ(sb, mnt, mnt_sb);
    return check_mount_superblock(cfg, sb);
}

SEC("lsm/locked_down")
int openshell_lsm_locked_down(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[1]);
    if (ret)
        return ret;
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active || current_is_shim(cfg)) {
        return 0;
    }
    emit_event(EVT_DENY_SEAL, SEAL_REASON_LOCKDOWN, 0, (__u64)ctx[0]);
    return -EPERM;
}

// ---------------------------------------------------------------------------
// Plane 2: Workload filesystem_policy & mount bypass prevention
// ---------------------------------------------------------------------------

// Restrict both mknod and open. Images can contain pre-existing nodes.
// Kernel dev_t uses a 20-bit minor. Major 136 is the devpts slave range.
static __always_inline int guest_device(umode_t mode, dev_t dev) {
    if ((mode & S_IFMT) == S_IFBLK)
        return 0;
    if ((mode & S_IFMT) != S_IFCHR)
        return 1;
    if ((dev >> 20) == 136)
        return 1;
    return bpf_map_lookup_elem(&guest_devices, &dev) != 0;
}

SEC("lsm/file_open")
int openshell_lsm_file_open(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[1]);
    if (ret)
        return ret;
    struct file *file = (struct file *)ctx[0];
    if (!file) {
        return 0;
    }
    if (workload_seal()) {
        struct inode *inode = 0;
        CORE_READ(inode, file, f_inode);
        if (inode) {
            umode_t mode = 0;
            CORE_READ(mode, inode, i_mode);
            dev_t dev = 0;
            if ((mode & S_IFMT) == S_IFCHR && CORE_READ(dev, inode, i_rdev))
                return -EPERM;
            if (!guest_device(mode, dev)) {
                unsigned long ino = 0;
                CORE_READ(ino, inode, i_ino);
                emit_event(EVT_DENY_SEAL, SEAL_REASON_RUNTIME_FS, 0, (__u64)ino);
                return -EPERM;
            }
        }
    }
    unsigned int flags = 0;
    CORE_READ(flags, file, f_flags);
    int is_write = ((flags & O_ACCMODE) == O_WRONLY) ||
                   ((flags & O_ACCMODE) == O_RDWR) ||
                   ((flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0);
    struct dentry *dentry = 0;
    struct vfsmount *mnt = 0;
    CORE_READ(dentry, file, f_path.dentry);
    CORE_READ(mnt, file, f_path.mnt);
    return check_path_access(mnt, dentry, is_write);
}

static __always_inline unsigned int socket_net_inum(struct socket *sock) {
    struct sock *sk = 0;
    struct net *net = 0;
    unsigned int inum = 0;
    if (!sock || CORE_READ(sk, sock, sk) || !sk ||
        CORE_READ(net, sk, __sk_common.skc_net.net) || !net ||
        CORE_READ(inum, net, ns.inum))
        return 0;
    return inum;
}

// ADDFD preserves sk_net. Never let a guest administrator use an injected
// socket to change the shim's routing, firewall or interface configuration.
static __always_inline int socket_option(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[3]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    if (!cfg)
        return 0;
    unsigned int inum = socket_net_inum((struct socket *)ctx[0]);
    if (!inum)
        return -EPERM;
    if (inum != cfg->init_net_inum)
        return 0;
    __u64 key = ((__u64)(__u32)ctx[1] << 32) | (__u32)ctx[2];
    if (bpf_map_lookup_elem(&socket_options, &key))
        return 0;
    emit_event(EVT_DENY_SEAL, SEAL_REASON_INIT_NET, inum, key);
    return -EPERM;
}

SEC("lsm/socket_setsockopt")
int openshell_lsm_setsockopt(unsigned long long *ctx) {
    return socket_option(ctx);
}

SEC("lsm/socket_getsockopt")
int openshell_lsm_getsockopt(unsigned long long *ctx) {
    return socket_option(ctx);
}

SEC("lsm/file_ioctl")
int openshell_lsm_file_ioctl(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[3]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    if (!cfg || cfg->init_net_inum == 0) {
        return 0;
    }
    struct file *file = (struct file *)ctx[0];
    if (!file) {
        return 0;
    }
    struct inode *inode = 0;
    CORE_READ(inode, file, f_inode);
    if (!inode) {
        return 0;
    }
    umode_t mode = 0;
    CORE_READ(mode, inode, i_mode);
    if ((mode & S_IFMT) != S_IFSOCK) {
        return 0;
    }
    struct socket *sock = 0;
    CORE_READ(sock, file, private_data);
    unsigned int inum = socket_net_inum(sock);
    if (!inum)
        return -EPERM;
    if (inum != cfg->init_net_inum)
        return 0;
    unsigned int cmd = (unsigned int)ctx[1];
    switch (cmd) {
        case FIONREAD:
        case TIOCOUTQ:
        case FIONBIO:
        case FIOASYNC:
        case SIOCATMARK:
        case SIOCGSTAMP_OLD:
        case SIOCGSTAMPNS_OLD:
        case FIOSETOWN:
        case SIOCSPGRP:
        case FIOGETOWN:
        case SIOCGPGRP:
            return 0;
        default:
            emit_event(EVT_DENY_SEAL, SEAL_REASON_INIT_NET, (__u32)inum, (__u64)cmd);
            return -EPERM;
    }
}

// Single-dentry inode hooks all pass the target in slot 1. The prior
// verdict follows the hook's arguments (include/linux/lsm_hook_defs.h).
#define INODE_MUTATION(hook, nargs)                                    \
    SEC("lsm/" #hook)                                                  \
    int openshell_lsm_##hook(unsigned long long *ctx) {                \
        int ret = prior_verdict(ctx[nargs]);                           \
        return ret ? ret : check_inode_write((struct dentry *)ctx[1]); \
    }

INODE_MUTATION(inode_create, 3)
INODE_MUTATION(inode_unlink, 2)
INODE_MUTATION(inode_setattr, 3)
INODE_MUTATION(inode_setxattr, 6)
INODE_MUTATION(inode_removexattr, 3)
INODE_MUTATION(inode_mkdir, 3)
INODE_MUTATION(inode_rmdir, 2)
INODE_MUTATION(inode_symlink, 3)

SEC("lsm/inode_rename")
int openshell_lsm_inode_rename(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[4]);
    if (ret)
        return ret;
    ret = check_inode_write((struct dentry *)ctx[1]);
    return ret ? ret : check_inode_write((struct dentry *)ctx[3]);
}

SEC("lsm/inode_link")
int openshell_lsm_inode_link(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[3]);
    if (ret)
        return ret;
    ret = check_inode_write((struct dentry *)ctx[0]);
    return ret ? ret : check_inode_write((struct dentry *)ctx[2]);
}

SEC("lsm/inode_mknod")
int openshell_lsm_inode_mknod(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[4]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    if (!cfg) {
        return 0;
    }
    umode_t mode = (umode_t)ctx[2];
    // Overlayfs uses character device 0:0 for whiteouts.
    if (!guest_device(mode, (dev_t)ctx[3]) &&
        !((mode & S_IFMT) == S_IFCHR && ctx[3] == 0)) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_RUNTIME_FS, 0, (__u64)mode);
        return -EPERM;
    }
    return check_inode_write((struct dentry *)ctx[1]);
}

SEC("lsm/move_mount")
int openshell_lsm_move_mount(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[2]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    if (!cfg) {
        return 0;
    }
    const struct path *from_path = (const struct path *)ctx[0];
    if (from_path) {
        struct dentry *src = 0;
        CORE_READ(src, from_path, dentry);
        if (src) {
            __u32 dev = 0;
            __u64 ino = 0;
            if (is_protected_runtime_dentry(cfg, src, 1, &dev, &ino) != 0) {
                emit_event(EVT_DENY_SEAL, SEAL_REASON_MOUNT, dev, ino);
                return -EPERM;
            }
        }
    }
    return check_mount_target(cfg, (const struct path *)ctx[1], MS_MOVE);
}

// Check the kernel copy of the filesystem name before get_tree can acquire
// a device or reuse a superblock. Bind/move and remount have no new type.
static __always_inline int workload_filesystem(const char *type) {
    char name[16] = {};
    long n = bpf_probe_read_kernel_str(name, sizeof(name), type);
    return n > 0 && n < sizeof(name) && bpf_map_lookup_elem(&guest_fs, &name);
}

SEC("lsm/sb_mount")
int openshell_lsm_sb_mount(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[5]);
    if (ret)
        return ret;
    const struct seal_config *cfg = workload_seal();
    if (!cfg)
        return 0;
    unsigned long flags = (unsigned long)ctx[3];
    if (!(flags & (MS_REMOUNT | MS_BIND | MS_MOVE | MS_SHARED | MS_PRIVATE |
                    MS_SLAVE | MS_UNBINDABLE)) &&
        !workload_filesystem((const char *)ctx[2])) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_MOUNT, 0, 0);
        return -EPERM;
    }
    return check_mount_target(cfg, (const struct path *)ctx[1], flags);
}

// Path hooks carry the parent mount in slot 0 as well as the child in slot 1.
#define PATH_MUTATION(hook, nargs)                                                                \
    SEC("lsm/" #hook)                                                                             \
    int openshell_lsm_##hook(unsigned long long *ctx) {                                           \
        int ret = prior_verdict(ctx[nargs]);                                                      \
        return ret ? ret : check_dir_child((const struct path *)ctx[0], (struct dentry *)ctx[1]); \
    }

PATH_MUTATION(path_mknod, 4)
PATH_MUTATION(path_mkdir, 3)
PATH_MUTATION(path_rmdir, 2)
PATH_MUTATION(path_unlink, 2)
PATH_MUTATION(path_symlink, 3)

SEC("lsm/path_link")
int openshell_lsm_path_link(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[3]);
    if (ret)
        return ret;
    const struct path *new_dir = (const struct path *)ctx[1];
    ret = check_dir_child(new_dir, (struct dentry *)ctx[0]);
    return ret ? ret : check_dir_child(new_dir, (struct dentry *)ctx[2]);
}

SEC("lsm/path_rename")
int openshell_lsm_path_rename(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[5]);
    if (ret)
        return ret;
    ret = check_dir_child((const struct path *)ctx[0], (struct dentry *)ctx[1]);
    return ret ? ret : check_dir_child((const struct path *)ctx[2], (struct dentry *)ctx[3]);
}

SEC("lsm/path_truncate")
int openshell_lsm_path_truncate(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[1]);
    if (ret)
        return ret;
    const struct path *path = (const struct path *)ctx[0];
    if (!path) {
        return 0;
    }
    struct vfsmount *mnt = 0;
    struct dentry *dentry = 0;
    CORE_READ(mnt, path, mnt);
    CORE_READ(dentry, path, dentry);
    return check_path_access(mnt, dentry, 1);
}

// ---------------------------------------------------------------------------
// Plane 3: Workload process rules & kernel-sourced lineage/telemetry
// ---------------------------------------------------------------------------

// Both the exec check and the successful-exec tracepoint identify the
// executable by its inode, independent of the path used to open it.
static __always_inline struct file *exec_file(struct linux_binprm *bprm, struct inode_key *key) {
    struct file *file = 0;
    struct inode *inode = 0;
    struct super_block *sb = 0;
    if (bprm && !CORE_READ(file, bprm, file) && file &&
        !CORE_READ(inode, file, f_inode) && inode) {
        key->ino = inode_number(inode);
        if (!CORE_READ(sb, inode, i_sb) && sb)
            CORE_READ(key->dev, sb, s_dev);
    }
    return file;
}

SEC("lsm/bprm_check_security")
int openshell_lsm_bprm_check(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[1]);
    if (ret)
        return ret;
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active || current_is_shim(cfg)) {
        return 0;
    }
    // The ELF handler opens PT_INTERP through file_open before credentials
    // commit. It does not run a separate bprm check for that interpreter.
    struct task_lineage *meta = current_lineage();
    if (meta && meta->phase == SHIM_SETUP) {
        meta->phase = SHIM_EXEC;
    }

    struct inode_key key = {};
    struct file *file = exec_file((struct linux_binprm *)ctx[0], &key);
    if (!file)
        return 0;
    if (runtime_files_dev(cfg, key.dev)) {
        emit_event(EVT_DENY_SEAL, SEAL_REASON_RUNTIME_FS, key.dev, key.ino);
        return -EACCES;
    }

    struct dentry *dentry = 0;
    CORE_READ(dentry, file, f_path.dentry);
    struct vfsmount *exec_mnt = 0;
    CORE_READ(exec_mnt, file, f_path.mnt);
    return check_path_access(exec_mnt, dentry, 0);
}

SEC("lsm/bprm_committed_creds")
int openshell_lsm_committed(unsigned long long *ctx) {
    struct task_lineage *meta = current_lineage();
    if (meta && meta->phase == SHIM_EXEC) {
        meta->phase = WORKLOAD;
    }
    return 0;
}

SEC("lsm/task_alloc")
int openshell_lsm_task_alloc(unsigned long long *ctx) {
    int ret = prior_verdict(ctx[2]);
    if (ret)
        return ret;
    const struct seal_config *cfg = get_seal_cfg();
    if (!cfg || !cfg->active) {
        return 0;
    }
    struct task_struct *child = (struct task_struct *)ctx[0];
    if (!child) {
        return 0;
    }
    unsigned long clone_flags = (unsigned long)ctx[1];
    __u32 parent_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct task_lineage *meta = bpf_task_storage_get(
        &task_meta,
        child,
        0,
        BPF_LOCAL_STORAGE_GET_F_CREATE
    );
    int shim = is_shim_tgid(cfg, parent_tgid);
    if (!meta) {
        // Never launch an unprotected child if task storage is exhausted.
        return shim && !(clone_flags & CLONE_THREAD) ? -ENOMEM : 0;
    }
    meta->parent_tgid = parent_tgid;
    if (shim) {
        meta->phase = (clone_flags & CLONE_THREAD) ? SHIM_THREAD : SHIM_SETUP;
    } else {
        meta->phase = WORKLOAD;
    }
    return 0;
}

// Both tracepoints execute in the subject task. task_free can run much
// later in an unrelated RCU worker, and bprm_check can precede a failed exec.
static __always_inline int workload_event(void) {
    struct task_lineage *meta = current_lineage();
    return meta && meta->phase == WORKLOAD;
}

SEC("tp_btf/sched_process_exec")
int openshell_exec(unsigned long long *ctx) {
    if (!workload_event())
        return 0;
    struct inode_key key = {};
    exec_file((struct linux_binprm *)ctx[2], &key);
    emit_event(EVT_EXEC, 0, key.dev, key.ino);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int openshell_exit(unsigned long long *ctx) {
    __u64 ids = bpf_get_current_pid_tgid();
    if ((__u32)ids == (__u32)(ids >> 32) && workload_event())
        emit_event(EVT_TASK_EXIT, 0, 0, 0);
    return 0;
}

char _license[] SEC("license") = "Dual BSD/GPL";
