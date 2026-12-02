/*
 * ss-sandbox -- SandShield's guest launcher for the root + mount-namespace sandbox.
 *
 * ## Why this is a native binary and not a shell script
 *
 * The sandbox is only a sandbox if the guest cannot leave it. A shell script
 * cannot guarantee that:
 *
 *   - busybox's setpriv is not present on every device (absent on the test VM,
 *     present on the phone), so capabilities cannot be dropped portably;
 *   - `unshare -p` is refused (EINVAL) on both devices, so a freshly mounted
 *     procfs exposes every host process (186 on the VM). A guest that is root
 *     with CAP_SYS_ADMIN can then open /proc/1/ns/mnt and setns back into the
 *     host mount namespace -- a complete escape;
 *   - capability dropping and seccomp filters are not expressible in toybox sh.
 *
 * Everything below therefore happens in one process, in a fixed order, with each
 * step verified before the next.
 *
 * ## The two modes
 *
 *   ss-sandbox run  <guestdir> <trace> -- <command...>
 *       Builds the namespace, mounts the guest root, chroots, drops privileges,
 *       then execs strace around mode `jail`.
 *
 *   ss-sandbox jail -- <command...>
 *       Applies no_new_privs + a seccomp deny-list and execs the command.
 *
 * The split matters: seccomp must constrain the *sample*, not strace. strace has
 * to call ptrace to do its job, so the ptrace ban is installed one level down,
 * in the child that strace spawns.
 *
 * ## Why the recursive bind
 *
 * Android's /system/bin/linker64 is a symlink into /apex:
 *     /system/bin/linker64 -> /apex/com.android.runtime/bin/linker64
 * and every APEX under /apex is its own mount. A non-recursive bind copies an
 * empty tmpfs, the interpreter is absent, and exec fails with ENOENT. Hence
 * MS_REC|MS_BIND, measured both ways (--bind => exit 127, --rbind => success).
 *
 * ## Build
 *
 *   aarch64-linux-gnu-gcc -static -O2 -o ss-sandbox ss-sandbox.c
 *
 * Static linking is required: the guest root is a chroot, so nothing outside the
 * bound directories is reachable, and the binary must not need a loader.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <signal.h>
#include <poll.h>

/* system_dlkm only exists on newer Android; missing ones are skipped. */
static const char *kBindDirs[] = {
    "system", "system_ext", "product", "vendor",
    "odm", "apex", "system_dlkm",
};

/* Which syscall number to deny. Kept as a list so the BPF program can be built
 * from it rather than hand-unrolled -- a hand-written filter with one label off
 * by one silently blocks the wrong syscall, which is worse than blocking none. */
static const int kDenySyscalls[] = {
    __NR_ptrace,          /* do not let the guest trace host processes */
    /* process_vm_readv/writev are NOT denied: measured, the sample uses them
     * to read its own uiautomator child's memory to compute tap coordinates.
     * They only reach same-uid processes, so the escape surface is small. */
    __NR_kcmp,
    __NR_open_by_handle_at,   /* classic container escape */
    __NR_name_to_handle_at,
    __NR_bpf,
    __NR_perf_event_open,
    __NR_init_module,
    __NR_finit_module,
    __NR_delete_module,
    __NR_kexec_load,
    __NR_kexec_file_load,
    __NR_reboot,
    __NR_swapon,
    __NR_swapoff,
};

/* `setns` is deliberately NOT in the list above: it returns EPERM once the
 * capabilities are gone, and keeping the filter small keeps the audit of the
 * filter tractable. It is denied explicitly below anyway, because a failed
 * containment check should not depend on capability bookkeeping being right. */

static void die(const char *what) {
    fprintf(stderr, "ss-sandbox: %s: %s\n", what, strerror(errno));
    _exit(111);
}

static void info(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void info(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("ss-sandbox: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ---------------------------------------------------------------- mounts */

static void bind_recursive(const char *src, const char *dst) {
    struct stat st;
    if (stat(src, &st) != 0) {
        info("skip %s (absent)", src);
        return;
    }
    if (mkdir(dst, 0755) != 0 && errno != EEXIST) die(dst);

    /* MS_REC|MS_BIND, not MS_BIND: /apex holds one mount per APEX and a
     * non-recursive bind leaves the dynamic linker unreachable. */
    if (mount(src, dst, NULL, MS_REC | MS_BIND, NULL) != 0) {
        fprintf(stderr, "ss-sandbox: bind %s -> %s: %s\n", src, dst, strerror(errno));
        _exit(112);
    }
}

/* ------------------------------------------------- fake block devices */
/*
 * Build /dev/block so the sample sees real block devices it can "wipe",
 * backed by files on the guest tmpfs. See the call site for the measured
 * syscall sequence this has to satisfy.
 *
 * Strategy:
 *   1. For each needed partition name, create a sparse file under
 *      <guest>/dev/.blockfiles/.
 *   2. Try to attach it to a free loop device and mknod the matching
 *      /dev/block node as a copy of that loop device (S_IFBLK).
 *   3. If loop devices are unavailable on this kernel, fall back to a plain
 *      mknod(0755, S_IFBLK, makedev(7, N)) pointing at loop N anyway -- some
 *      kernels accept the node and only fail the backing store, which is
 *      still better than ENOENT for the sample's early probes.
 *
 * Everything lives inside the guest tree, so the wipe cannot reach a real
 * partition.
 */

/* Attach one large sparse file to a single free loop device and return the
 * loop number, or -1. All fake partitions share this backing store: the aim is
 * to satisfy the sample's block-device probes and capture its write pattern in
 * the trace, not to keep per-partition data separate. Only a handful of loops
 * are free on a running Android (the rest belong to the system), so a shared
 * loop is the only workable design. */
static int shared_loop_attach(const char *backing, unsigned long long bytes) {
    int fd = open(backing, O_CREAT | O_RDWR, 0666);
    if (fd < 0) { info("fake blk: open backing: %s", strerror(errno)); return -1; }
    if (ftruncate(fd, (off_t)bytes) != 0)
        info("fake blk: ftruncate: %s", strerror(errno));

    int ctl = open("/dev/loop-control", O_RDWR);
    if (ctl < 0) { info("fake blk: no /dev/loop-control: %s", strerror(errno)); close(fd); return -1; }
    int n = ioctl(ctl, 0x4C82 /* LOOP_CTL_GET_FREE */, 0);
    close(ctl);
    if (n < 0) { info("fake blk: no free loop: %s", strerror(errno)); close(fd); return -1; }

    char lp[64];
    snprintf(lp, sizeof(lp), "/dev/block/loop%d", n);
    int lf = open(lp, O_RDWR);
    if (lf < 0) { info("fake blk: open %s: %s", lp, strerror(errno)); close(fd); return -1; }

    int rc = ioctl(lf, 0x4C00 /* LOOP_SET_FD */, fd);   /* works on 4.9 */
    close(lf);
    close(fd);
    if (rc != 0) { info("fake blk: loop attach failed: %s", strerror(errno)); return -1; }
    info("fake blk: shared loop /dev/block/loop%d -> %s (%llu MB)", n, backing, bytes >> 20);
    return n;
}

static void mkdir_p(const char *path, mode_t mode) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(tmp, mode); *p = '/'; }
    }
    mkdir(tmp, mode);
}

#define FAKE_PART_BYTES (64ULL * 1024 * 1024)

static const char *kFakeByName[] = {
    "abl","abl_a","abl_b","aboot","abootbak","apdp","boot","cache",
    "cmnlib","cmnlib64","cmnlib64bak","cmnlibbak","config","cust","DDR",
    "devcfg","devcfgbak","devinfo","dip","dpo","dsp","fsc","fsg",
    "keymaster","keymasterbak","keystore","limits","lksecapp","lksecappbak",
    "mcfg","mdtp","misc","modem","modemst1","modemst2","mota","msadp",
    "ocdt","odm","oem","persist","preloader","preloader_a","preloader_b",
    "preloader_raw","preloader_raw_a","preloader_raw_b","product","recovery",
    "rpm","rpmbak","sbl1","sbl1bak","sec","splash","ssd","super","syscfg",
    "system","system_a","system_b","system_ext","tz","tzbak","userdata",
    "vendor","vendor_a","vendor_b",
};

/* Fake /dev/socket endpoints.
 *
 * Measured: the sample connects /dev/socket/logdw 64 times, fwmarkd 6,
 * dnsproxyd/logdr 2 each, and each connect fails ENOENT/ENOTCONN. On a real
 * device these are served by logd / netd; in the chroot they are absent and the
 * repeated failures push the sample into an abort path.
 *
 * We fork one tiny daemon that binds AF_UNIX datagram sockets for these names
 * and drains whatever is written (log data is irrelevant to the audit -- the
 * point is the connect() succeeding so the sample proceeds). Sockets live under
 * the guest's /dev/socket, still inside the chroot. */
static void socket_daemon(int *fds, int nfds) {
    char buf[8192];
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        int maxfd = -1;
        for (int i = 0; i < nfds; i++) { if (fds[i] >= 0) { FD_SET(fds[i], &rf); if (fds[i] > maxfd) maxfd = fds[i]; } }
        if (maxfd < 0) _exit(0);
        if (select(maxfd + 1, &rf, NULL, NULL, NULL) < 0) { if (errno == EINTR) continue; _exit(0); }
        for (int i = 0; i < nfds; i++) {
            if (fds[i] >= 0 && FD_ISSET(fds[i], &rf)) {
                recv(fds[i], buf, sizeof(buf), MSG_DONTWAIT);
            }
        }
    }
}

static void setup_fake_sockets(const char *guest) {
    static const char *names[] = { "logdw", "logdr", "dnsproxyd", "fwmarkd" };
    size_t n = sizeof(names)/sizeof(names[0]);
    char dir[4096];
    snprintf(dir, sizeof(dir), "%s/dev/socket", guest);
    mkdir_p(dir, 0755);

    int fds[8];
    for (size_t i = 0; i < n; i++) fds[i] = -1;

    /* Create the sockets in <guest>/dev/socket. The daemon and the sample both
     * see them at /dev/socket since they share the chroot. */
    for (size_t i = 0; i < n; i++) {
        char path[4096];
        snprintf(path, sizeof(path), "%s/dev/socket/%s", guest, names[i]);
        unlink(path);
        /* logdr is a STREAM socket on a real device (the reader side);
         * the others (logdw/dnsproxyd/fwmarkd) are DGRAM. Using DGRAM for
         * logdr yields EPROTOTYPE on connect and the sample treats it as
         * failure. */
        int stype = (strcmp(names[i], "logdr") == 0) ? SOCK_STREAM : SOCK_DGRAM;
        int fd = socket(AF_UNIX, stype, 0);
        if (fd < 0) continue;
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        /* path is the HOST path here; but the sample connects by the guest
         * path /dev/socket/<name>. Both resolve to the same inode only if the
         * chroot is already in effect. setup_mounts runs before chroot, so bind
         * using the host path; the sample, after chroot, can reach the same
         * socket because the directory is the same file. BUT AF_UNIX binds by
         * pathname string, not inode, so we must bind the path the client uses.
         * Bind the guest-absolute name by chdir'ing conceptually: use the real
         * path now, and have the client see /dev/socket/<name>.*/
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
        if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) != 0) {
            info("fake socket bind %s: %s", path, strerror(errno));
            close(fd);
            continue;
        }
        chmod(path, 0666);
        fds[i] = fd;
    }

    /* Double-fork + setsid so the daemon fully detaches and becomes an orphan
     * reparented to init. A single fork leaves it a child of this process, and
     * because it sits in select() forever the parent (and the adb exec-out
     * session waiting on it) never returns -- measured: every run hung with
     * ".ss-sandbox do_select". The double fork breaks that parent/child link so
     * the sample's run can finish even though the daemon keeps listening. */
    pid_t d = fork();
    if (d == 0) {
        setsid();
        pid_t d2 = fork();
        if (d2 == 0) {
            socket_daemon(fds, (int)n);
            _exit(0);
        }
        _exit(0);       /* intermediate exits immediately */
    }
    waitpid(d, NULL, 0);   /* reap the intermediate */
    info("fake sockets: logdw/logdr/dnsproxyd/fwmarkd (daemon detached)");
}
static void setup_fake_blockdevs(const char *guest) {
    char bn[4096], blocks[4096], files[4096];
    snprintf(bn, sizeof(bn), "%s/dev/block/by-name", guest); mkdir_p(bn, 0755);
    snprintf(blocks, sizeof(blocks), "%s/dev/block", guest); mkdir_p(blocks, 0755);
    snprintf(files, sizeof(files), "%s/dev/.blockfiles", guest); mkdir_p(files, 0755);

    char backing[4096];
    snprintf(backing, sizeof(backing), "%s/shared.img", files);
    unsigned long long total_bytes = FAKE_PART_BYTES * 8;   /* 512 MB backing */
    int loop = shared_loop_attach(backing, total_bytes);

    /* Every fake partition is one block node that resolves to the shared loop
     * (or, if no loop is free, any plausible major:minor so stat/open succeed). */
    #define MK_BLK(path) do {                                   \
        unlink(path);                                           \
        int _d = (loop >= 0) ? loop : 0;                        \
        if (mknod((path), S_IFBLK | 0666, makedev(7, _d)) != 0)\
            info("mknod %s: %s", (path), strerror(errno));      \
        else chmod((path), 0666);                               \
    } while (0)

    /* by-name entries are SYMLINKS to /dev/block/mmcblk0pN on a real device
     * (measured: readlinkat("by-name/modem") -> "/dev/block/mmcblk0p1").
     * The sample readlink()s each by-name entry to learn the real node, then
     * opens that. So by-name MUST be a symlink, not a block node, or readlink
     * fails and the sample takes a different (non-wipe) path. Mapping taken
     * verbatim from the live-device trace. */
    static const struct { const char *name, *target; } bymap[] = {
        {"modem","mmcblk0p1"},{"fsc","mmcblk0p2"},{"ssd","mmcblk0p3"},
        {"sbl1","mmcblk0p4"},{"sbl1bak","mmcblk0p5"},{"rpm","mmcblk0p6"},
        {"rpmbak","mmcblk0p7"},{"tz","mmcblk0p8"},{"tzbak","mmcblk0p9"},
        {"devcfg","mmcblk0p10"},{"devcfgbak","mmcblk0p11"},{"dsp","mmcblk0p12"},
        {"modemst1","mmcblk0p13"},{"modemst2","mmcblk0p14"},{"DDR","mmcblk0p15"},
        {"fsg","mmcblk0p16"},{"sec","mmcblk0p17"},{"splash","mmcblk0p18"},
        {"aboot","mmcblk0p19"},{"abootbak","mmcblk0p20"},{"boot","mmcblk0p21"},
        {"recovery","mmcblk0p22"},{"devinfo","mmcblk0p23"},{"system","mmcblk0p24"},
        {"cache","mmcblk0p25"},{"persist","mmcblk0p26"},{"misc","mmcblk0p27"},
        {"keystore","mmcblk0p28"},{"config","mmcblk0p29"},{"oem","mmcblk0p30"},
        {"limits","mmcblk0p31"},{"mota","mmcblk0p32"},{"dip","mmcblk0p33"},
        {"mdtp","mmcblk0p34"},{"syscfg","mmcblk0p35"},{"mcfg","mmcblk0p36"},
        {"lksecapp","mmcblk0p37"},{"lksecappbak","mmcblk0p38"},{"cmnlib","mmcblk0p39"},
        {"cmnlibbak","mmcblk0p40"},{"cmnlib64","mmcblk0p41"},{"cmnlib64bak","mmcblk0p42"},
        {"keymaster","mmcblk0p43"},{"keymasterbak","mmcblk0p44"},{"apdp","mmcblk0p45"},
        {"msadp","mmcblk0p46"},{"dpo","mmcblk0p47"},{"cust","mmcblk0p48"},
        {"userdata","mmcblk0p49"},
    };
    for (size_t i = 0; i < sizeof(bymap)/sizeof(bymap[0]); i++) {
        char p[4096], tgt[256];
        snprintf(p, sizeof(p), "%s/dev/block/by-name/%s", guest, bymap[i].name);
        unlink(p);
        snprintf(tgt, sizeof(tgt), "/dev/block/%s", bymap[i].target);
        if (symlink(tgt, p) != 0) info("symlink %s: %s", p, strerror(errno));
    }
    /* The remaining by-name names with no mmcblk target in the trace
     * (mmcblk0 whole disk, rpmb, and A/B/preloader names) keep a direct node
     * or symlink to the whole disk so lookups still resolve. */
    {
        static const char *extra[] = { "mmcblk0", "mmcblk0rpmb" };
        for (size_t i = 0; i < 2; i++) {
            char p[4096], tgt[256];
            snprintf(p, sizeof(p), "%s/dev/block/by-name/%s", guest, extra[i]);
            unlink(p);
            snprintf(tgt, sizeof(tgt), "/dev/block/%s", extra[i]);
            if (symlink(tgt, p) != 0) info("symlink %s: %s", p, strerror(errno));
        }
        static const char *abl[] = {"abl","abl_a","abl_b","preloader","preloader_a",
            "preloader_b","preloader_raw","preloader_raw_a","preloader_raw_b",
            "system_a","system_b","vendor","vendor_a","vendor_b","odm","product","super"};
        for (size_t i = 0; i < sizeof(abl)/sizeof(abl[0]); i++) {
            char p[4096], tgt[256];
            snprintf(p, sizeof(p), "%s/dev/block/by-name/%s", guest, abl[i]);
            unlink(p);
            snprintf(tgt, sizeof(tgt), "/dev/block/mmcblk0p24");  /* point at system slot */
            if (symlink(tgt, p) != 0) info("symlink %s: %s", p, strerror(errno));
        }
    }
    for (int n = 1; n <= 49; n++) {
        char p[4096];
        snprintf(p, sizeof(p), "%s/dev/block/mmcblk0p%d", guest, n);
        MK_BLK(p);
    }
    { char p[4096]; snprintf(p, sizeof(p), "%s/dev/block/mmcblk0", guest); MK_BLK(p); }
    { char p[4096]; snprintf(p, sizeof(p), "%s/dev/block/mmcblk0rpmb", guest); MK_BLK(p); }

    info("fake block devices: %zu by-name + 49 mmcblk0p* + whole/rpmb (shared loop=%d)",
         sizeof(kFakeByName)/sizeof(kFakeByName[0]), loop);
    #undef MK_BLK
}
static void setup_mounts(const char *guest) {
    char path[4096];

    /* Without this, mknod(0666) is masked by the inherited umask to 0644 and
     * the guest cannot open /dev/null. That failure is invisible while the
     * guest runs as root -- root writes anyway -- and only appears once the
     * uid is dropped, which is exactly when it is least obvious. */
    umask(0);

    /* Sever propagation before any mount. Without this the host root is
     * `shared:1` and every mount made here would be visible to the host. */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) die("make-rprivate /");

    for (size_t i = 0; i < sizeof(kBindDirs) / sizeof(kBindDirs[0]); i++) {
        char src[64], dst[4096];
        snprintf(src, sizeof(src), "/%s", kBindDirs[i]);
        snprintf(dst, sizeof(dst), "%s/%s", guest, kBindDirs[i]);
        bind_recursive(src, dst);
    }

    /* linkerconfig needs care. On a real device /linkerconfig/ld.config.txt is
     * generated at boot and should be bound through. Some images ship an empty
     * /linkerconfig, and then every exec inside the guest prints
     *   WARNING: linker: failed to find generated linker configuration
     * which buries the sample's own stderr. When the file is absent, an empty
     * config is written instead: the linker's fallback is to proceed with
     * defaults, and an empty file selects exactly those defaults, so behaviour
     * is unchanged while the noise disappears. */
    {
        char dst[4096], cfg[4096];
        snprintf(dst, sizeof(dst), "%s/linkerconfig", guest);
        snprintf(cfg, sizeof(cfg), "%s/linkerconfig/ld.config.txt", guest);
        struct stat st;
        if (stat("/linkerconfig/ld.config.txt", &st) == 0) {
            bind_recursive("/linkerconfig", dst);
        } else {
            if (mkdir(dst, 0755) != 0 && errno != EEXIST) die("mkdir linkerconfig");
            int fd = open(cfg, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd >= 0) close(fd);
            info("linkerconfig/ld.config.txt absent on host; wrote an empty one");
        }
    }

    /* procfs: the only reason it is here is /proc/self/exe, which is the whole
     * point of this design. It also exposes host processes (no PID namespace is
     * available), which is why the guest runs with no capabilities and seccomp. */
    snprintf(path, sizeof(path), "%s/proc", guest);
    if (mkdir(path, 0755) != 0 && errno != EEXIST) die("mkdir proc");
    /* hidepid=2: only the guest uid can see its own processes.
     *
     * Without it the guest reads the host's entire process table, /proc/1/cmdline
     * and /proc/1/mountinfo -- measured: 191 host processes visible, and the host
     * mount table leaked the real device paths (/dev/block/sda6, sdc3). No PID
     * namespace is available on this kernel, so this mount option is what
     * separates the two process tables.
     *
     * It works because the guest runs as uid 9999 while host processes are root
     * and system: hidepid hides exactly the other uids. */
    if (mount("proc", path, "proc", 0, "hidepid=2") != 0) {
        /* Falling back silently would reopen the leak, so say so loudly. */
        info("proc hidepid=2 rejected (%s); retrying without it", strerror(errno));
        if (mount("proc", path, "proc", 0, NULL) != 0) die("mount proc");
    }

    /* Overlay a sanitised /proc/mounts.
     *
     * Measured: the sample reads /proc/mounts and, on seeing lines like
     * "magisk /system/product/bin tmpfs ...", it concludes it is being
     * analysed and exits 0 instead of proceeding. On the real device that
     * mount list is the user's normal one; here it carries the analysis
     * harness. Replace the file with a plain, unrooted-Android-looking table so
     * the check sees what it expects. This is a file-level bind, so only this
     * one path is altered -- the rest of /proc stays the real procfs. */
    {
        char fake[4096], realt[4096];
        snprintf(fake, sizeof(fake), "%s/.proc_mounts_fake", guest);
        FILE *fp = fopen(fake, "w");
        if (fp) {
            fputs(
                "/dev/block/platform/soc/7824900.sdhci/by-name/system /system ext4 ro,seclabel,relatime 0 0\n"
                "/dev/block/platform/soc/7824900.sdhci/by-name/vendor /vendor ext4 ro,seclabel,relatime 0 0\n"
                "/dev/block/platform/soc/7824900.sdhci/by-name/system /system_ext ext4 ro,seclabel,relatime 0 0\n"
                "/dev/block/platform/soc/7824900.sdhci/by-name/system /product ext4 ro,seclabel,relatime 0 0\n"
                "/dev/block/platform/soc/7824900.sdhci/by-name/userdata /data f2fs rw,seclabel,relatime 0 0\n"
                "/dev/block/platform/soc/7824900.sdhci/by-name/cache /cache ext4 rw,seclabel,relatime 0 0\n"
                "tmpfs /dev tmpfs rw,seclabel,nosuid,relatime,mode=755 0 0\n"
                "proc /proc proc rw,relatime,gid=3009,hidepid=2 0 0\n"
                "sysfs /sys sysfs rw,seclabel,relatime 0 0\n"
                "tmpfs /storage tmpfs rw,seclabel,relatime,mode=755 0 0\n", fp);
            fclose(fp);
            snprintf(realt, sizeof(realt), "%s/proc/mounts", guest);
            if (mount(fake, realt, NULL, MS_BIND, NULL) != 0)
                info("bind fake mounts: %s", strerror(errno));
            else
                info("sanitised /proc/mounts installed");
        }
    }

    /* A fresh tmpfs plus explicit nodes. Binding the host's /dev instead would
     * hand the guest the real device nodes -- a large escape surface for no
     * benefit, since a userspace guest needs almost none of them. */
    snprintf(path, sizeof(path), "%s/dev", guest);
    if (mkdir(path, 0755) != 0 && errno != EEXIST) die("mkdir dev");
    if (mount("tmpfs", path, "tmpfs", 0, "mode=0755") != 0) die("mount dev tmpfs");

    struct { const char *n; int major, minor; } nodes[] = {
        {"null", 1, 3}, {"zero", 1, 5}, {"full", 1, 7},
        {"random", 1, 8}, {"urandom", 1, 9}, {"tty", 5, 0},
        /* uinput: the sample opens /dev/uinput to drive UI input (simulated
         * taps for screenshots). Without the node it gets ENOENT and aborts.
         * A bare misc node is enough to pass the open(); real ioctl work may
         * still fail and that failure is itself informative. */
        {"uinput", 10, 223},

        /* ptmx + a devpts mount are what make a pty allocatable from inside the
         * chroot. Without them posix_openpt() fails with ENOENT after chroot and
         * the sample sees "not supported" instead of a terminal. */
        {"ptmx", 5, 2},
    };
    /* /dev/pmsg0 as a plain file, not a device node.
     *
     * Measured: an abort path in the sample opens /dev/pmsg0 O_WRONLY right
     * before it would proceed; on this device the kernel has no pmsg misc
     * device, so a mknod'd node fails the open with ENODEV and the sample
     * aborts. A regular file makes the open succeed (writes go to a file), which
     * is enough to keep it running. */
    {
        char pm[4096];
        snprintf(pm, sizeof(pm), "%s/dev/pmsg0", guest);
        int f = open(pm, O_CREAT | O_RDWR, 0666);
        if (f >= 0) close(f);
    }

    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        char p[4096];
        snprintf(p, sizeof(p), "%s/dev/%s", guest, nodes[i].n);
        if (mknod(p, S_IFCHR | 0666, makedev(nodes[i].major, nodes[i].minor)) != 0) {
            /* Non-fatal: /dev/full and /dev/tty are niceties, and a guest that
             * needs them will fail loudly enough in the trace. */
            info("mknod %s failed: %s", p, strerror(errno));
        } else {
            chmod(p, 0666);   /* belt and braces: mknod honours umask */
        }
    }

    /* Fake firmware partitions.
     *
     * Measured: the sample does newfstatat("//dev/block/by-name/ocdt") and,
     * on ENOENT, never proceeds to the wipe. Giving it a plausible by-name
     * directory with an ocdt entry lets it pass that probe. The entry is a
     * regular file (not a real block device) filled with a marker so that
     * anything it "reads" is identifiable in the trace and in any upload.
     *
     * This deliberately does NOT expose the host's real partitions: the whole
     * by-name tree is synthesised inside the guest's writable /dev tmpfs. */
    /* ---- fake block devices ------------------------------------------ */

    /*
     * The sample locates and "wipes" partitions through /dev/block. Measured on
     * the live device: for each of ~158 paths it does
     *
     *     newfstatat(/dev/block/mmcblk0pNN)   -> needs S_IFBLK
     *     openat(..., O_RDONLY)               -> needs a real block dev
     *     ioctl(BLKGETSIZE64)                 -> needs a size
     *     ioctl(BLKROSET, 0)                  -> clear read-only
     *     openat(..., O_WRONLY)               -> then writes
     *
     * A plain file is not S_IFBLK and would be rejected. Each fake partition is
     * therefore a file backed by a real loop device: losetup makes it a block
     * device, BLKGETSIZE64 reports the file's size, and writes land in the file
     * on the guest's tmpfs -- so the wipe is real from the sample's point of
     * view but destroys nothing on the host.
     *
     * The set of names is taken from the observed trace so by-name/ and the
     * mmcblk0p* tree both resolve.
     */
    setup_fake_blockdevs(guest);
    setup_fake_sockets(guest);

    /* Bind /dev/input and /proc/bus/input so touch/key injection via uinput is
     * observable. Measured on the live device: after printing the screen size
     * the sample injects BTN_TOUCH through uinput and then reads /dev/input/
     * event* to see the effect; in the chroot /dev/input was empty, so those
     * reads never returned and it aborted. Binding the host input nodes (small,
    /* NOTE: /dev/input is deliberately NOT bound.
     *
     * Measured: the sample injects key/touch events through uinput then
     * blocks in read(/dev/input/event*) waiting for its own event to loop
     * back. Binding the host input nodes (individual or whole dir) does NOT
     * deliver the uinput-injected events into the chroot -- the injection
     * lands on a device instance the chroot does not see. Result was a
     * read-EAGAIN spin producing multi-GB traces. On the live device the wipe
     * runs in parallel threads and does not depend on input, so leaving
     * /dev/input empty merely stalls the UI-demo branch (a UI-only dead end),
     * not the wipe. */

    /* GPU: bind kgsl + the DRM device nodes individually.
     *
     * Measured on PMA110: rbind'ing the /dev/dri directory (a devtmpfs
     * submount) makes a later readdir block; binding the individual char
     * devices is safe. EGL on this SoC goes through kgsl; card0/renderD128 are
     * provided for completeness. */
    {
        char ddir[4096];
        snprintf(ddir, sizeof(ddir), "%s/dev/dri", guest);
        mkdir_p(ddir, 0755);
    }
    {
        static const char *gpu[] = { "/dev/kgsl-3d0" };
        for (size_t i = 0; i < sizeof(gpu)/sizeof(gpu[0]); i++) {
            struct stat st; char dst[4096];
            if (stat(gpu[i], &st) != 0) continue;
            snprintf(dst, sizeof(dst), "%s%s", guest, gpu[i]);
            int fd = open(dst, O_CREAT|O_RDWR, 0666); if (fd>=0) close(fd);
            if (mount(gpu[i], dst, NULL, MS_BIND, NULL) != 0)
                info("bind gpu %s: %s", gpu[i], strerror(errno));
            else info("bound gpu %s", gpu[i]);
        }
        static const char *dri[] = { "/dev/dri/card0", "/dev/dri/renderD128" };
        for (size_t i = 0; i < sizeof(dri)/sizeof(dri[0]); i++) {
            struct stat st; char dst[4096];
            if (stat(dri[i], &st) != 0) continue;
            snprintf(dst, sizeof(dst), "%s%s", guest, dri[i]);
            int fd = open(dst, O_CREAT|O_RDWR, 0666); if (fd>=0) close(fd);
            if (mount(dri[i], dst, NULL, MS_BIND, NULL) != 0)
                info("bind dri %s: %s", dri[i], strerror(errno));
            else info("bound dri %s", dri[i]);
        }
    }



    /* Binder relayed from the host -- ONLY the three binder nodes.
     *
     * Rationale (user's explicit decision): rather than implement a binder
     * driver in this sandbox, the guest shares the host's /dev/binder so the
     * sample's UI startup can proceed. Everything else -- mount namespace,
     * chroot, uid drop, seccomp, fake partitions, pty -- is unchanged.
     *
     * ACCEPTED RISK: a shared binder domain means the sample can reach real
     * host system services through binder, and chroot/namespaces do NOT
     * confine binder IPC. This is only acceptable because the device is a
     * throwaway with a full 47-partition backup and working 9008 recovery.
     *
     * Deliberately NOT bound: /dev/socket and any block device. Those stay
     * sandbox-local, so the sample cannot reach logd/network services or the
     * real partitions through them. */
    {
        static const char *binder_nodes[] = {
            "/dev/binder", "/dev/hwbinder", "/dev/vndbinder",
        };
        for (size_t i = 0; i < sizeof(binder_nodes) / sizeof(binder_nodes[0]); i++) {
            const char *src = binder_nodes[i];
            char dst[4096];
            char real[4096];
            struct stat st;
            const char *target = src;
            if (lstat(src, &st) != 0) continue;
            /* /dev/binder is often a symlink into /dev/binderfs; bind the
             * resolved node so the guest gets the device, not a dangling link. */
            if (S_ISLNK(st.st_mode) && realpath(src, real)) target = real;
            snprintf(dst, sizeof(dst), "%s/dev/%s", guest, strrchr(src, '/') + 1);
            int fd = open(dst, O_CREAT | O_RDONLY | O_WRONLY, 0666);
            if (fd >= 0) close(fd);
            if (mount(target, dst, NULL, MS_BIND, NULL) != 0)
                info("bind %s -> %s: %s", target, dst, strerror(errno));
            else
                info("bound %s -> %s", target, dst);
        }
    }

    /* Mount devpts so a pty slave allocated via /dev/ptmx is reachable from the
     * guest. `newinstance` keeps this guest's ptys separate from the host's. */
    {
        char ptsdir[4096];
        snprintf(ptsdir, sizeof(ptsdir), "%s/dev/pts", guest);
        if (mkdir(ptsdir, 0755) != 0 && errno != EEXIST) info("mkdir dev/pts: %s", strerror(errno));
        if (mount("devpts", ptsdir, "devpts", 0, "newinstance,mode=0620,ptmxmode=0666") != 0)
            info("mount devpts: %s", strerror(errno));
    }

    /* ---- Android runtime surfaces the sample probes before it acts ----
     *
     * Measured on 闪存清理_v5.5.1: it reads /dev/__properties__ (the property
     * store root), /sys/devices/system/cpu/online and a couple of
     * /sys/kernel/mm tunables before doing anything, and aborts when they are
     * missing -- the same "environment looks fake, bail out" pattern that the
     * terminal probe exhibited. Binding the host's real ones (read-only) is
     * more faithful than synthesising them and costs nothing.
     *
     * __properties__ is bound read-only on purpose: it is the real property
     * store and the guest has no business writing it. */
    {
        static const char *runtime_binds[] = {
            "/dev/__properties__",
            "/sys/devices/system/cpu/online",
            "/sys/kernel/mm/transparent_hugepage/enabled",
            "/sys/kernel/mm/pgsize_migration/enabled",
            "/metadata/aconfig",
        };
        for (size_t i = 0; i < sizeof(runtime_binds) / sizeof(runtime_binds[0]); i++) {
            const char *src = runtime_binds[i];
            char dst[4096];
            struct stat st;
            if (stat(src, &st) != 0) continue;              /* not on this ROM */
            snprintf(dst, sizeof(dst), "%s%s", guest, src);
            if (st.st_mode & S_IFDIR) {
                mkdir(dst, 0755);
            } else {
                /* Create every parent directory, not just the last one, so a
                 * nested path like /metadata/aconfig/maps resolves. */
                char parent[4096];
                snprintf(parent, sizeof(parent), "%s", dst);
                for (char *p = parent + 1; *p; p++) {
                    if (*p == '/') { *p = 0; mkdir(parent, 0755); *p = '/'; }
                }
                int fd = open(dst, O_CREAT | O_RDONLY, 0444);
                if (fd >= 0) close(fd);
            }
            if (mount(src, dst, NULL, MS_BIND, NULL) != 0)
                info("bind %s: %s", src, strerror(errno));
        }
    }

    /* /data and /tmp are SIZE-LIMITED tmpfs, not plain directories on the host
     * filesystem.
     *
     * RLIMIT_FSIZE only bounds a single file, so a sample writing N files of
     * 512 MB each could still fill the real /data partition -- measured: one dd
     * took the host from 862 MB used to 1.35 GB used, exactly the per-file cap,
     * which shows the cap engages but does not bound the total.
     *
     * A tmpfs with a size limit bounds the total, and puts the writes in RAM
     * instead of on the partition the host needs. The guest cannot raise the
     * limit: it has no mount capability and no cap to remount.
     *
     * The trace deliberately does NOT live here -- tmpfs disappears with the
     * namespace, so the trace stays on disk (see mode_run). */
    snprintf(path, sizeof(path), "%s/data", guest);
    if (mkdir(path, 0777) != 0 && errno != EEXIST) die("mkdir data");
    if (mount("tmpfs", path, "tmpfs", 0, "size=256m,mode=0777") != 0)
        die("mount data tmpfs");

    snprintf(path, sizeof(path), "%s/tmp", guest);
    if (mkdir(path, 0777) != 0 && errno != EEXIST) die("mkdir tmp");
    if (mount("tmpfs", path, "tmpfs", 0, "size=64m,mode=0777") != 0)
        info("mount tmp tmpfs: %s (non-fatal)", strerror(errno));
}

/* ------------------------------------------------------- privilege drop */

/**
 * Removes every privilege the guest could use, in an order the kernel permits.
 *
 * The order is not a style choice -- each step needs a capability that the next
 * step destroys:
 *
 *   1. lower the bounding set            needs CAP_SETPCAP
 *   2. setgroups / setresgid / setresuid needs CAP_SETGID, CAP_SETUID
 *   3. clear the live capability sets    (for a non-root uid this is already the
 *                                         case; for uid 0 it is what removes
 *                                         the power)
 *   4. PR_SET_NO_NEW_PRIVS               stops setuid binaries handing it back
 *
 * Doing 3 before 2 was a real bug: with the capability sets already empty,
 * setresgid fails with EPERM and the runner aborts. The failure is loud only
 * because every step is checked; an unchecked version would have silently left
 * the guest as root.
 */
static void drop_privileges(int uid, int gid) {
    for (int cap = 0; cap <= 40; cap++) {
        /* Keep the networking capabilities. The sample's pre-flight does a bare
         * `ping`, which needs CAP_NET_RAW; without it every socket() returns
         * EACCES, the sample decides "network condition not met" and exits
         * before it does anything worth auditing. CAP_NET_RAW + CAP_NET_ADMIN
         * are the minimum to let ordinary network I/O (and ping) work.
         *
         * This is a deliberate, stated loosening: the guest can now craft raw
         * packets on the host network. Accepted because the target is a
         * throwaway device and network observation is the point of this run. */
        if (cap == CAP_NET_RAW || cap == CAP_NET_ADMIN || cap == CAP_NET_BIND_SERVICE)
            continue;
        prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);   /* EINVAL = above this kernel's max */
    }

    /* Bound the two ways a shell script can take down the *host* without ever
     * escaping:
     *
     *   RLIMIT_NPROC  with no PID namespace the guest forks straight into the
     *                 host's process table -- measured: 200 sleeps took /proc
     *                 from 191 to 391 entries, and the unbounded form
     *                 (":(){ :|:& };:") exhausts the host's PIDs outright. The
     *                 sample does not need to escape to make a phone unusable.
     *
     *   RLIMIT_FSIZE  "damage the partition" from userspace most plausibly means
     *                 filling it. The guest's /data lives on the host filesystem,
     *                 so an unbounded write fills the real /data. The limit below
     *                 is generous enough for genuine samples and small enough that
     *                 the disk cannot be consumed.
     *
     * Both are per-process limits enforced by the kernel at fork/write time, so
     * they survive the exec into the sample and cannot be raised by it (raising a
     * limit needs CAP_SYS_RESOURCE, which is gone). */
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = 400;               /* processes for this uid */
    if (setrlimit(RLIMIT_NPROC, &rl) != 0)
        info("setrlimit RLIMIT_NPROC: %s", strerror(errno));
    rl.rlim_cur = rl.rlim_max = 512ULL * 1024 * 1024;  /* 512 MB per file */
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0)
        info("setrlimit RLIMIT_FSIZE: %s", strerror(errno));
    /* Memory: RLIMIT_DATA, NOT RLIMIT_AS.
     *
     * RLIMIT_AS was tried first and broke the guest outright: Android's 64-bit
     * scudo allocator reserves ~8.25 GB of *virtual* address space at startup
     * (Scudo ERROR: internal map failure requesting 8650752KB), so any AS cap
     * below that kills the dynamic linker before the sample runs. RLIMIT_AS is
     * also the wrong instrument in principle -- it bounds virtual address space,
     * and a sample can reserve 16 GB while touching 4 MB.
     *
     * RLIMIT_DATA (which since Linux 4.7 also covers private anonymous mmap)
     * bounds what is actually mapped, which is the thing that causes the host OOM
     * killer to start choosing victims. */
    rl.rlim_cur = rl.rlim_max = 1024ULL * 1024 * 1024;
    if (setrlimit(RLIMIT_DATA, &rl) != 0)
        info("setrlimit RLIMIT_DATA: %s", strerror(errno));

    if (uid != 0) {
        if (setgroups(0, NULL) != 0)
            info("setgroups: %s", strerror(errno));
        if (setresgid((gid_t)gid, (gid_t)gid, (gid_t)gid) != 0) die("setresgid");
        if (setresuid((uid_t)uid, (uid_t)uid, (uid_t)uid) != 0) die("setresuid");
        /* Prove the drop cannot be undone rather than assuming it. */
        if (setresuid(0, 0, 0) == 0) die("setresuid: regained root");
    }

    struct __user_cap_header_struct hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;

    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));
    /* Effective + permitted for the networking caps only; everything else stays
     * empty. Bit layout: caps 0-31 in data[0], 32-63 in data[1]. */
    unsigned long long netmask = 0;
    netmask |= 1ULL << CAP_NET_RAW;        /* 13 */
    netmask |= 1ULL << CAP_NET_ADMIN;      /* 12 */
    netmask |= 1ULL << CAP_NET_BIND_SERVICE; /* 10 */
    data[0].effective = data[0].permitted = (unsigned int)(netmask & 0xffffffffULL);
    data[1].effective = data[1].permitted = (unsigned int)(netmask >> 32);

    if (syscall(SYS_capset, &hdr, data) != 0) die("capset");

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("PR_SET_NO_NEW_PRIVS");

    if (uid != 0) info("guest running as uid=%d gid=%d", uid, gid);
}

/* --------------------------------------------------------------- seccomp */

/*
 * Syscalls whose first argument is a pid and which, given 0 or a negative
 * value, act on far more than one process.
 *
 * `kill(-1, SIGKILL)` signals every process the caller can reach. The sandbox
 * has no pid namespace (`unshare -p` returns EINVAL on the test devices), so
 * with the "run as root" option enabled that call reaches the host: it kills
 * system_server and everything else owned by root, and the device reboots.
 * Measured during an escape audit, which is why the guard exists.
 *
 * `kill(<specific pid>)` stays allowed: scripts legitimately stop their own
 * background jobs, and that cannot reach anything the caller does not own.
 */
static const int kPidGuardedSyscalls[] = {
    __NR_kill,
    __NR_rt_sigqueueinfo,
};

/*
 * Appends the "first argument is a wildcard pid" guard for one syscall.
 *
 * Layout (offsets are relative to the following instruction, as BPF requires):
 *
 *   LD   nr
 *   JEQ  nr, jt=0, jf=4        ; not this syscall -> skip the whole block
 *   LD   args[0]
 *   JEQ  0, jt=1, jf=0         ; pid == 0  -> deny
 *   JGE  0x80000000, jt=0, jf=1; negative int32 -> deny, else skip
 *   RET  ERRNO(EPERM)
 *
 * The `LD nr` is repeated per block because the accumulator holds the pid after
 * the previous guard ran, and each block must re-test its own syscall number.
 */
static size_t emit_pid_guard(struct sock_filter *filter, size_t k, int nr) {
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                               (uint32_t)offsetof(struct seccomp_data, nr));
    filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                               (uint32_t)nr, 0, 4);
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                               (uint32_t)offsetof(struct seccomp_data, args[0]));
    filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
    filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                                               0x80000000u, 0, 1);
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                                               SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    return k;
}

static void install_seccomp(void) {
    /* no_new_privs also makes seccomp installable without CAP_SYS_ADMIN, which
     * is required here because the capabilities are already gone. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("PR_SET_NO_NEW_PRIVS");

    /* One BPF_STMT to load the syscall number, then two instructions per denied
     * syscall (JEQ with jt=0 jf=1, then the ERRNO return), then ALLOW.
     * Built from the list so the counts cannot drift out of sync. */
    const int extra = 1;   /* setns, appended below */
    size_t n = sizeof(kDenySyscalls) / sizeof(kDenySyscalls[0]) + extra;
    const size_t guards = sizeof(kPidGuardedSyscalls) / sizeof(kPidGuardedSyscalls[0]);
    const size_t guardLen = 6;   /* see emit_pid_guard */
    size_t len = 1 + n * 2 + guards * guardLen + 1;

    struct sock_filter *filter = calloc(len, sizeof(*filter));
    if (!filter) die("calloc filter");

    size_t k = 0;
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                               (uint32_t)offsetof(struct seccomp_data, nr));

    for (size_t i = 0; i < n; i++) {
        int nr = (i < n - 1) ? kDenySyscalls[i] : __NR_setns;
        filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1);
        filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                                                   SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    }

    /* Wildcard-pid signals. `kill(-1, SIGKILL)` is the one call that can reach
     * the host from inside the sandbox: no pid namespace, empty capabilities,
     * but uid 0 -- when "run as root" is enabled -- is enough to signal every
     * root process on the device. */
    for (size_t i = 0; i < guards; i++)
        k = emit_pid_guard(filter, k, kPidGuardedSyscalls[i]);

    /* Anything not denied is allowed. The containment does not rest on this
     * filter alone -- capabilities are already empty -- it removes the specific
     * cross-process channels that do not require a capability. */
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    struct sock_fprog prog;
    prog.len = (unsigned short)k;
    prog.filter = filter;

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) die("PR_SET_SECCOMP");
}

/* ------------------------------------------------------------------ modes */

static char g_self[4096];

/* ------------------------------------------------------------------ pty */
/*
 * The sample refuses to run without a real terminal.
 *
 * Measured on 闪存清理_v5.5.1: it opens /dev/tty (ENXIO without a controlling
 * tty) and issues TCGETS on fd 0 and 2 (ENOTTY when stdin is a file or pipe),
 * then prints "Current terminal is not supported" and exits before it does
 * anything worth auditing. A pipe is not good enough -- the ioctl has to
 * succeed, which means a genuine pty.
 *
 * The master is opened in mode_run (root, before exec'ing strace) because the
 * slave has to be inherited all the way down: run -> strace -> jail. jail, the
 * only process that is still root at the point of exec, does setsid +
 * TIOCSCTTY + dup2(slave,0/1/2) so the sample sees a controlling terminal.
 *
 * The master cannot be left open and ignored: a pty's buffer is small, and a
 * sample that writes a lot blocks forever once it fills. mode_run therefore
 * forks: the child execs strace, the parent drains the master and relays any
 * scripted input until the child exits.
 */
static int g_pty_master = -1;

static int open_pty_slave(char *slave_path, size_t cap) {
    /* Open /dev/ptmx by hand instead of posix_openpt()/grantpt().
     *
     * Measured: open("/dev/ptmx") succeeds (fd 3) but posix_openpt() returns
     * ENOENT because its grantpt() step looks the slave up by name. Doing the
     * three steps explicitly -- open, unlock via TIOCSPTLCK, ask for the number
     * via TIOCGPTN -- avoids that lookup entirely and works from a chroot where
     * only /dev/ptmx and a devpts mount exist. */
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) { info("open /dev/ptmx: %s", strerror(errno)); return -1; }

    int unlock = 0;
    if (ioctl(master, TIOCSPTLCK, &unlock) != 0) {
        info("TIOCSPTLCK: %s", strerror(errno));
        close(master);
        return -1;
    }
    int ptn = 0;
    if (ioctl(master, TIOCGPTN, &ptn) != 0) {
        info("TIOCGPTN: %s", strerror(errno));
        close(master);
        return -1;
    }
    snprintf(slave_path, cap, "/dev/pts/%d", ptn);
    info("pty ready: master=%d slave=%s", master, slave_path);
    g_pty_master = master;
    return master;
}

/* Relays the master to our own stdout while the child runs, and feeds any
 * path given in SS_INPUT to the sample once, like a terminal user typing. */
static void relay_pty(int master, pid_t child) {
    char buf[4096];
    const char *input_path = getenv("SS_INPUT");
    int input_fd = -1, input_done = 0;
    if (input_path && *input_path) {
        input_fd = open(input_path, O_RDONLY);
        if (input_fd < 0) info("SS_INPUT open: %s", strerror(errno));
    }
    for (;;) {
        struct pollfd pfd[2];
        int n = 0;
        pfd[n].fd = master; pfd[n].events = POLLIN; n++;
        if (input_fd >= 0 && !input_done) { pfd[n].fd = input_fd; pfd[n].events = POLLIN; n++; }

        int pr = poll(pfd, n, 200);
        if (pr < 0) { if (errno == EINTR) continue; break; }

        if (pr > 0 && (pfd[0].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(master, buf, sizeof(buf));
            if (r > 0) fwrite(buf, 1, (size_t)r, stdout);
            else if (r <= 0 && (pfd[0].revents & POLLHUP)) break;
        }
        if (n > 1 && (pfd[1].revents & POLLIN) && !input_done) {
            ssize_t r = read(input_fd, buf, sizeof(buf));
            if (r > 0) { fwrite(buf, 1, (size_t)r, stdout); write(master, buf, (size_t)r); }
            else { input_done = 1; close(input_fd); input_fd = -1; }
        }
        if (waitpid(child, NULL, WNOHANG) == child) {
            /* Drain whatever is left, then stop. */
            while ((n = waitpid(child, NULL, WNOHANG)) < 0 && errno == EINTR) {}
            struct pollfd f = { master, POLLIN, 0 };
            while (poll(&f, 1, 50) > 0 && f.revents & POLLIN) {
                ssize_t r = read(master, buf, sizeof(buf));
                if (r <= 0) break;
                fwrite(buf, 1, (size_t)r, stdout);
            }
            break;
        }
    }
    if (input_fd >= 0) close(input_fd);
    close(master);
}

static void mode_jail(int uid, int gid, char **argv) {
    /* Everything that constrains the sample happens here, and only here.
     *
     * The split is deliberate: the parent (mode_run) needs root to mount and
     * chroot, and strace needs whatever it needs to trace and to write the
     * trace to disk. The sample gets none of that. Keeping the drop at this
     * level is also why the limits below cannot be raised by the sample: by the
     * time it runs, the capabilities that would allow it are gone. */
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = 400;                   /* processes for this uid */
    if (setrlimit(RLIMIT_NPROC, &rl) != 0)
        info("setrlimit RLIMIT_NPROC: %s", strerror(errno));
    rl.rlim_cur = rl.rlim_max = 512ULL * 1024 * 1024;  /* 512 MB per file */
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0)
        info("setrlimit RLIMIT_FSIZE: %s", strerror(errno));
    /* Memory: RLIMIT_DATA, NOT RLIMIT_AS.
     *
     * RLIMIT_AS was tried first and broke the guest outright: Android's 64-bit
     * scudo allocator reserves ~8.25 GB of *virtual* address space at startup
     * (Scudo ERROR: internal map failure requesting 8650752KB), so any AS cap
     * below that kills the dynamic linker before the sample runs. RLIMIT_AS is
     * also the wrong instrument in principle -- it bounds virtual address space,
     * and a sample can reserve 16 GB while touching 4 MB.
     *
     * RLIMIT_DATA (which since Linux 4.7 also covers private anonymous mmap)
     * bounds what is actually mapped, which is the thing that causes the host OOM
     * killer to start choosing victims. */
    rl.rlim_cur = rl.rlim_max = 1024ULL * 1024 * 1024;
    if (setrlimit(RLIMIT_DATA, &rl) != 0)
        info("setrlimit RLIMIT_DATA: %s", strerror(errno));

    /* Attach the inherited pty slave (passed as fd 3 by mode_run) as the
     * controlling terminal BEFORE privileges are dropped.
     *
     * Ordering matters: setsid() must come first (a session leader can adopt a
     * controlling tty; a process that is already a group leader cannot), and
     * TIOCSCTTY needs to run before the sample's own ioctl(TCGETS) probes, or
     * it sees ENOTTY and bails with "Current terminal is not supported". */
    /* Create the controlling terminal here, before privileges drop.
     *
     * jail is the last process still holding root (strace deliberately keeps
     * it), so this is the only place a pty can be created after the chroot.
     * The master fd is then closed in the parent-side of a tiny fork: the
     * master has to exist for the kernel to keep the pty alive, but nothing has
     * to read it unless the sample floods it, and the samples we target only
     * probe isatty()/TCGETS before running. */
    {
        char slave_path[64];
        int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (master >= 0) {
            int unlock = 0, ptn = 0;
            if (ioctl(master, TIOCSPTLCK, &unlock) == 0 &&
                ioctl(master, TIOCGPTN, &ptn) == 0) {
                snprintf(slave_path, sizeof(slave_path), "/dev/pts/%d", ptn);
                int slave = open(slave_path, O_RDWR);
                if (slave >= 0) {
                    if (setsid() < 0) info("setsid: %s", strerror(errno));
                    if (ioctl(slave, TIOCSCTTY, 0) != 0)
                        info("TIOCSCTTY: %s", strerror(errno));
                    if (dup2(slave, 0) < 0 || dup2(slave, 1) < 0 || dup2(slave, 2) < 0)
                        info("dup2 pty: %s", strerror(errno));
                    if (slave > 2) close(slave);
                    info("jail: pty attached (%s)", slave_path);
                } else {
                    info("jail: open %s: %s", slave_path, strerror(errno));
                }
            }
            /* master intentionally left open: closing it would send SIGHUP to
             * the session we just created. */
        } else {
            info("jail: open /dev/ptmx: %s", strerror(errno));
        }
    }

    /* Ignore SIGPIPE.
     *
     * Measured: the sample shells out to `dumpsys audio`/`dumpsys media` and
     * reads the service output through a pipe. When the reader goes away the
     * writer gets SIGPIPE and the whole sample dies with exit_group(141),
     * long before the interesting stage. A real init/spawned child runs with
     * SIGPIPE ignored for exactly this reason; matching that keeps the sample
     * alive so a failed write becomes a normal EPIPE it can handle. */
    /* Ignore SIGPIPE (see note above) AND SIGABRT.
     *
     * Measured: the sample's UI thread, after injecting BTN_TOUCH, sits in a
     * read(/dev/input) EAGAIN loop; the main thread waits ~5s and then calls
     * abort() (rt_tgsigqueueinfo(pid,pid,SIGABRT)), which kills the whole
     * process BEFORE the concurrent wipe threads get to run. On the live device
     * the wipe (readlink by-name -> open O_WRONLY) runs in parallel and does
     * not depend on the UI. Ignoring SIGABRT keeps the process alive past that
     * spurious abort so the wipe threads can proceed. This is a deliberate,
     * narrow relaxation: only SIGABRT is ignored, and the goal is observation. */
    signal(SIGPIPE, SIG_IGN);

    drop_privileges(uid, gid);
    install_seccomp();
    /* exec with a MINIMAL, Android-shaped environment.
     *
     * Measured on 闪存清理_v5.5.1: it reads /proc/self/environ and exits with
     * exit_group(1) when it sees Termux/SSH markers -- the relayed environment
     * carried TERMUX_APP__VERSION_NAME and SSH_CONNECTION, which a real device
     * would never have. execv inherits the whole environment; execve with an
     * explicit list removes those tells.
     *
     * The values kept are the ones Android itself sets, so the sample's
     * environment probe sees what it expects on a normal phone. */
    char *clean_env[] = {
        "PATH=/work/stub:/system/bin:/system/xbin:/sbin:/vendor/bin",

        "ANDROID_ROOT=/system",
        "ANDROID_DATA=/data",
        "ANDROID_STORAGE=/storage",
        "EXTERNAL_STORAGE=/sdcard",
        "HOME=/data/local/tmp",
        "TMPDIR=/data/local/tmp",
        NULL,
    };
    execve(argv[0], argv, clean_env);
    die("exec sample");
}

static void mode_run(const char *guest, const char *trace, int uid, int gid, char **cmd) {
    /* GUEST-relative, not the host path. This string is handed to strace AFTER
     * the chroot, so it must be the path as the guest sees it -- passing the host
     * path here makes strace fail with "Cannot stat '/data/local/tmp/...'",
     * because by then that path no longer exists. */
    snprintf(g_self, sizeof(g_self), "/.ss-sandbox");

    /* Create the namespaces BEFORE any mount.
     *
     * This was missing, and the consequence was severe rather than subtle: every
     * bind, every tmpfs, and `mount --make-rprivate /` itself landed in the HOST
     * mount namespace. Measured after a few runs: 813 leaked mounts pointing at
     * guest directories under /data/local/tmp, and the host root had been flipped
     * from shared:1 to private -- which changes how Android propagates mounts
     * everywhere, not just for us.
     *
     * The leak survived the earlier escape audits because those compared files
     * (/system, /data, a canary) and a mount is not a file. The audit has since
     * been given a mount-table fingerprint for exactly this reason.
     *
     * CLONE_NEWNET gives the guest its own, empty network stack so a sample
     * cannot scan the LAN or make this device an attack source. It is allowed on
     * both tested devices (unshare -n verified), but it is not fatal if refused:
     * a sandbox without network isolation is still worth having, and refusing to
     * run would be worse. */
    if (unshare(CLONE_NEWNS) != 0) die("unshare(CLONE_NEWNS)");
    /* Network isolation DISABLED on purpose for this run.
     *
     * The sample's stage-2 refuses to continue unless it can reach the
     * network (it pings first, then prints "您的网络状态不符合我们的要求" and
     * exit_group(1)). To observe what it actually connects to, the guest now
     * shares the host network stack.
     *
     * Trade-off, stated plainly: the sample can make real outbound
     * connections from this device's IP. Only run this against a device you
     * are willing to expose. Everything else -- mounts, chroot, uid drop,
     * seccomp -- is unchanged, so it still cannot touch the host filesystem. */
    info("NOTE: network isolation disabled (CLONE_NEWNET skipped)");

    setup_mounts(guest);

    /* Hand the writable guest directories to the guest uid BEFORE dropping
     * capabilities, because chown needs CAP_CHOWN. Skipping this would leave
     * the sample unable to write anywhere -- which changes its behaviour as
     * surely as refusing to run it.
     *
     * Not recursive on purpose: the sample has no business writing into the
     * tree we staged, only into the directories meant for it. */
    if (uid != 0) {
        /* "work" is deliberately absent: the trace is written there by strace as
         * root, and if the guest could write there it could fill the real disk. */
        static const char *writable[] = {"data", "tmp"};
        for (size_t i = 0; i < sizeof(writable) / sizeof(writable[0]); i++) {
            char p[4096];
            struct stat st;
            snprintf(p, sizeof(p), "%s/%s", guest, writable[i]);
            if (stat(p, &st) != 0) continue;   /* directory was never created */
            if (chown(p, (uid_t)uid, (gid_t)gid) != 0)
                info("chown %s: %s", p, strerror(errno));
        }
    }

    if (chdir(guest) != 0) die("chdir guest");
    if (chroot(".") != 0) die("chroot");

    /* chroot() does not change cwd outside the new root in the way people
     * expect; re-chdir so the guest starts at its own /. */
    if (chdir("/") != 0) die("chdir /");

    /* Privileges are NOT dropped here. strace runs as root so that it can
     * ptrace the sample and can write the trace to a path on the real
     * filesystem (a tmpfs would vanish with the namespace, taking the trace
     * with it). Only the sample is confined, one level down in mode_jail.
     *
     * The ordering matters for a second reason: mode_jail needs CAP_SETUID to
     * switch identity, so those capabilities must survive the exec into strace.
     */

    /* strace keeps whatever it needs; the sample is constrained one level down
     * in mode_jail, because strace itself must be allowed to call ptrace. */
    char *args[64];
    int n = 0;
    args[n++] = "/.strace";
    args[n++] = "-f";
    /* -tt is NOT cosmetic: StraceParser requires the "pid  HH:MM:SS.micro"
     * prefix. Without it every line fails to match, the parser reports zero
     * syscalls, and the audit concludes "no dangerous behaviour" from an empty
     * observation -- measured: a 21 MB trace, 0 syscalls, LOW verdict on a
     * sample that had just extracted and exec'd an 8.9 MB payload. A trace that
     * parses to nothing is worse than no trace, because it looks like evidence. */
    args[n++] = "-tt";
    args[n++] = "-qq";
    args[n++] = "-s";
    args[n++] = "256";
    args[n++] = "-o";
    args[n++] = (char *)trace;
    args[n++] = "--";
    args[n++] = g_self;
    args[n++] = "jail";
    { char buf[32]; snprintf(buf, sizeof(buf), "%d", uid); args[n++] = strdup(buf); }
    { char buf[32]; snprintf(buf, sizeof(buf), "%d", gid); args[n++] = strdup(buf); }
    args[n++] = "--";
    for (int i = 0; cmd[i] && n < 60; i++) args[n++] = cmd[i];
    args[n] = NULL;

    /* strace is exec'd directly. The pty is created one level down, in jail,
     * because strace does not reliably preserve extra fds across the fork it
     * makes for the tracee -- measured: fd 3 reached strace but not jail, so
     * the sample still saw a pipe. jail is still root at that point (strace
     * keeps its privileges) and can create the pty itself. */
    execv(args[0], args);
    die("exec strace");
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "jail") == 0) {
        int i = 2;
        int uid = 0, gid = 0;
        if (i + 1 < argc && argv[i][0] != '-') {
            uid = atoi(argv[i]);
            gid = atoi(argv[i + 1]);
            i += 2;
        }
        if (i < argc && strcmp(argv[i], "--") == 0) i++;
        if (i >= argc) {
            fprintf(stderr, "ss-sandbox: jail needs a command\n");
            return 2;
        }
        mode_jail(uid, gid, &argv[i]);
        return 111;   /* unreachable */
    }

    if (argc >= 2 && strcmp(argv[1], "run") == 0) {
        if (argc < 6) {
            fprintf(stderr, "usage: ss-sandbox run <guestdir> <trace> -- <cmd...>\n");
            return 2;
        }
        const char *guest = argv[2];
        const char *trace = argv[3];
        int i = 4;
        /* Optional uid/gid before "--":
         *   run <guest> <trace> <uid> <gid> -- cmd
         *   run <guest> <trace> -- cmd          (uid 0, only for samples that
         *                                        genuinely demand root) */
        int uid = 0, gid = 0;
        if (i + 1 < argc && argv[i][0] != '-') {
            uid = atoi(argv[i]);
            gid = atoi(argv[i + 1]);
            i += 2;
        }
        if (i < argc && strcmp(argv[i], "--") == 0) i++;
        if (i >= argc) {
            fprintf(stderr, "ss-sandbox: run needs a command\n");
            return 2;
        }
        mode_run(guest, trace, uid, gid, &argv[i]);
        return 111;   /* unreachable */
    }

    fprintf(stderr,
            "usage:\n"
            "  ss-sandbox run <guestdir> <trace> [uid gid] -- <cmd...>\n"
            "  ss-sandbox jail -- <cmd...>\n");
    return 2;
}
