/*
 * C POSIX/FreeBSD shim for unified ps5-logd v0.2.0:
 * - Single non-blocking /dev/klog owner (+ --klog-probe diagnostic helper)
 * - CrashFsWatcher scanning /data/crash, /user/temp, /data/ps5-crash-mcp,
 *   /data/ps5launcher (strictly blocking traversal, dotfiles, and pin.txt)
 * - Optional atomic crash report persistence (--persist-crashes <dir>)
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ps5/klog.h>

typedef struct {
    uint32_t root_idx;
    uint32_t _pad;
    uint64_t size_bytes;
    int64_t mtime_sec;
    char name[64];
} Ps5DiskCrashReport;

static int g_klog_fd = -1;
static int g_klog_last_errno = 0;

static const char *const k_root_names[4] = {
    "crash",
    "temp",
    "local",
    "launcher",
};

static const char *const k_root_dirs[4] = {
    "/data/crash",
    "/user/temp",
    "/data/ps5-crash-mcp",
    "/data/ps5launcher",
};

int32_t ps5_log_klog_open(void) {
    if (g_klog_fd >= 0) return 1;
    int fd = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        g_klog_last_errno = errno;
        return 0;
    }
    g_klog_fd = fd;
    g_klog_last_errno = 0;
    return 1;
}

int32_t ps5_log_klog_last_errno(void) {
    return g_klog_last_errno;
}

void ps5_log_klog_close(void) {
    if (g_klog_fd >= 0) {
        close(g_klog_fd);
        g_klog_fd = -1;
    }
}

int32_t ps5_log_klog_read_chunk(uint8_t *out_buf, uint32_t cap) {
    if (!out_buf || cap == 0) return 0;
    if (g_klog_fd < 0) {
        if (!ps5_log_klog_open()) return -g_klog_last_errno;
    }
    ssize_t r = read(g_klog_fd, out_buf, cap);
    if (r > 0) return (int32_t)r;
    if (r == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    int e = errno;
    g_klog_last_errno = e;
    close(g_klog_fd);
    g_klog_fd = -1;
    return -e;
}

/* Diagnostic mode (--klog-probe): test double-open in same process & emit 20 probe lines. */
int32_t ps5_log_run_klog_probe(void) {
    int fd1 = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    int e1 = (fd1 < 0) ? errno : 0;
    int fd2 = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    int e2 = (fd2 < 0) ? errno : 0;
    if (fd2 >= 0) close(fd2);
    if (fd1 >= 0) close(fd1);

    for (int i = 1; i <= 20; i++) {
        klog_printf("KLOG_PROBE_SEQ=%02d\n", i);
    }

    int out = open("/user/temp/klog_probe_result.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out >= 0) {
        char buf[384];
        int n = snprintf(buf, sizeof(buf),
                         "open1_fd=%d open1_errno=%d (%s)\n"
                         "open2_fd=%d open2_errno=%d (%s)\n"
                         "emitted_lines=20\n",
                         fd1, e1, strerror(e1),
                         fd2, e2, strerror(e2));
        if (n > 0) (void)write(out, buf, (size_t)n);
        close(out);
    }
    return (e2 == EBUSY || e1 == EBUSY) ? EBUSY : 0;
}

static int str_contains_ci(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int is_safe_crash_filename(const char *name) {
    if (!name || !name[0] || name[0] == '.') return 0;
    if (strcasecmp(name, "pin.txt") == 0) return 0;
    size_t len = strlen(name);
    if (len >= 64) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\') return 0;
        if (c == '.' && i + 1 < len && name[i + 1] == '.') return 0;
        if (!isalnum(c) && c != '.' && c != '-' && c != '_') return 0;
    }
    return 1;
}

static int is_interesting_ext(const char *name) {
    const char *dot = strrchr(name, '.');
    if (!dot) return 0;
    return strcasecmp(dot, ".txt") == 0 ||
           strcasecmp(dot, ".log") == 0 ||
           strcasecmp(dot, ".dmp") == 0 ||
           strcasecmp(dot, ".core") == 0 ||
           strcasecmp(dot, ".crash") == 0 ||
           strcasecmp(dot, ".json") == 0;
}

uint32_t ps5_crash_fs_list_reports(const char *search,
                                   Ps5DiskCrashReport *out,
                                   uint32_t max_out,
                                   uint32_t *total_out) {
    Ps5DiskCrashReport buf[64];
    uint32_t count = 0;
    uint32_t total = 0;

    for (uint32_t r = 0; r < 4; r++) {
        DIR *d = opendir(k_root_dirs[r]);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (!is_safe_crash_filename(de->d_name)) continue;
            if (!is_interesting_ext(de->d_name)) continue;
            if (search && search[0] &&
                !str_contains_ci(de->d_name, search) &&
                !str_contains_ci(k_root_names[r], search)) {
                continue;
            }
            char full[256];
            int n = snprintf(full, sizeof(full), "%s/%s", k_root_dirs[r], de->d_name);
            if (n <= 0 || (size_t)n >= sizeof(full)) continue;
            struct stat st;
            if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            total++;
            if (count < 64) {
                memset(&buf[count], 0, sizeof(buf[count]));
                buf[count].root_idx = r;
                buf[count].size_bytes = (uint64_t)st.st_size;
                buf[count].mtime_sec = (int64_t)st.st_mtime;
                strncpy(buf[count].name, de->d_name, sizeof(buf[count].name) - 1);
                count++;
            }
        }
        closedir(d);
    }

    if (total_out) *total_out = total;
    if (!out || max_out == 0) return 0;

    for (uint32_t i = 1; i < count; i++) {
        Ps5DiskCrashReport key = buf[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 && buf[j].mtime_sec < key.mtime_sec) {
            buf[j + 1] = buf[j];
            j--;
        }
        buf[j + 1] = key;
    }

    uint32_t ret = count < max_out ? count : max_out;
    memcpy(out, buf, (size_t)ret * sizeof(Ps5DiskCrashReport));
    return ret;
}

int32_t ps5_crash_fs_read_slice(uint32_t root_idx,
                                const char *filename,
                                uint64_t offset,
                                uint8_t *out_buf,
                                uint32_t max_bytes,
                                uint64_t *file_size_out) {
    if (root_idx >= 4 || !is_safe_crash_filename(filename) || !out_buf || max_bytes == 0) {
        return -EINVAL;
    }
    char full[256];
    int n = snprintf(full, sizeof(full), "%s/%s", k_root_dirs[root_idx], filename);
    if (n <= 0 || (size_t)n >= sizeof(full)) return -ENAMETOOLONG;

    int fd = open(full, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (file_size_out) *file_size_out = (uint64_t)st.st_size;

    if (offset >= (uint64_t)st.st_size) {
        close(fd);
        return 0;
    }
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    uint32_t total = 0;
    while (total < max_bytes) {
        ssize_t r = read(fd, out_buf + total, max_bytes - total);
        if (r > 0) {
            total += (uint32_t)r;
        } else if (r == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            int e = errno;
            close(fd);
            return total > 0 ? (int32_t)total : -e;
        }
    }
    close(fd);
    return (int32_t)total;
}

int32_t ps5_crash_persist_atomic(const char *dir,
                                 uint64_t report_id,
                                 const uint8_t *data,
                                 uint32_t data_len) {
    if (!dir || !dir[0] || !data) return -EINVAL;
    (void)mkdir(dir, 0755);

    char final_path[256];
    char tmp_path[280];
    int nf = snprintf(final_path, sizeof(final_path), "%s/crash_%llu.txt",
                      dir, (unsigned long long)report_id);
    int nt = snprintf(tmp_path, sizeof(tmp_path), "%s/crash_%llu.txt.tmp",
                      dir, (unsigned long long)report_id);
    if (nf <= 0 || (size_t)nf >= sizeof(final_path) ||
        nt <= 0 || (size_t)nt >= sizeof(tmp_path)) {
        return -ENAMETOOLONG;
    }

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -errno;

    uint32_t written = 0;
    while (written < data_len) {
        ssize_t w = write(fd, data + written, data_len - written);
        if (w > 0) {
            written += (uint32_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            int e = errno ? errno : EIO;
            close(fd);
            unlink(tmp_path);
            return -e;
        }
    }
    (void)fsync(fd);
    close(fd);

    if (rename(tmp_path, final_path) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }
    return 0;
}
