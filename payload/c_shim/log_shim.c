/*
 * C POSIX/FreeBSD shim for ps5-logd (PS5 Real-Time /dev/klog Streamer).
 * Maintains a persistent non-blocking /dev/klog descriptor so lines are
 * drained incrementally with zero SSD writes and zero blocking of the daemon.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

static int g_klog_fd = -1;

int32_t ps5_log_klog_open(void) {
    if (g_klog_fd >= 0) return 1;
    int fd = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return 0;
    g_klog_fd = fd;
    return 1;
}

int32_t ps5_log_klog_read_chunk(uint8_t *out_buf, uint32_t cap) {
    if (!out_buf || cap == 0) return 0;
    if (g_klog_fd < 0) {
        if (!ps5_log_klog_open()) return -ENOENT;
    }
    ssize_t r = read(g_klog_fd, out_buf, cap);
    if (r > 0) return (int32_t)r;
    if (r == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    /* Reopen on unexpected error */
    int e = errno;
    close(g_klog_fd);
    g_klog_fd = -1;
    return -e;
}
