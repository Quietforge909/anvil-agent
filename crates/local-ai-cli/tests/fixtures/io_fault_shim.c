#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static _Atomic int fault_phase = 0;

static void emit_marker(const char *marker) {
    (void)syscall(SYS_write, STDERR_FILENO, marker, strlen(marker));
    (void)syscall(SYS_write, STDERR_FILENO, "\n", (size_t)1);
}

static int mode_is(const char *expected) {
    const char *mode = getenv("LOCAL_AI_IO_FAULT_MODE");
    return mode != NULL && strcmp(mode, expected) == 0;
}

static int armed(void) {
    const char *path = getenv("LOCAL_AI_IO_FAULT_ARM_FILE");
    return path != NULL && access(path, F_OK) == 0;
}

static int target_matches(int fd) {
    const char *expected = getenv("LOCAL_AI_IO_FAULT_TARGET");
    if (!armed() || expected == NULL || expected[0] != '/') {
        return 0;
    }
    char proc_path[64];
    int written = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (written <= 0 || (size_t)written >= sizeof(proc_path)) {
        return 0;
    }
    char actual[PATH_MAX + 32];
    ssize_t length = readlink(proc_path, actual, sizeof(actual) - 1);
    if (length <= 0 || (size_t)length >= sizeof(actual)) {
        return 0;
    }
    actual[length] = '\0';
    return strcmp(actual, expected) == 0;
}

static int trigger_once(void) {
    int expected = 0;
    return atomic_compare_exchange_strong(&fault_phase, &expected, 1);
}

static ssize_t raw_write_call(int fd, const void *buffer, size_t count) {
    return (ssize_t)syscall(SYS_write, fd, buffer, count);
}

static ssize_t raw_pwrite_call(
    int fd,
    const void *buffer,
    size_t count,
    off64_t offset
) {
    return (ssize_t)syscall(SYS_pwrite64, fd, buffer, count, offset);
}

static ssize_t faulting_write(
    int fd,
    const void *buffer,
    size_t count,
    off64_t offset,
    int positional
) {
    if (!target_matches(fd)) {
        return positional
            ? raw_pwrite_call(fd, buffer, count, offset)
            : raw_write_call(fd, buffer, count);
    }
    if (mode_is("short_write")) {
        int phase = atomic_load(&fault_phase);
        if (phase == 0) {
            size_t partial = count > 1 ? count / 2 : count;
            ssize_t result = positional
                ? raw_pwrite_call(fd, buffer, partial, offset)
                : raw_write_call(fd, buffer, partial);
            if (result > 0) {
                atomic_store(&fault_phase, 1);
                emit_marker("LOCAL_AI_FAULT_FIRED:short_write:partial");
            }
            return result;
        }
        if (phase == 1) {
            atomic_store(&fault_phase, 2);
            emit_marker("LOCAL_AI_FAULT_FIRED:short_write:stop");
            errno = EIO;
            return -1;
        }
    }
    if (mode_is("disk_full") && trigger_once()) {
        emit_marker("LOCAL_AI_FAULT_FIRED:disk_full");
        errno = ENOSPC;
        return -1;
    }
    return positional
        ? raw_pwrite_call(fd, buffer, count, offset)
        : raw_write_call(fd, buffer, count);
}

ssize_t write(int fd, const void *buffer, size_t count) {
    return faulting_write(fd, buffer, count, 0, 0);
}

ssize_t pwrite64(int fd, const void *buffer, size_t count, off64_t offset) {
    return faulting_write(fd, buffer, count, offset, 1);
}

static int faulting_sync(int fd, long syscall_number) {
    if (target_matches(fd) && mode_is("fsync") && trigger_once()) {
        emit_marker("LOCAL_AI_FAULT_FIRED:fsync");
        errno = EIO;
        return -1;
    }
    return (int)syscall(syscall_number, fd);
}

int fsync(int fd) {
    return faulting_sync(fd, SYS_fsync);
}

int fdatasync(int fd) {
    return faulting_sync(fd, SYS_fdatasync);
}

static ssize_t raw_read_call(int fd, void *buffer, size_t count) {
    return (ssize_t)syscall(SYS_read, fd, buffer, count);
}

static ssize_t raw_pread_call(int fd, void *buffer, size_t count, off64_t offset) {
    return (ssize_t)syscall(SYS_pread64, fd, buffer, count, offset);
}

static ssize_t faulting_read(
    int fd,
    void *buffer,
    size_t count,
    off64_t offset,
    int positional
) {
    if (target_matches(fd) && mode_is("read") && trigger_once()) {
        emit_marker("LOCAL_AI_FAULT_FIRED:read");
        errno = EIO;
        return -1;
    }
    ssize_t result = positional
        ? raw_pread_call(fd, buffer, count, offset)
        : raw_read_call(fd, buffer, count);
    if (result > 0 && target_matches(fd) && mode_is("corruption")) {
        ((unsigned char *)buffer)[0] ^= UINT8_C(0xff);
        if (trigger_once()) {
            emit_marker("LOCAL_AI_FAULT_FIRED:corruption");
        }
    }
    return result;
}

ssize_t read(int fd, void *buffer, size_t count) {
    return faulting_read(fd, buffer, count, 0, 0);
}

ssize_t pread64(int fd, void *buffer, size_t count, off64_t offset) {
    return faulting_read(fd, buffer, count, offset, 1);
}
