/*
 * norvi-flock — Minimal kernel flock(2) exec wrapper for NETGEAR RS700S (Norvi v1.0.9-omada).
 *
 * Usage:
 *   norvi-flock --version
 *   norvi-flock [-n | -w <seconds>] <lockfile> -- <cmd> [args...]
 *
 * Security & concurrency properties:
 *   - Opens <lockfile> with O_CREAT | O_RDWR | O_NOFOLLOW (mode 0600); refuses symlinks.
 *   - Moves lock fd to fixed descriptor 9 (NORVI_LOCK_FD=9, without FD_CLOEXEC) and calls
 *     execvp() directly (NO separate wrapper process).
 *   - Therefore the worker and all foreground mutating subprocesses hold the kernel flock(2)
 *     directly: no contender can enter while the worker or any foreground mutating descendant
 *     remains alive, and the kernel releases flock(2) atomically once all lock-holding
 *     processes exit or are terminated (including SIGKILL/OOM).
 *   - Prebuilt stock daemons that do not close arbitrary fds on daemonize (e.g., hostapd -B)
 *     must close fd 9 (9>&-) at exec to avoid permanent lock retention; the calling worker
 *     still holds fd 9 synchronously across daemon startup and readiness verification.
 *   - Uses CLOCK_MONOTONIC for -w timeouts (immune to NTP wall-clock jumps at boot).
 *   - Exits 75 (EX_TEMPFAIL) when lock cannot be acquired (-n or -w timeout).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NORVI_FLOCK_VERSION "1.0.1"
#define NORVI_LOCK_FD 9
#define EXIT_LOCK_BUSY 75

static long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -1;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void usage(void) {
    fprintf(stderr, "Usage: norvi-flock [-n | -w <sec>] <lockfile> -- <cmd> [args...]\n");
}

int main(int argc, char **argv) {
    int nonblock = 0;
    long wait_sec = -1;
    int i = 1;

    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("norvi-flock %s\n", NORVI_FLOCK_VERSION);
        return 0;
    }

    while (i < argc) {
        if (strcmp(argv[i], "-n") == 0) {
            nonblock = 1;
            i++;
        } else if (strcmp(argv[i], "-w") == 0) {
            if (i + 1 >= argc) {
                usage();
                return 2;
            }
            char *end = NULL;
            errno = 0;
            long v = strtol(argv[i + 1], &end, 10);
            if (errno != 0 || end == argv[i + 1] || *end != '\0' || v < 0 || v > 86400) {
                fprintf(stderr, "norvi-flock: invalid -w timeout\n");
                return 2;
            }
            wait_sec = v;
            i += 2;
        } else {
            break;
        }
    }

    if (nonblock && wait_sec >= 0) {
        fprintf(stderr, "norvi-flock: -n and -w are mutually exclusive\n");
        return 2;
    }
    if (i + 2 >= argc || strcmp(argv[i + 1], "--") != 0) {
        usage();
        return 2;
    }

    const char *lockfile = argv[i];
    char **cmd = &argv[i + 2];

    int fd = open(lockfile, O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "norvi-flock: open(%s): %s\n", lockfile, strerror(errno));
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "norvi-flock: %s is not a regular file\n", lockfile);
        close(fd);
        return 1;
    }

    if (nonblock) {
        for (;;) {
            if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                close(fd);
                return EXIT_LOCK_BUSY;
            }
            fprintf(stderr, "norvi-flock: flock(%s): %s\n", lockfile, strerror(errno));
            close(fd);
            return 1;
        }
    } else if (wait_sec >= 0) {
        long long start = now_ms();
        if (start < 0) {
            close(fd);
            return 1;
        }
        long long deadline = start + (long long)wait_sec * 1000LL;
        for (;;) {
            if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno != EWOULDBLOCK && errno != EAGAIN) {
                fprintf(stderr, "norvi-flock: flock(%s): %s\n", lockfile, strerror(errno));
                close(fd);
                return 1;
            }
            long long now = now_ms();
            if (now < 0 || now >= deadline) {
                close(fd);
                return EXIT_LOCK_BUSY;
            }
            long long rem = deadline - now;
            struct timespec sl;
            long long sleep_ms = rem < 50 ? rem : 50;
            sl.tv_sec = (time_t)(sleep_ms / 1000LL);
            sl.tv_nsec = (long)((sleep_ms % 1000LL) * 1000000L);
            (void)nanosleep(&sl, NULL);
        }
    } else {
        for (;;) {
            if (flock(fd, LOCK_EX) == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "norvi-flock: flock(%s): %s\n", lockfile, strerror(errno));
            close(fd);
            return 1;
        }
    }

    if (fd != NORVI_LOCK_FD) {
        if (dup2(fd, NORVI_LOCK_FD) < 0) {
            fprintf(stderr, "norvi-flock: dup2(%d, %d): %s\n", fd, NORVI_LOCK_FD, strerror(errno));
            close(fd);
            return 1;
        }
        close(fd);
        fd = NORVI_LOCK_FD;
    }
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0 && (flags & FD_CLOEXEC)) {
        (void)fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC);
    }

    execvp(cmd[0], cmd);
    fprintf(stderr, "norvi-flock: execvp(%s): %s\n", cmd[0], strerror(errno));
    close(fd);
    return 127;
}
