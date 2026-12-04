#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char **environ;

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

static void die(const char *msg) {
    fprintf(stderr, "helper: %s: %s\n", msg, strerror(errno));
    exit(1);
}

static void slurp_stdin(int fd) {
    char buf[65536];
    for (;;) {
        ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            die("read stdin");
        }
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                die("write memfd");
            }
            off += w;
        }
    }
}

int main(int argc, char **argv) {
    // 期望的进程名：由启动器通过 HELPER_ARGV0 传入（a2b 场景即 a2b_name），
    // 未设置时保持默认 "c"。c 客户端会把 argv[0] 当作自身文件名上报远端，
    // 因此 argv[0] 必须与期望文件名一致，否则远端鉴权/通信失败。
    const char *procName = getenv("HELPER_ARGV0");
    if (!procName || !*procName) procName = "c";

    int fd = (int)syscall(SYS_memfd_create, procName, MFD_CLOEXEC);
    if (fd < 0) die("memfd_create");

    slurp_stdin(fd);
    if (fchmod(fd, 0755) != 0) die("fchmod");
    if (lseek(fd, 0, SEEK_SET) < 0) die("lseek");

    char **newArgv = calloc((size_t)argc + 1, sizeof(char *));
    if (!newArgv) die("calloc");
    newArgv[0] = (char *)procName;
    for (int i = 1; i < argc; i++) newArgv[i] = argv[i];
    newArgv[argc] = NULL;

    syscall(SYS_execveat, fd, "", newArgv, environ, AT_EMPTY_PATH);
    die("execveat");
    return 1;
}
