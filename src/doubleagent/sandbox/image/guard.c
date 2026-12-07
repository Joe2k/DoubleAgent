/* Restrict the tracee's writes. The parent strace retains its own access to /out. */
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char *name) { perror(name); exit(125); }

static void allow_path(int ruleset, const char *path, uint64_t rights) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) fail(path);
    struct landlock_path_beneath_attr rule = {
        .allowed_access = rights, .parent_fd = fd
    };
    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
                &rule, 0) < 0) fail("landlock_add_rule");
    close(fd);
}

int main(int argc, char **argv) {
    if (argc < 2) return 125;
    const uint64_t writes = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
    const uint64_t changes = writes | LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM |
        LANDLOCK_ACCESS_FS_REFER;
    struct landlock_ruleset_attr attr = { .handled_access_fs = changes };
    int fd = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (fd < 0) fail("landlock_create_ruleset");
    const char *dirs[] = {"/work", "/tmp", "/home/dev", "/dev"};
    for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); i++)
        allow_path(fd, dirs[i], changes);
    const char *logs[] = {"/out/env.log", "/out/mcp_tools.json"};
    for (size_t i = 0; i < sizeof(logs)/sizeof(logs[0]); i++) {
        int log = open(logs[i], O_CREAT | O_WRONLY | O_NOFOLLOW, 0600);
        if (log < 0) fail(logs[i]);
        close(log);
        allow_path(fd, logs[i], writes);
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        syscall(SYS_landlock_restrict_self, fd, 0) < 0) fail("landlock_restrict_self");
    close(fd);
    execvp(argv[1], argv+1);
    fail(argv[1]);
}
