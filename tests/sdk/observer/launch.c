// Fixed preflight stimuli, never an SDK command or product implementation.
#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(const char *file, const char *arg) {
    pid_t pid=fork();
    if (pid<0) return 6;
    if (!pid) {
        execl(file,file,arg,(char *)0);
        _exit(6);
    }
    int status;
    return waitpid(pid,&status,0)==pid && WIFEXITED(status) ? WEXITSTATUS(status) : 6;
}

int main(int argc, char **argv) {
    if (argc!=2) return 6;
    if (!strcmp(argv[1],"short")) return 0;
    if (!strcmp(argv[1],"burst")) {
        for (int i=0;i<16;++i)
            if (run("/tools/launch","short")) return 6;
        return 0;
    }
    if (!strcmp(argv[1],"nested")) return run("/tools/launch","child");
    if (!strcmp(argv[1],"child")) return run("/operator/python/bin/python3.12","/tools/helper");
    if (!strcmp(argv[1],"script")) return run("/tools/helper",NULL);
    if (!strcmp(argv[1],"replace"))
        // Keep argv[0] distinct from the renamed executable. The absolute
        // directory lets isolated CPython locate the private standard library.
        execl("/operator/python/bin/renamed","/operator/python/bin/innocuous",
              "-IBS","-c","import sys; assert sys.prefix == '/operator/python'",(char *)0);
    return 6;
}
