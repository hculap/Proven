// Disposable Linux guest PID 1. Observe one child and inherited tasks only.
// No ptrace, signals to the application, hardware sampling or system-wide events.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void fail(const char *what) {
    perror(what);
    exit(6);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) fail("monotonic clock");
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static unsigned id(const char *arg) {
    char *end;
    unsigned long n = strtoul(arg, &end, 10);
    if (!n || n >= UINT_MAX || *end) exit(6);
    return (unsigned)n;
}

// No activation until the parent has attached all CPU-specific task events.
static void guest(char **argv, int ready, int gate) {
    uid_t uid = id(argv[2]);
    gid_t gid = id(argv[3]);
    if (chroot(argv[1]) || chdir("/") || setgroups(0, NULL) ||
        setresgid(gid,gid,gid) || setresuid(uid,uid,uid) ||
        prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) fail("guest isolation");
    char token;
    if (write(ready,"r",1) != 1 || read(gate,&token,1) != 1 || token != 'g')
        _exit(6);
    if (close_range(3,UINT_MAX,0)) fail("close_range");
    char *const env[] = {"HOME=/tmp", "PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8",
                         "LANG=C.UTF-8", "TZ=UTC", NULL};
    execve(argv[5], argv + 5, env);
    fail("exec trusted runner");
}

struct ring {
    struct perf_event_mmap_page *meta;
    size_t bytes;
};

static void observe(pid_t child, int cpu, struct ring *r, struct pollfd *p) {
    // An inherited task event with cpu=-1 has no mmap ring. Use one for
    // each allowed CPU, always with the explicit, positive child PID.
    struct perf_event_attr attr = {
        .size=sizeof attr, .type=PERF_TYPE_SOFTWARE, .config=PERF_COUNT_SW_DUMMY,
        .inherit=1, .exclude_kernel=1, .exclude_hv=1,
        .task=1, .comm=1, .comm_exec=1, .mmap=1, .mmap2=1,
        .sample_id_all=1, .sample_type=PERF_SAMPLE_TIME,
        .read_format=PERF_FORMAT_LOST, .use_clockid=1, .clockid=CLOCK_MONOTONIC,
        .watermark=1, .wakeup_watermark=4096,
    };
    if (child <= 0 || cpu < 0) exit(6);
    p->fd = (int)syscall(SYS_perf_event_open,&attr,child,cpu,-1,PERF_FLAG_FD_CLOEXEC);
    if (p->fd < 0) fail("task perf_event_open");
    p->events=POLLIN;
    r->bytes=65*(size_t)sysconf(_SC_PAGESIZE);
    r->meta=mmap(NULL,r->bytes,PROT_READ|PROT_WRITE,MAP_SHARED,p->fd,0);
    if (r->meta == MAP_FAILED) fail("perf mmap");
    if (!r->meta->data_size || r->meta->data_offset+r->meta->data_size > r->bytes)
        exit(6);
}

static void drain(struct ring *r, FILE *output) {
    struct perf_event_mmap_page *m=r->meta;
    uint64_t head=__atomic_load_n(&m->data_head,__ATOMIC_ACQUIRE);
    uint64_t tail=m->data_tail;
    if (head-tail > m->data_size) {
        fputs("perf ring overrun\n", stderr);
        exit(6);
    }
    const char *ring=(const char *)m + m->data_offset;
    while (tail != head) {
        size_t pos=tail % m->data_size;
        size_t n=m->data_size-pos;
        if (n > head-tail) n=head-tail;
        if (fwrite(ring+pos,1,n,output) != n) fail("write metadata");
        tail+=n;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&m->data_tail,tail,__ATOMIC_RELEASE);
}

int main(int argc, char **argv) {
    if (argc < 6 || getpid()!=1 || geteuid()!=0 || argv[5][0]!='/') {
        fputs("usage inside a disposable PID namespace as PID 1: "
              "collect ROOT UID GID OUTPUT ABSOLUTE_RUNNER [args...]\n",stderr);
        return 6;
    }
    if (chdir(argv[4])) fail("evidence directory");
    FILE *raw=fopen("events.perf","wxe");
    if (!raw) fail("events.perf");
    int ready[2], gate[2];
    if (pipe2(ready,O_CLOEXEC) || pipe2(gate,O_CLOEXEC)) fail("pipe");
    pid_t child=fork();
    if (child < 0) fail("fork");
    if (!child) {
        close(ready[0]);
        close(gate[1]);
        guest(argv,ready[1],gate[0]);
    }
    close(ready[1]);
    close(gate[0]);
    char token;
    if (read(ready[0],&token,1)!=1 || token!='r') return 6;
    close(ready[0]);
    cpu_set_t allowed;
    if (sched_getaffinity(0,sizeof allowed,&allowed)) fail("affinity");
    struct ring rings[CPU_SETSIZE];
    struct pollfd polls[CPU_SETSIZE];
    int count=0;
    for (int cpu=0; cpu<CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu,&allowed)) {
            observe(child,cpu,&rings[count],&polls[count]);
            ++count;
        }
    if (!count) return 6;
    uint64_t started=now_ns();
    if (write(gate[1],"g",1)!=1) fail("start worker");
    close(gate[1]);
    uint64_t finished=0;
    int status=6;
    for (;;) {
        if (poll(polls,count,20)<0 && errno!=EINTR) fail("poll metadata");
        for (int i=0; i<count; ++i) drain(&rings[i],raw);
        int state;
        pid_t reaped=waitpid(-1,&state,WNOHANG);
        if (reaped==child) {
            finished=now_ns();
            if (WIFEXITED(state)) status=WEXITSTATUS(state);
        }
        if (reaped<0 && errno==ECHILD) break;
        if (reaped<0 && errno!=EINTR) fail("waitpid");
        if (finished && now_ns()-finished>10000000000ULL) {
            fputs("descendants remain after harness exit, incomplete observation\n",stderr);
            return 6;
        }
    }
    unsigned long long lost=0;
    for (int i=0;i<count;++i) {
        drain(&rings[i],raw);
        uint64_t counters[2];
        ssize_t n=read(polls[i].fd,counters,sizeof counters);
        if (n!=(ssize_t)sizeof counters) {
            fprintf(stderr,"perf lost counter: read %zd bytes, expected %zu\n",n,sizeof counters);
            return 6;
        }
        lost+=counters[1];
        munmap(rings[i].meta,rings[i].bytes);
        close(polls[i].fd);
    }
    if (fclose(raw)) fail("save events");
    FILE *meta=fopen("collector.json","wxe");
    if (!meta) fail("collector.json");
    fprintf(meta,"{\"format\":1,\"clock\":\"CLOCK_MONOTONIC\",\"runnerPid\":%d,"
            "\"cpuEvents\":%d,\"startNs\":%llu,\"finishNs\":%llu,\"lost\":%llu,"
            "\"runnerExit\":%d}\n",child,count,(unsigned long long)started,
            (unsigned long long)now_ns(),lost,status);
    if (fclose(meta)) fail("save summary");
    return lost || !finished ? 6 : status;
}
