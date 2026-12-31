/* Standalone synthetic regression: compile with outbound_hook_spawn.c; no
 * account data, external network or real credential is used. Linux/macOS. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef OH_TEST_DEFERRED
#include <stdatomic.h>
/* Test-only waitpid interposition: simulate a killed but unreapable child,
 * without creating an actual uninterruptible process. */
static atomic_int delay_reap = ATOMIC_VAR_INIT(0);
extern pid_t __real_waitpid(pid_t, int *, int);
pid_t __wrap_waitpid(pid_t pid, int *status, int options) {
    if (atomic_load(&delay_reap)) {
        if (options & WNOHANG) return 0;
        const struct timespec nap = {0, 10000000};
        while (atomic_load(&delay_reap)) (void)nanosleep(&nap,NULL);
    }
    return __real_waitpid(pid,status,options);
}
#endif

extern int64_t blood_crypt_outbound_spawn(const uint8_t *, uint64_t, const uint8_t *, uint64_t);
extern int64_t blood_crypt_outbound_poll(int64_t);
extern int64_t blood_crypt_outbound_kill(int64_t);
extern char **environ;
static const char event[] = "{\"event\":\"mail.arrived\",\"test\":true}";
static const char literal[] = "literal; $(not interpreted)";

static int child_fixture(int argc, char **argv) {
    if (argc != 4 || strcmp(argv[3],literal) != 0) return 41;
    int fd = atoi(argv[2]);
    errno = 0;
    if (fcntl(fd,F_GETFD) != -1 || errno != EBADF) return 42;
    if (environ && environ[0]) return 43;
    char buf[64];
    size_t off = 0;
    for (;;) {
        ssize_t n = read(STDIN_FILENO,buf+off,sizeof(buf)-off);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || off == sizeof(buf)) return 44;
        if (n == 0) break;
        off += (size_t)n;
    }
    if (off != sizeof(event)-1 || memcmp(buf,event,off) != 0) return 45;
    /* Output streams are intentionally not captured. */
    if (write(STDOUT_FILENO,".",1) != 1 || write(STDERR_FILENO,".",1) != 1) return 46;
    return 17;
}

static int64_t launch(const char *const *argv) {
    uint8_t raw[8192];
    size_t n = 0;
    for (size_t i = 0; argv[i] != NULL; ++i) {
        size_t len = strlen(argv[i])+1;
        assert(n+len < sizeof(raw));
        memcpy(raw+n,argv[i],len);
        n += len;
    }
    return blood_crypt_outbound_spawn(raw,n,(const uint8_t*)event,sizeof(event)-1);
}

static int64_t wait_result(int64_t pid) {
    struct timespec nap = {0, 10000000};
    for (int i=0;i<200;++i) {
        int64_t status = blood_crypt_outbound_poll(pid);
        if (status != 0) return status;
        (void)nanosleep(&nap,NULL);
    }
    (void)blood_crypt_outbound_kill(pid);
    assert(!"fixture timed out");
    return -1;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1],"--child") == 0) return child_fixture(argc,argv);
    assert(argc == 1 && argv[0][0] == '/');
    /* Deliberately inheritable synthetic descriptor, not a real application
     * file/socket. Parent must keep it; child must not see it. */
    int nullfd = open("/dev/null",O_RDONLY);
    assert(nullfd >= 0);
    int leaked = fcntl(nullfd,F_DUPFD,100);
    assert(leaked >= 100 && (fcntl(leaked,F_GETFD)&FD_CLOEXEC) == 0);
    char fdarg[32];
    assert(snprintf(fdarg,sizeof(fdarg),"%d",leaked)>0);
    assert(setenv("CRYPT_SYNTHETIC_SENTINEL","not a credential",1)==0);
    const char *args[] = {argv[0],"--child",fdarg,literal,NULL};
    int64_t pid = launch(args);
    assert(pid > 1);
    assert(wait_result(pid) == 18); /* actual exit 17 */
    assert(fcntl(leaked,F_GETFD) == 0);
    assert(blood_crypt_outbound_kill(pid) == -ECHILD); /* already reaped: no signal */
    close(leaked); close(nullfd);
    const char *bad[] = {"relative",NULL};
    assert(launch(bad) == -EINVAL);
    const char *missing[] = {"/no/such/crypt-hook-fixture",NULL};
    assert(launch(missing) == -ENOENT);
    const char *sleeping[] = {"/bin/sleep","10",NULL};
    pid=launch(sleeping);
    assert(pid > 1 && blood_crypt_outbound_poll(pid) == 0);
    assert(launch(sleeping) == -EBUSY);
    assert(blood_crypt_outbound_kill(pid) == 256+SIGKILL);
    assert(blood_crypt_outbound_poll(pid) == -ECHILD);
    /* Closed parent stdio is a separate child process so this test host's
     * own descriptors stay untouched. */
    pid_t fdcase=fork();
    assert(fdcase>=0);
    if(fdcase==0) {
        int raw=open("/dev/null",O_RDONLY);
        int inherited=fcntl(raw,F_DUPFD,100);
        if(inherited<100) _exit(80);
        char arg[32];
        if(snprintf(arg,sizeof(arg),"%d",inherited)<=0) _exit(81);
        const char *closed_stdio_args[]={argv[0],"--child",arg,literal,NULL};
        close(0);close(1);close(2);
        int64_t spawned=launch(closed_stdio_args);
        if(spawned<2 || wait_result(spawned)!=18) _exit(82);
        _exit(0);
    }
    int fdstatus=0;
    assert(waitpid(fdcase,&fdstatus,0)==fdcase && WIFEXITED(fdstatus) && WEXITSTATUS(fdstatus)==0);
#ifdef OH_TEST_DEFERRED
    pid=launch(sleeping);
    assert(pid > 1);
    atomic_store(&delay_reap,1);
    struct timespec before,after;
    assert(clock_gettime(CLOCK_MONOTONIC,&before)==0);
    assert(blood_crypt_outbound_kill(pid)==0); /* deferred reap, worker returns */
    assert(clock_gettime(CLOCK_MONOTONIC,&after)==0);
    double elapsed=(after.tv_sec-before.tv_sec)+(after.tv_nsec-before.tv_nsec)/1e9;
    assert(elapsed < 2.0);
    assert(launch(sleeping)==-EBUSY);
    atomic_store(&delay_reap,0);
    const struct timespec retry={0,10000000};
    int64_t next=-EBUSY;
    for(int i=0;i<200 && next==-EBUSY;++i) {
        (void)nanosleep(&retry,NULL);
        next=launch(sleeping);
    }
    assert(next>1 && blood_crypt_outbound_kill(next)==256+SIGKILL);
#endif
    puts("native hook descriptor, argv, stdin, env, exit and kill checks passed");
    return 0;
}
