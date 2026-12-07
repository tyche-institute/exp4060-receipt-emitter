/* child_verify.c - child-process ML-DSA-65 verification (SPEC v0.3 revision 4, section 7.8; lane J-board 03.12.2026:
 * SIGCHLD reset (D14), wipe as the child's first step (R7B-02), set-up failure reported apart (R7B-01)).
 *
 * Child, in the order of SPEC 7.8 (revision 4):
 *   explicit_bzero of every registered private-key buffer; prctl(PR_SET_DUMPABLE, 0); setrlimit(RLIMIT_CORE, {0,0});
 *   prctl(PR_SET_PDEATHSIG, SIGKILL), then _exit(2) if getppid() differs from the recorded parent pid; setrlimit(RLIMIT_CPU, {CPU, CPU}) (soft = hard: the limit ends the child with
 *   SIGKILL, never with SIGXCPU); close the read end; check lengths; ML-DSA.Verify (empty context);
 *   write exactly 1 byte, 'V' or 'I'; _exit(0) for valid, _exit(1) for invalid.
 *   No RLIMIT_AS (SPEC 7.8, second bullet).
 * Parent: sets SIGCHLD to SIG_DFL (D14), records its pid, creates the pipe, forks; closes the write end; polls the read end with
 *   poll() in steps of at most 100 ms and waitpid(WNOHANG) until the child has exited or wall_ms
 *   (CLOCK_MONOTONIC) has passed; then kill(SIGKILL) and a blocking waitpid. Never alarm().
 * Verdict (SPEC 7.8): 'v' iff the child exited normally with status 0 AND the pipe delivered exactly
 *   "V" then EOF; 'i' iff status 1 AND exactly "I" then EOF; 't' if the wall limit was hit; 'c' in
 *   every other case. An exit code alone never decides. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "child_verify.h"
#include "pq65.h"

/* ---------------------------------------------------------------- registered secrets (SPEC 7.8, 7.12) */
static struct
{
  void *p;
  size_t n;
} g_secrets[PQ65_CHILD_MAX_SECRETS];
static unsigned g_nsecrets;
static int g_last_status = -1; /* raw waitpid status of the last reaped child (diagnostics) */
static int g_setup_failed;      /* last call: pipe() or fork() failed (R7B-01) */

int pq65_child_setup_failed(void)
{
  return g_setup_failed;
}

int pq65_child_last_status(void)
{
  return g_last_status;
}

int pq65_child_register_secret(void *p, size_t n)
{
  unsigned i;
  if (p == NULL)
    return -1;
  for (i = 0; i < g_nsecrets; i++)
    if (g_secrets[i].p == p)
    {
      if (n > g_secrets[i].n)
        g_secrets[i].n = n;
      return 0;
    }
  if (g_nsecrets >= PQ65_CHILD_MAX_SECRETS)
    return -1;
  g_secrets[g_nsecrets].p = p;
  g_secrets[g_nsecrets].n = n;
  g_nsecrets++;
  return 0;
}

void pq65_child_forget_secrets(void)
{
  g_nsecrets = 0;
}

/* ---------------------------------------------------------------- helpers */
static uint64_t mono_ms(void)
{
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return UINT64_MAX;
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

/* Reads what is available on the non-blocking read end. Counts bytes (not more than 2 are kept: the
 * verdict needs only "exactly 1 byte"), sets *eof when read() returns 0. */
static void drain(int rfd, unsigned char *first, unsigned *count, int *eof)
{
  unsigned char buf[64];
  for (;;)
  {
    ssize_t r = read(rfd, buf, sizeof buf);
    if (r > 0)
    {
      if (*count == 0)
        *first = buf[0];
      *count += (r > 2) ? 2u : (unsigned)r; /* saturates near 2: anything >= 2 is "not exactly 1" */
      if (*count > 2)
        *count = 2;
      continue;
    }
    if (r == 0)
    {
      *eof = 1;
      return;
    }
    if (errno == EINTR)
      continue;
    return; /* EAGAIN: nothing more now */
  }
}

/* ---------------------------------------------------------------- the protocol */
char pq65_child_run(pq65_child_body body, void *arg, unsigned int cpu_seconds, unsigned int wall_ms)
{
  int fds[2];
  pid_t parent, pid;
  uint64_t start, now;
  int status = 0, exited = 0, timed_out = 0, eof = 0, reap_failed = 0;
  unsigned count = 0;
  unsigned char first = 0;

  g_last_status = -1;
  g_setup_failed = 0;
  if (body == NULL || cpu_seconds == 0 || wall_ms == 0)
    return 'c';

  /* SPEC 7.8 (D14): with SIGCHLD ignored (inherited from the caller) waitpid cannot collect the child */
  signal(SIGCHLD, SIG_DFL);
  parent = getpid(); /* SPEC 7.8: the parent records its pid */
  if (pipe(fds) != 0)
  {
    g_setup_failed = 1;
    return 'c'; /* SPEC 7.2 step 6: child cannot be set up -> verdict c; 7.9: a fault for a test bundle */
  }
  pid = fork();
  if (pid < 0)
  {
    close(fds[0]);
    close(fds[1]);
    g_setup_failed = 1;
    return 'c';
  }

  if (pid == 0)
  {
    /* ------------------------------------------------ child, SPEC 7.8 order */
    struct rlimit rl;
    unsigned i;
    for (i = 0; i < g_nsecrets; i++) /* SPEC 7.8 (R7B-02): the child's first step */
      explicit_bzero(g_secrets[i].p, g_secrets[i].n);
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &rl);
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    if (getppid() != parent)
      _exit(2); /* the parent died before the prctl */
    rl.rlim_cur = (rlim_t)cpu_seconds;
    rl.rlim_max = (rlim_t)cpu_seconds; /* soft = hard: SIGKILL at the limit, never SIGXCPU */
    if (setrlimit(RLIMIT_CPU, &rl) != 0)
      _exit(3); /* no CPU limit: do not verify unbounded (verdict c) */
    close(fds[0]);
    body(fds[1], arg);
    _exit(3); /* body returned without _exit: verdict c */
  }

  /* -------------------------------------------------- parent */
  close(fds[1]);
  {
    int fl = fcntl(fds[0], F_GETFL);
    if (fl == -1 || fcntl(fds[0], F_SETFL, fl | O_NONBLOCK) == -1)
    {
      /* cannot poll safely: stop the child now */
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
      g_last_status = status;
      close(fds[0]);
      return 'c';
    }
  }
  start = mono_ms();
  for (;;)
  {
    struct pollfd pfd;
    pid_t w;
    uint64_t left;
    now = mono_ms();
    if (start == UINT64_MAX || now == UINT64_MAX || now - start >= (uint64_t)wall_ms)
    {
      timed_out = 1;
      break;
    }
    left = (uint64_t)wall_ms - (now - start);
    pfd.fd = fds[0];
    pfd.events = POLLIN;
    pfd.revents = 0;
    /* SPEC 7.8: poll in 100 ms steps (shorter for the last step before the wall limit) */
    if (poll(&pfd, 1, (int)(left < 100 ? left : 100)) > 0 && !eof)
      drain(fds[0], &first, &count, &eof);
    w = waitpid(pid, &status, WNOHANG);
    if (w == pid)
    {
      exited = 1;
      break;
    }
    if (w < 0 && errno != EINTR)
    {
      reap_failed = 1; /* e.g. ECHILD when SIGCHLD is ignored: cannot know how the child ended */
      break;
    }
  }

  if (timed_out)
  {
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
      ;
    g_last_status = status;
    close(fds[0]);
    return 't';
  }
  if (reap_failed)
  {
    close(fds[0]);
    return 'c';
  }
  /* The child has exited: its write end is closed, so what is in the pipe is all it wrote; EOF must
   * follow (if not, another process holds the write end: verdict c). */
  if (!eof)
    drain(fds[0], &first, &count, &eof);
  close(fds[0]);
  (void)exited;
  g_last_status = status;

  if (WIFEXITED(status) && eof && count == 1)
  {
    if (WEXITSTATUS(status) == 0 && first == 'V')
      return 'v';
    if (WEXITSTATUS(status) == 1 && first == 'I')
      return 'i';
  }
  return 'c'; /* signal, other status, other bytes, no byte, no EOF */
}

/* ---------------------------------------------------------------- the real child body */
struct verify_job
{
  const unsigned char *msg;
  size_t msglen;
  const unsigned char *sig;
  size_t siglen;
  const unsigned char *pk;
};

static void write_byte_and_exit(int wfd, unsigned char b, int code)
{
  ssize_t r;
  do
    r = write(wfd, &b, 1);
  while (r < 0 && errno == EINTR);
  if (r != 1)
    _exit(3);
  _exit(code);
}

static void verify_body(int wfd, void *arg)
{
  const struct verify_job *j = (const struct verify_job *)arg;
  /* SPEC 7.8: check lengths (public key 1 952 bytes - fixed by the array type of the interface -,
   * signature 3 309 bytes) before any decoding; a wrong length is an invalid signature. */
  if (j->siglen != PQ65_SIG_BYTES || j->sig == NULL || j->pk == NULL)
    write_byte_and_exit(wfd, 'I', 1);
  if (pq65_verify(j->msg, j->msglen, j->sig, j->siglen, j->pk) == 1)
    write_byte_and_exit(wfd, 'V', 0);
  write_byte_and_exit(wfd, 'I', 1);
}

char pq65_verify_in_child_mlv(const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen,
                              const unsigned char pk[PQ65_PK_BYTES], unsigned int cpu_seconds,
                              unsigned int wall_ms)
{
  struct verify_job j;
  if (msg == NULL && msglen != 0)
    return 'c';
  j.msg = msg;
  j.msglen = msglen;
  j.sig = sig;
  j.siglen = siglen;
  j.pk = pk;
  return pq65_child_run(verify_body, &j, cpu_seconds, wall_ms);
}

int pq65_verify_in_child(const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen,
                         const unsigned char pk[PQ65_PK_BYTES], unsigned int cpu_seconds, unsigned int wall_ms)
{
  char v = pq65_verify_in_child_mlv(msg, msglen, sig, siglen, pk, cpu_seconds, wall_ms);
  if (v == 'v')
    return 1;
  if (v == 'i')
    return 0;
  return -1; /* 't' or 'c' */
}
