/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Exécution dans la jail d'une Enclave (voir pfd_jail.h).
 *
 * La jail n'est pas de confiance :
 * - l'enfant n'y est pas traçable et n'y garde que trois descripteurs. /dev/pf est
 *   ouvert dans l'hôte et passe par l'un d'eux : la jail n'a pas ce nœud, et rien
 *   n'y est ni monté ni écrit ;
 * - le délai est tenu par le parent, resté dans l'hôte, sur un descripteur de
 *   processus : il ne dépend de rien dans la jail.
 */
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#include "pfd_jail.h"

#define PFCTL		"/sbin/pfctl"
#define DEVPF		"/dev/pf"
#define ARGS_MAX	16
/* Identité d'audit de ce qui pilote pf dans une jail (mac_cloisonpf). */
#define PF_AUID		64001

/* Codes de sortie de l'enfant avant pfctl, qui n'emploie que 0, 1 et 2. */
#define X_SETUP		120
#define X_JAIL		121
#define X_EXEC		127

int
pfd_jail_id(const char *name)
{
	return (jail_getid(name));
}

/*
 * Attache le processus à la jail, sans retour. Une jail sans pile réseau à elle
 * partagerait le pf de l'hôte : elle est refusée. pf d'une jail est piloté par l'hôte
 * seul : le processus en porte la marque, que la jail ne peut pas poser.
 */
static void
enter(int jid)
{
	struct rlimit none = { 0, 0 };
	int ctl = PROC_TRACE_CTL_DISABLE_EXEC;	/* conservé à travers execve */
	au_id_t auid = PF_AUID;
	int vnet = 0;
	size_t len = sizeof(vnet);

	if (procctl(P_PID, getpid(), PROC_TRACE_CTL, &ctl) != 0 ||
	    setrlimit(RLIMIT_CORE, &none) != 0 || setsid() < 0 ||
	    setauid(&auid) != 0)
		_exit(X_SETUP);
	if (jail_attach(jid) != 0 || chdir("/") != 0 ||
	    sysctlbyname("security.jail.vnet", &vnet, &len, NULL, 0) != 0 ||
	    vnet != 1)
		_exit(X_JAIL);
}

/*
 * Enfant. Avec une entrée, celle-ci occupe l'entrée standard et /dev/pf la sortie
 * standard ; sinon /dev/pf est sur l'entrée standard, et la réponse sort par le
 * tube.
 */
static void __dead2
child(const struct pfd_job *j, int pf, int in, int out, int err)
{
	static char *const envp[] = { NULL };
	char *argv[ARGS_MAX];
	int i, n = 0;

	if (dup2(in >= 0 ? in : pf, STDIN_FILENO) < 0 ||
	    dup2(in >= 0 ? pf : out, STDOUT_FILENO) < 0 ||
	    dup2(err, STDERR_FILENO) < 0)
		_exit(X_SETUP);
	closefrom(STDERR_FILENO + 1);
	enter(j->jid);
	if (j->args == NULL)
		_exit(j->fn(STDIN_FILENO, j->arg));

	argv[n++] = __DECONST(char *, "pfctl");
	argv[n++] = __DECONST(char *, "-q");
	argv[n++] = __DECONST(char *, "-p");
	argv[n++] = __DECONST(char *, in >= 0 ? "/dev/stdout" : "/dev/stdin");
	for (i = 0; j->args[i] != NULL; i++) {
		if (n == ARGS_MAX - 1)
			_exit(X_SETUP);
		argv[n++] = __DECONST(char *, j->args[i]);
	}
	argv[n] = NULL;
	(void)execve(PFCTL, argv, envp);
	_exit(X_EXEC);
}

/* Millisecondes avant l'échéance, 0 si elle est passée. */
static int
remaining(const struct timespec *deadline)
{
	struct timespec now, d;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	if (!timespeccmp(&now, deadline, <))
		return (0);
	timespecsub(deadline, &now, &d);
	return ((int)(d.tv_sec * 1000 + d.tv_nsec / 1000000) + 1);
}

/*
 * Lit les deux sorties de l'enfant et attend sa fin. Retourne 0, ou PFD_ETIME si
 * l'échéance passe avant.
 */
static int
watch(struct pfd_job *j, int pd, int outfd, int errfd)
{
	struct pollfd pfd[3] = {
		{ .fd = outfd, .events = POLLIN },
		{ .fd = errfd, .events = POLLIN },
		{ .fd = pd }			/* POLLHUP à la fin de l'enfant */
	};
	char buf[4096];
	size_t mlen = 0, i;
	ssize_t n;
	int k, ms, eol = 0;

	while (pfd[0].fd >= 0 || pfd[1].fd >= 0 || pfd[2].fd >= 0) {
		if ((ms = remaining(&j->deadline)) == 0)
			return (PFD_ETIME);
		if (poll(pfd, 3, ms) <= 0)
			continue;		/* échéance ou signal */
		if (pfd[2].fd >= 0 && pfd[2].revents != 0)
			pfd[2].fd = -1;		/* poll ignore les négatifs */
		for (k = 0; k < 2; k++) {
			if (pfd[k].fd < 0 || pfd[k].revents == 0)
				continue;
			n = read(pfd[k].fd, buf, sizeof(buf));
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				pfd[k].fd = -1;
				continue;
			}
			for (i = 0; i < (size_t)n; i++) {
				if (k == 0) {
					if (j->out != NULL &&
					    j->outlen + 1 < j->outsz)
						j->out[j->outlen++] = buf[i];
				} else if (buf[i] == '\n')
					eol = 1;
				else if (!eol && mlen + 1 < sizeof(j->msg))
					j->msg[mlen++] = buf[i] >= 0x20 &&
					    buf[i] < 0x7f ? buf[i] : '?';
			}
		}
	}
	return (0);
}

/* Descripteur anonyme en mémoire portant l'entrée de pfctl, ou -1. */
static int
input_fd(const char *in, size_t len)
{
	int fd;

	if ((fd = shm_open(SHM_ANON, O_RDWR | O_CLOEXEC, 0600)) < 0)
		return (-1);
	if (len > 0 && (ftruncate(fd, (off_t)len) != 0 ||
	    pwrite(fd, in, len, 0) != (ssize_t)len)) {
		(void)close(fd);
		return (-1);
	}
	return (fd);
}

int
pfd_jail_run(struct pfd_job *j)
{
	int in = -1, pf = -1, pd = -1, outp[2] = { -1, -1 }, errp[2] = { -1, -1 };
	int rc = PFD_ESYS, status = 0;
	pid_t pid;

	j->outlen = 0;
	memset(j->msg, 0, sizeof(j->msg));
	if ((pf = open(DEVPF, O_RDWR | O_CLOEXEC)) < 0) {
		strlcpy(j->msg, "/dev/pf inaccessible", sizeof(j->msg));
		goto done;
	}
	if ((j->in != NULL && (in = input_fd(j->in, j->inlen)) < 0) ||
	    pipe2(outp, O_CLOEXEC) != 0 || pipe2(errp, O_CLOEXEC) != 0)
		goto done;
	pid = pdfork(&pd, PD_CLOEXEC);
	if (pid == 0)
		child(j, pf, in, outp[1], errp[1]);
	(void)close(outp[1]);
	(void)close(errp[1]);
	outp[1] = errp[1] = -1;
	if (pid < 0)
		goto done;

	rc = watch(j, pd, outp[0], errp[0]);
	if (rc != 0)
		(void)pdkill(pd, SIGKILL);
	/* Fini ou tué : on ne rend la main qu'une fois l'enfant disparu. */
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR) {
			rc = PFD_ESYS;
			goto done;
		}
	if (rc != 0) {
		strlcpy(j->msg, "delai depasse", sizeof(j->msg));
	} else if (!WIFEXITED(status)) {
		rc = PFD_ESYS;
		strlcpy(j->msg, "enfant interrompu", sizeof(j->msg));
	} else if ((rc = WEXITSTATUS(status)) == X_JAIL) {
		rc = PFD_EJAIL;
		strlcpy(j->msg, "jail quittee ou sans pf a elle", sizeof(j->msg));
	} else if (rc == X_SETUP || rc == X_EXEC) {
		strlcpy(j->msg, rc == X_EXEC ? "pfctl absent de la jail" :
		    "preparation de l'enfant", sizeof(j->msg));
		rc = PFD_ESYS;
	}
done:
	if (j->out != NULL && j->outsz > 0)
		j->out[j->outlen] = '\0';
	if (pd >= 0)
		(void)close(pd);
	if (pf >= 0)
		(void)close(pf);
	if (in >= 0)
		(void)close(in);
	if (outp[0] >= 0)
		(void)close(outp[0]);
	if (outp[1] >= 0)
		(void)close(outp[1]);
	if (errp[0] >= 0)
		(void)close(errp[0]);
	if (errp[1] >= 0)
		(void)close(errp[1]);
	return (rc);
}
