/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * cloison-pfd : application des règles de pare-feu automatiques (ADR-0034,
 * ADR-0013, ADR-0016). L'API tourne sans privilège et calcule les règles
 * (internal/tunnelrules) ; ce démon, seul privilégié, les charge dans pf.
 *
 *   cloison-pfd -u utilisateur_api [-s socket] [-g groupe_socket]
 *
 * - Socket Unix (défaut /var/run/cloison/pfd.sock), 0660, groupe de l'API ;
 *   l'appelant est vérifié par getpeereid() : seul l'utilisateur de l'API est
 *   servi.
 * - Une requête par connexion, traitées l'une après l'autre (voir pfd_proto.h) :
 *   deux appels de pfctl ne se chevauchent donc jamais.
 * - Seules les ancres, tables et règles du générateur sont admises, reconnues
 *   mot à mot ; pfctl ne reçoit que des lignes reconnues.
 * - Aucun shell : /sbin/pfctl est lancé par execve, avec des arguments fixes,
 *   un environnement vide, et son entrée sur un descripteur anonyme.
 * - pfctl écrit ses comptes rendus sur sa sortie d'erreur même en cas de succès :
 *   seul son code de sortie décide, le message ne sert qu'au journal.
 * - Reste au premier plan : supervision par daemon(8) et le script rc.
 */
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "pfd_proto.h"

#define PFCTL		"/sbin/pfctl"
#define SOCKET_DEFAULT	"/var/run/cloison/pfd.sock"
#define READ_TIMEOUT	5	/* secondes, une lecture de la requête */
#define REQUEST_TIMEOUT	10	/* secondes, la requête entière */
#define PFCTL_TIMEOUT	20	/* secondes, durée d'un appel de pfctl */
#define ERRMSG_MAX	160

static void
usage(void)
{
	fprintf(stderr, "usage: cloison-pfd -u utilisateur_api [-s socket] "
	    "[-g groupe_socket]\n");
	exit(2);
}

/*
 * Lit les deux sorties de pfctl jusqu'à leur fermeture, sans jamais le bloquer :
 * la sortie standard va dans out (chaîne, tronquée à outsz ; perdue si out est
 * NULL), la première ligne de la sortie d'erreur dans msg, réduite à l'ASCII
 * imprimable.
 */
static void
drain(int outfd, int errfd, char *out, size_t outsz, char *msg, size_t msgsz)
{
	struct pollfd pfd[2] = {
		{ .fd = outfd, .events = POLLIN }, { .fd = errfd, .events = POLLIN }
	};
	char buf[512];
	size_t olen = 0, mlen = 0, i;
	ssize_t n;
	int k, eol = 0;

	while (pfd[0].fd >= 0 || pfd[1].fd >= 0) {
		if (poll(pfd, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		for (k = 0; k < 2; k++) {
			if (pfd[k].fd < 0 || pfd[k].revents == 0)
				continue;
			n = read(pfd[k].fd, buf, sizeof(buf));
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				pfd[k].fd = -1;		/* poll ignore les négatifs */
				continue;
			}
			for (i = 0; i < (size_t)n; i++) {
				if (k == 0) {
					if (out != NULL && olen + 1 < outsz)
						out[olen++] = buf[i];
				} else if (buf[i] == '\n')
					eol = 1;
				else if (!eol && mlen + 1 < msgsz)
					msg[mlen++] = buf[i] >= 0x20 &&
					    buf[i] < 0x7f ? buf[i] : '?';
			}
		}
	}
	if (out != NULL)
		out[olen] = '\0';
	msg[mlen] = '\0';
}

/*
 * Lance pfctl avec argv ; in (inlen octets) devient son entrée standard, sur un
 * descripteur anonyme en mémoire. Sa sortie standard est rendue dans out si out
 * n'est pas NULL. Retourne le code de sortie de pfctl, ou -1.
 */
static int
run_pfctl(char *const argv[], const char *in, size_t inlen, char *out,
    size_t outsz, char *msg, size_t msgsz)
{
	static char *const envp[] = { NULL };
	int infd, outp[2], errp[2], status;
	pid_t pid;

	msg[0] = '\0';
	if (out != NULL)
		out[0] = '\0';
	if ((infd = shm_open(SHM_ANON, O_RDWR | O_CLOEXEC, 0600)) < 0)
		return (-1);
	if (inlen > 0 && (ftruncate(infd, (off_t)inlen) != 0 ||
	    pwrite(infd, in, inlen, 0) != (ssize_t)inlen)) {
		(void)close(infd);
		return (-1);
	}
	if (pipe2(outp, O_CLOEXEC) != 0) {
		(void)close(infd);
		return (-1);
	}
	if (pipe2(errp, O_CLOEXEC) != 0) {
		(void)close(infd);
		(void)close(outp[0]);
		(void)close(outp[1]);
		return (-1);
	}
	pid = fork();
	if (pid == 0) {
		if (dup2(infd, STDIN_FILENO) < 0 ||
		    dup2(outp[1], STDOUT_FILENO) < 0 ||
		    dup2(errp[1], STDERR_FILENO) < 0)
			_exit(126);
		closefrom(STDERR_FILENO + 1);
		(void)alarm(PFCTL_TIMEOUT);	/* conservé à travers execve */
		(void)execve(PFCTL, argv, envp);
		_exit(127);
	}
	(void)close(infd);
	(void)close(outp[1]);
	(void)close(errp[1]);
	if (pid < 0) {
		(void)close(outp[0]);
		(void)close(errp[0]);
		return (-1);
	}
	drain(outp[0], errp[0], out, outsz, msg, msgsz);
	(void)close(outp[0]);
	(void)close(errp[0]);
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return (-1);
	if (!WIFEXITED(status)) {
		if (msg[0] == '\0')
			strlcpy(msg, "pfctl interrompu", msgsz);
		return (-1);
	}
	return (WEXITSTATUS(status));
}

/* Lance pfctl avec six arguments au plus (NULL pour finir), sans entrée. */
static int
pfctl_out(char *out, size_t outsz, char *msg, size_t msgsz, const char *a1,
    const char *a2, const char *a3, const char *a4, const char *a5,
    const char *a6)
{
	char *argv[8];
	const char *const in[] = { a1, a2, a3, a4, a5, a6 };
	int i, n = 0;

	argv[n++] = __DECONST(char *, "pfctl");
	for (i = 0; i < 6 && in[i] != NULL; i++)
		argv[n++] = __DECONST(char *, in[i]);
	argv[n] = NULL;
	return (run_pfctl(argv, NULL, 0, out, outsz, msg, msgsz));
}

#define pfctl(msg, msgsz, ...)	pfctl_out(NULL, 0, (msg), (msgsz), __VA_ARGS__)

/*
 * Après un chargement : supprime de l'ancre les tables que les nouvelles règles
 * ne déclarent plus. Une table « persist » survit au rechargement (relevé sur
 * FreeBSD 15.2) : sans cela, un alias renommé resterait, et l'ancre avec lui.
 * Seules des tables aux noms du générateur sont supprimées.
 */
static void
drop_stale_tables(const struct pfd_req *rq)
{
	char list[2048], msg[ERRMSG_MAX];
	char *p = list, *name;
	size_t len;

	if (pfctl_out(list, sizeof(list), msg, sizeof(msg), "-a", rq->anchor,
	    "-sT", NULL, NULL, NULL) != 0)
		return;
	while ((name = strsep(&p, "\n")) != NULL) {
		len = strlen(name);
		if ((!pfd_table_ok(name, len, "tun_") &&
		    !pfd_table_ok(name, len, "ovl_")) ||
		    strcmp(name, rq->tun) == 0 || strcmp(name, rq->ovl) == 0)
			continue;
		if (pfctl(msg, sizeof(msg), "-a", rq->anchor, "-t", name, "-T",
		    "kill") == 0)
			syslog(LOG_INFO, "LOAD %s : table %s supprimée",
			    rq->anchor, name);
		else
			syslog(LOG_WARNING, "LOAD %s : table %s non supprimée : %s",
			    rq->anchor, name, msg);
	}
}

/*
 * Vide une ancre : règles, traductions, puis tables. « -F all » ne convient pas :
 * il échoue dès que l'ancre n'a pas de table, pf la supprimant une fois vide
 * (relevé sur FreeBSD 15.2). Vider une ancre absente réussit, pour que la
 * suppression d'un tunnel puisse être rejouée.
 */
static int
flush(const char *anchor, char *msg, size_t msgsz)
{
	char ignored[ERRMSG_MAX];
	int rc;

	if ((rc = pfctl(msg, msgsz, "-a", anchor, "-F", "rules", NULL, NULL)) != 0 ||
	    (rc = pfctl(msg, msgsz, "-a", anchor, "-F", "nat", NULL, NULL)) != 0)
		return (rc);
	/* « -sT » échoue si l'ancre n'existe plus : il n'y a alors plus de table. */
	if (pfctl(ignored, sizeof(ignored), "-a", anchor, "-sT", NULL, NULL, NULL) != 0)
		return (0);
	if ((rc = pfctl(msg, msgsz, "-a", anchor, "-F", "Tables", NULL, NULL)) != 0 &&
	    pfctl(ignored, sizeof(ignored), "-a", anchor, "-sT", NULL, NULL, NULL) != 0)
		rc = 0;		/* supprimée entre-temps par la purge de pf */
	return (rc);
}

/* Exécute une requête admise ; écrit la réponse dans out. */
static void
apply(struct pfd_req *rq, char *out, size_t outsz)
{
	static const char *const names[] = {
		"CHECK", "LOAD", "FLUSH", "REPLACE", "EXPIRE", "LIMIT"
	};
	char msg[ERRMSG_MAX];
	char *argv[10];
	int n = 0, rc;

#define ARG(s)	(argv[n++] = __DECONST(char *, (s)))
	ARG("pfctl");
	switch (rq->verb) {
	case PFD_CHECK:
		ARG("-n");
		/* FALLTHROUGH */
	case PFD_LOAD:
		ARG("-a"); ARG(rq->anchor); ARG("-f"); ARG("-");
		break;
	case PFD_FLUSH:
		break;
	case PFD_REPLACE:
		/*
		 * pfctl créerait la table si elle manquait : on n'alimente que
		 * l'alias d'une ancre déjà chargée.
		 */
		if (pfctl(msg, sizeof(msg), "-a", rq->anchor, "-t", rq->table,
		    "-T", "show") != 0) {
			syslog(LOG_WARNING, "REPLACE %s %s refusé : table absente",
			    rq->anchor, rq->table);
			strlcpy(out, "REFUSE no-such-table\n", outsz);
			return;
		}
		ARG("-a"); ARG(rq->anchor); ARG("-t"); ARG(rq->table);
		ARG("-T"); ARG("replace"); ARG("-f"); ARG("-");
		break;
	case PFD_EXPIRE:
		ARG("-a"); ARG(rq->anchor); ARG("-t"); ARG(rq->table);
		ARG("-T"); ARG("expire"); ARG(rq->number);
		break;
	case PFD_LIMIT:
		/* Options seules (-O), fusionnées (-m) : rien d'autre n'est touché. */
		ARG("-m"); ARG("-O"); ARG("-f"); ARG("-");
		break;
	}
#undef ARG
	argv[n] = NULL;

	if (rq->verb == PFD_FLUSH)
		rc = flush(rq->anchor, msg, sizeof(msg));
	else
		rc = run_pfctl(argv, rq->input, rq->input_len, NULL, 0, msg,
		    sizeof(msg));
	if (rc == 0 && rq->verb == PFD_LOAD)
		drop_stale_tables(rq);
	if (rc == 0) {
		strlcpy(out, "OK\n", outsz);
		/* EXPIRE est périodique : pas de ligne de journal par passage. */
		if (rq->verb == PFD_LIMIT)
			syslog(LOG_NOTICE, "LIMIT anchors %s : appliqué",
			    rq->number);
		else if (rq->verb != PFD_EXPIRE && rq->verb != PFD_CHECK)
			syslog(LOG_INFO, "%s %s%s%s : appliqué", names[rq->verb],
			    rq->anchor, rq->table[0] != '\0' ? " " : "",
			    rq->table);
		return;
	}
	syslog(LOG_ERR, "%s %s : pfctl a échoué (%d) : %s", names[rq->verb],
	    rq->verb == PFD_LIMIT ? "anchors" : rq->anchor, rc, msg);
	snprintf(out, outsz, "ERROR pfctl %d %s\n", rc, msg);
}

/*
 * Lit la requête jusqu'à la fin de l'écriture de l'appelant ; longueur, ou -1.
 * Chaque lecture est bornée par SO_RCVTIMEO, l'ensemble par REQUEST_TIMEOUT : un
 * appelant lent ne retient pas le démon, qui sert une requête à la fois.
 */
static ssize_t
read_request(int fd, char *buf, size_t sz)
{
	struct timespec start, now;
	size_t len = 0;
	ssize_t n;

	(void)clock_gettime(CLOCK_MONOTONIC, &start);
	for (;;) {
		if (len == sz)
			return (-1);	/* trop longue */
		n = read(fd, buf + len, sz - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return (-1);
		if (n == 0)
			return ((ssize_t)len);
		len += (size_t)n;
		(void)clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec - start.tv_sec > REQUEST_TIMEOUT)
			return (-1);
	}
}

static void
serve(int fd, uid_t api_uid)
{
	static char buf[PFD_REQ_MAX + 1];
	static struct pfd_req rq;
	struct timeval tv = { READ_TIMEOUT, 0 };
	char out[ERRMSG_MAX + 32];
	const char *why;
	uid_t euid;
	gid_t egid;
	ssize_t len;

	if (getpeereid(fd, &euid, &egid) != 0 || euid != api_uid) {
		syslog(LOG_WARNING, "appelant refusé (uid %ld)", (long)euid);
		return;
	}
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	len = read_request(fd, buf, sizeof(buf));
	if (len < 0)
		strlcpy(out, "REFUSE bad-request\n", sizeof(out));
	else if (pfd_parse(buf, (size_t)len, &rq, &why) != 0) {
		syslog(LOG_WARNING, "requête refusée : %s", why);
		snprintf(out, sizeof(out), "REFUSE %s\n", why);
	} else
		apply(&rq, out, sizeof(out));
	(void)write(fd, out, strlen(out));
}

int
main(int argc, char *argv[])
{
	struct sockaddr_un sun;
	struct passwd *pw;
	struct group *gr = NULL;
	const char *path = SOCKET_DEFAULT, *group = NULL, *api_user = NULL;
	uid_t api_uid;
	gid_t api_gid;
	mode_t old;
	int ch, s, c;

	while ((ch = getopt(argc, argv, "g:s:u:")) != -1) {
		switch (ch) {
		case 'g': group = optarg; break;
		case 's': path = optarg; break;
		case 'u': api_user = optarg; break;
		default: usage();
		}
	}
	if (optind != argc || api_user == NULL)
		usage();
	if (geteuid() != 0)
		errx(1, "doit tourner en root (accès à pf)");
	if ((pw = getpwnam(api_user)) == NULL)
		errx(1, "utilisateur de l'API inconnu : %s", api_user);
	api_uid = pw->pw_uid;
	api_gid = pw->pw_gid;
	if (api_uid == 0)
		errx(1, "l'API ne tourne pas en root");
	if (group != NULL && (gr = getgrnam(group)) == NULL)
		errx(1, "groupe inconnu : %s", group);
	if (strlen(path) >= sizeof(sun.sun_path))
		errx(1, "chemin du socket trop long");

	openlog("cloison-pfd", LOG_PID | LOG_NDELAY, LOG_SECURITY);
	(void)signal(SIGPIPE, SIG_IGN);

	if ((s = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) < 0)
		err(1, "socket");
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, path, sizeof(sun.sun_path));
	(void)unlink(path);
	old = umask(0177);
	if (bind(s, (struct sockaddr *)&sun, SUN_LEN(&sun)) != 0)
		err(1, "bind %s", path);
	(void)umask(old);
	if (chown(path, 0, gr != NULL ? gr->gr_gid : api_gid) != 0 ||
	    chmod(path, 0660) != 0)
		err(1, "droits de %s", path);
	if (listen(s, 16) != 0)
		err(1, "listen");
	syslog(LOG_INFO, "prêt sur %s pour %s", path, api_user);

	for (;;) {
		c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
		if (c < 0) {
			if (errno == EINTR || errno == ECONNABORTED)
				continue;
			err(1, "accept");
		}
		serve(c, api_uid);
		(void)close(c);
	}
}
