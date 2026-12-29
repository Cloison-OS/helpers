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
 * - Le démon tourne dans l'hôte ; chaque requête agit dans le pf de la jail de
 *   l'Enclave visée (voir pfd_jail.h), jamais dans celui de l'hôte.
 * - Aucun shell : le /sbin/pfctl de la jail est lancé par execve, avec des
 *   arguments fixes, un environnement vide, et son entrée sur un descripteur
 *   anonyme.
 * - Le démon tient lui-même le délai d'une requête, et tue l'enfant qui le dépasse.
 * - pfctl écrit ses comptes rendus sur sa sortie d'erreur même en cas de succès :
 *   seul son code de sortie décide, le message ne sert qu'au journal.
 * - Reste au premier plan : supervision par daemon(8) et le script rc.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "pfd_jail.h"
#include "pfd_proto.h"
#include "pfd_states.h"

#define SOCKET_DEFAULT	"/var/run/cloison/pfd.sock"
#define READ_TIMEOUT	5	/* secondes, une lecture de la requête */
#define REQUEST_TIMEOUT	10	/* secondes, la requête entière */
#define APPLY_TIMEOUT	15	/* secondes, tous les appels d'une requête */
#define RULES_MAX	(256 * 1024)	/* jeu principal relu par CLASS */
#define RULES_READS	10		/* lectures du jeu avant de refuser CLASS */
#define RULES_PAUSE	50000		/* microsecondes entre deux lectures */
#define ERRMSG_MAX	160

static void
usage(void)
{
	fprintf(stderr, "usage: cloison-pfd -u utilisateur_api [-s socket] "
	    "[-g groupe_socket]\n");
	exit(2);
}

/* Jail où la requête en cours agit, et échéance commune à tous ses appels. */
static struct {
	const char	*name;
	int		 jid;
	struct timespec	 deadline;
} target;

/*
 * Désigne la jail de l'Enclave et arme le délai. Retourne 0 si la jail n'existe
 * pas : rien n'est alors exécuté, et le pf de l'hôte n'est jamais un repli.
 */
static int
aim(unsigned int enclave)
{
	target.name = enclave == PFD_ENCLAVE_EDGE ? "edge" : NULL;
	target.jid = target.name != NULL ? pfd_jail_id(target.name) : -1;
	(void)clock_gettime(CLOCK_MONOTONIC, &target.deadline);
	target.deadline.tv_sec += APPLY_TIMEOUT;
	return (target.jid > 0);
}

/*
 * Lance dans la jail un pfctl aux arguments args ; in (inlen octets), s'il n'est pas
 * NULL, est son entrée standard. Sa réponse va dans out si out n'est pas NULL ; elle
 * n'est lue que sans entrée. Retourne son code de sortie, ou un code PFD_E…
 */
static int
run_pfctl(const char *const args[], const char *in, size_t inlen, char *out,
    size_t outsz, char *msg, size_t msgsz)
{
	struct pfd_job j = {
		.jid = target.jid, .deadline = target.deadline, .args = args,
		.in = in, .inlen = inlen, .out = out, .outsz = outsz
	};
	int rc = pfd_jail_run(&j);

	if (rc == 0 && out != NULL && j.outlen + 1 >= outsz) {
		strlcpy(j.msg, "reponse trop longue", sizeof(j.msg));
		rc = PFD_ESYS;
	}
	strlcpy(msg, j.msg, msgsz);
	return (rc);
}

/* Lance pfctl avec six arguments au plus (NULL pour finir), sans entrée. */
static int
pfctl_out(char *out, size_t outsz, char *msg, size_t msgsz, const char *a1,
    const char *a2, const char *a3, const char *a4, const char *a5,
    const char *a6)
{
	const char *const args[] = { a1, a2, a3, a4, a5, a6, NULL };

	return (run_pfctl(args, NULL, 0, out, outsz, msg, msgsz));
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
	int rc;

	rc = pfctl_out(list, sizeof(list), msg, sizeof(msg), "-a", rq->anchor,
	    "-sT", NULL, NULL, NULL);
	if (rc != 0) {
		if (rc < 0)
			syslog(LOG_WARNING, "LOAD %s : tables non relues : %s",
			    rq->anchor, msg);
		return;
	}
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
	if ((rc = pfctl(msg, msgsz, "-a", anchor, "-sT", NULL, NULL, NULL)) != 0)
		return (rc < 0 ? rc : 0);
	if ((rc = pfctl(msg, msgsz, "-a", anchor, "-F", "Tables", NULL, NULL)) > 0 &&
	    pfctl(ignored, sizeof(ignored), "-a", anchor, "-sT", NULL, NULL, NULL) > 0)
		rc = 0;		/* supprimée entre-temps par la purge de pf */
	return (rc);
}

/*
 * Le jeu principal applique-t-il la classe, à sa place ? 1, 0, ou le code de l'échec
 * dans *rc. Un jeu rechargé pendant sa lecture est rendu tronqué par pfctl, qui sort
 * pourtant en 0 : une classe absente est donc relue avant d'être refusée.
 */
static int
class_ready(const struct pfd_req *rq, int *rc, char *msg, size_t msgsz)
{
	static char rules[RULES_MAX];
	int i;

	for (i = 0; i < RULES_READS; i++) {
		if (i > 0)
			(void)usleep(RULES_PAUSE);
		if ((*rc = pfctl_out(rules, sizeof(rules), msg, msgsz, "-s", "nat",
		    NULL, NULL, NULL, NULL)) != 0)
			return (0);
		if (!pfd_single_rdr_anchor(rules))
			continue;
		if ((*rc = pfctl_out(rules, sizeof(rules), msg, msgsz, "-s", "rules",
		    NULL, NULL, NULL, NULL)) != 0)
			return (0);
		if (pfd_class_placed(rules, rq->iface, rq->label))
			return (1);
	}
	return (0);
}

/*
 * Remplace le contenu d'une classe d'adresses, puis coupe les états entrants qu'elle
 * refuse désormais. Une classe que le jeu principal n'applique pas, ou pas à sa
 * place, est refusée avant tout changement (*why) : répondre OK serait faux, et la
 * coupure s'appuie sur cette place. Rejouer la requête est sans effet de bord : un
 * échec entre les deux temps se rattrape ainsi. Retourne 0, ou le code de l'échec.
 */
static int
set_class(const struct pfd_req *rq, unsigned long *killed, const char **why,
    char *msg, size_t msgsz)
{
	const char *const replace[] = {
		"-t", rq->table, "-T", "replace", "-f", "-", NULL
	};
	const struct pfd_cut cut = { rq->iface, rq->table };
	char count[16];
	struct pfd_job j = {
		.jid = target.jid, .deadline = target.deadline,
		.fn = pfd_states_cut, .arg = &cut,
		.out = count, .outsz = sizeof(count)
	};
	int rc;

	*why = "class-not-in-rules";
	if (!class_ready(rq, &rc, msg, msgsz))
		return (rc);
	/* pfctl créerait la table si elle manquait. */
	rc = pfctl(msg, msgsz, "-t", rq->table, "-T", "show", NULL, NULL);
	if (rc < 0)
		return (rc);
	if (rc != 0) {
		*why = "no-such-table";
		return (0);
	}
	*why = NULL;
	if ((rc = run_pfctl(replace, rq->input, rq->input_len, NULL, 0, msg,
	    msgsz)) != 0 || rq->nprefix == 0)
		return (rc);
	rc = pfd_jail_run(&j);
	strlcpy(msg, j.msg, msgsz);
	if (rc == 0)
		*killed = strtoul(count, NULL, 10);
	return (rc);
}

/* Exécute une requête admise ; écrit la réponse dans out. */
static void
apply(struct pfd_req *rq, char *out, size_t outsz)
{
	static const char *const names[] = {
		"CHECK", "LOAD", "FLUSH", "REPLACE", "EXPIRE", "LIMIT",
		"CLASS"
	};
	char msg[ERRMSG_MAX];
	const char *argv[10], *why = NULL;
	unsigned long cut = 0;
	int n = 0, rc;

	if (!aim(rq->enclave)) {
		syslog(LOG_ERR, "%s : jail %s absente", names[rq->verb],
		    target.name);
		strlcpy(out, "ERROR no-jail\n", outsz);
		return;
	}
#define ARG(s)	(argv[n++] = (s))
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
		rc = pfctl(msg, sizeof(msg), "-a", rq->anchor, "-t", rq->table,
		    "-T", "show");
		if (rc < 0)
			goto failed;
		if (rc != 0) {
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
	case PFD_CLASS:
		if ((rc = set_class(rq, &cut, &why, msg, sizeof(msg))) != 0)
			goto failed;
		if (why != NULL) {
			syslog(LOG_WARNING, "CLASS %s refusé : %s", rq->table, why);
			snprintf(out, outsz, "REFUSE %s\n", why);
			return;
		}
		syslog(LOG_NOTICE, "CLASS %s : %d préfixes, %lu états coupés",
		    rq->table, rq->nprefix, cut);
		strlcpy(out, "OK\n", outsz);
		return;
	case PFD_LIMIT:
		/* Options seules (-O), fusionnées (-m) : rien d'autre n'est touché. */
		ARG("-m"); ARG("-O"); ARG("-f"); ARG("-");
		break;
	}
#undef ARG
	argv[n] = NULL;

	if (rq->verb == PFD_EXPIRE)
		rc = run_pfctl(argv, NULL, 0, NULL, 0, msg, sizeof(msg));
	else if (rq->verb == PFD_FLUSH)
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
failed:
	syslog(LOG_ERR, "%s %s : échec dans la jail %s (%d) : %s", names[rq->verb],
	    rq->verb == PFD_LIMIT ? "anchors" : rq->verb == PFD_CLASS ?
	    rq->table : rq->anchor, target.name, rc, msg);
	if (rc == PFD_ETIME)
		strlcpy(out, "ERROR timeout\n", outsz);
	else if (rc == PFD_EJAIL)
		strlcpy(out, "ERROR no-jail\n", outsz);
	else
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
