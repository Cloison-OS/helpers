/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * cloison-authd : vérification des identifiants pour l'API (ADR-0013, ADR-0016,
 * ADR-0018). L'API tourne sans privilège ; la phrase de passe (master.passwd) et
 * le second facteur (graines TOTP, codes de secours) exigent root. Ce démon, seul
 * privilégié, répond « accepté » ou « refusé » et ne renvoie jamais de secret.
 *
 *   cloison-authd -u utilisateur_api [-s socket] [-g groupe_socket]
 *                 [-a groupe_admin] [-p service_pam]
 *
 * - Socket Unix (défaut /var/run/cloison/authd.sock), 0660, groupe de l'API ;
 *   l'identité de l'appelant est vérifiée par getpeereid() : seul l'utilisateur
 *   de l'API est servi.
 * - Une requête par connexion, traitées l'une après l'autre (voir authd_proto.h).
 * - Seuls les membres du groupe d'administration (défaut cloison-admin) sont
 *   soumis à PAM ; les autres, compte initial compris, sont refusés avant PAM,
 *   pour que des essais par l'API ne verrouillent pas leur second facteur.
 * - Pile PAM dédiée (défaut cloison-api) : pam_cloison_passphrase (phrase B29
 *   avec ou sans ses espaces), pam_unix puis pam_cloison_totp.
 * - Reste au premier plan : supervision par daemon(8) et le script rc.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "authd_proto.h"
#include "../pam_cloison_totp/totp.h"

#define SOCKET_DEFAULT	"/var/run/cloison/authd.sock"
#define ADMIN_DEFAULT	"cloison-admin"
#define SERVICE_DEFAULT	"cloison-api"
#define READ_TIMEOUT	5	/* secondes */

struct answers {
	const char	*pass;
	const char	*code;
	int		 next;
};

static void
usage(void)
{
	fprintf(stderr, "usage: cloison-authd -u utilisateur_api [-s socket] "
	    "[-g groupe_socket] [-a groupe_admin] [-p service_pam]\n");
	exit(2);
}

/*
 * Conversation PAM : la première invite masquée reçoit la phrase de passe
 * (pam_unix), la seconde le code (pam_cloison_totp). Les messages
 * d'information sont ignorés ; toute invite de plus est refusée.
 */
static int
conv(int n, const struct pam_message **msg, struct pam_response **resp,
    void *data)
{
	struct answers *a = data;
	struct pam_response *r;
	const char *ans;
	int i;

	if (n <= 0 || n > PAM_MAX_NUM_MSG)
		return (PAM_CONV_ERR);
	if ((r = calloc((size_t)n, sizeof(*r))) == NULL)
		return (PAM_BUF_ERR);
	for (i = 0; i < n; i++) {
		switch (msg[i]->msg_style) {
		case PAM_PROMPT_ECHO_OFF:
		case PAM_PROMPT_ECHO_ON:
			ans = a->next == 0 ? a->pass : a->next == 1 ? a->code : NULL;
			if (ans == NULL || (r[i].resp = strdup(ans)) == NULL)
				goto fail;
			a->next++;
			break;
		case PAM_ERROR_MSG:
		case PAM_TEXT_INFO:
			break;
		default:
			goto fail;
		}
	}
	*resp = r;
	return (PAM_SUCCESS);
fail:
	for (i = 0; i < n; i++) {
		if (r[i].resp != NULL) {
			explicit_bzero(r[i].resp, strlen(r[i].resp));
			free(r[i].resp);
		}
	}
	free(r);
	return (PAM_CONV_ERR);
}

static int
in_group(const struct passwd *pw, gid_t admin)
{
	gid_t groups[NGROUPS_MAX + 1];
	int i, n = NGROUPS_MAX + 1;

	if (pw->pw_gid == admin)
		return (1);
	if (getgrouplist(pw->pw_name, pw->pw_gid, groups, &n) != 0)
		return (0);
	for (i = 0; i < n; i++)
		if (groups[i] == admin)
			return (1);
	return (0);
}

/* Vérifie une requête ; écrit la réponse dans out. */
static void
check(const struct authd_req *rq, const char *service, const char *admin_name,
    char *out, size_t outsz)
{
	struct answers a = { rq->pass, rq->code, 0 };
	struct pam_conv pc = { conv, &a };
	pam_handle_t *pamh = NULL;
	struct passwd *pw;
	struct group *gr;
	char norm[RECOVERY_LEN + 1];
	const char *origin = rq->origin[0] != '\0' ? rq->origin : "-";
	int rc, recovery, left;

	strlcpy(out, "REFUSE\n", outsz);
	if (!totp_valid_user(rq->user) || (pw = getpwnam(rq->user)) == NULL) {
		syslog(LOG_AUTH | LOG_NOTICE, "compte inconnu depuis %s", origin);
		return;
	}
	if ((gr = getgrnam(admin_name)) == NULL) {
		syslog(LOG_AUTH | LOG_ERR, "groupe %s absent", admin_name);
		strlcpy(out, "ERROR\n", outsz);
		return;
	}
	if (!in_group(pw, gr->gr_gid)) {
		syslog(LOG_AUTH | LOG_WARNING, "%s hors du groupe %s, refusé "
		    "sans essai (origine %s)", rq->user, admin_name, origin);
		return;
	}

	recovery = recovery_normalize(rq->code, norm) == 0;
	explicit_bzero(norm, sizeof(norm));

	rc = pam_start(service, rq->user, &pc, &pamh);
	if (rc != PAM_SUCCESS) {
		syslog(LOG_AUTH | LOG_ERR, "pam_start(%s) : %d", service, rc);
		strlcpy(out, "ERROR\n", outsz);
		return;
	}
	(void)pam_set_item(pamh, PAM_RHOST, origin);
	rc = pam_authenticate(pamh, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
	if (rc == PAM_SUCCESS)
		rc = pam_acct_mgmt(pamh, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
	(void)pam_end(pamh, rc);

	switch (rc) {
	case PAM_SUCCESS:
		if (recovery) {
			left = recovery_count(TOTP_DIR_DEFAULT, rq->user);
			snprintf(out, outsz, "ACCEPT recovery %d\n",
			    left < 0 ? 0 : left);
		} else
			strlcpy(out, "ACCEPT totp\n", outsz);
		syslog(LOG_AUTH | LOG_INFO, "%s accepté (%s) depuis %s", rq->user,
		    recovery ? "code de secours" : "TOTP", origin);
		break;
	case PAM_MAXTRIES:
		strlcpy(out, "LOCKED\n", outsz);
		syslog(LOG_AUTH | LOG_WARNING, "%s verrouillé, refusé depuis %s",
		    rq->user, origin);
		break;
	default:
		syslog(LOG_AUTH | LOG_NOTICE, "%s refusé depuis %s", rq->user,
		    origin);
		break;
	}
}

/* Lit une requête jusqu'au quatrième NUL ; longueur lue, ou -1. */
static ssize_t
read_request(int fd, char *buf, size_t sz)
{
	size_t len = 0;
	ssize_t n;

	while (len < sz) {
		n = read(fd, buf + len, sz - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return (-1);
		len += (size_t)n;
		if (authd_nul_count(buf, len) >= 4)
			return ((ssize_t)len);
	}
	return (-1);
}

static void
serve(int fd, uid_t api_uid, const char *service, const char *admin)
{
	struct authd_req rq;
	struct timeval tv = { READ_TIMEOUT, 0 };
	char buf[AUTHD_REQ_MAX], out[64];
	uid_t euid;
	gid_t egid;
	ssize_t len;

	if (getpeereid(fd, &euid, &egid) != 0 || euid != api_uid) {
		syslog(LOG_AUTH | LOG_WARNING, "appelant refusé (uid %ld)",
		    (long)euid);
		return;
	}
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	len = read_request(fd, buf, sizeof(buf));
	if (len < 0 || authd_parse(buf, (size_t)len, &rq) != 0)
		strlcpy(out, "ERROR\n", sizeof(out));
	else
		check(&rq, service, admin, out, sizeof(out));
	explicit_bzero(buf, sizeof(buf));
	(void)write(fd, out, strlen(out));
}

int
main(int argc, char *argv[])
{
	struct sockaddr_un sun;
	struct passwd *pw;
	struct group *gr = NULL;
	const char *path = SOCKET_DEFAULT, *group = NULL, *admin = ADMIN_DEFAULT;
	const char *service = SERVICE_DEFAULT, *api_user = NULL;
	uid_t api_uid;
	mode_t old;
	int ch, s, c;

	while ((ch = getopt(argc, argv, "a:g:p:s:u:")) != -1) {
		switch (ch) {
		case 'a': admin = optarg; break;
		case 'g': group = optarg; break;
		case 'p': service = optarg; break;
		case 's': path = optarg; break;
		case 'u': api_user = optarg; break;
		default: usage();
		}
	}
	if (optind != argc || api_user == NULL)
		usage();
	if (geteuid() != 0)
		errx(1, "doit tourner en root (vérification des identifiants)");
	if ((pw = getpwnam(api_user)) == NULL)
		errx(1, "utilisateur de l'API inconnu : %s", api_user);
	api_uid = pw->pw_uid;
	if (group != NULL && (gr = getgrnam(group)) == NULL)
		errx(1, "groupe inconnu : %s", group);
	if (strlen(path) >= sizeof(sun.sun_path))
		errx(1, "chemin du socket trop long");

	openlog("cloison-authd", LOG_PID | LOG_NDELAY, LOG_AUTH);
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
	if (chown(path, 0, gr != NULL ? gr->gr_gid : pw->pw_gid) != 0 ||
	    chmod(path, 0660) != 0)
		err(1, "droits de %s", path);
	if (listen(s, 16) != 0)
		err(1, "listen");
	syslog(LOG_AUTH | LOG_INFO, "prêt sur %s pour %s (groupe %s, service %s)",
	    path, api_user, admin, service);

	for (;;) {
		c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
		if (c < 0) {
			if (errno == EINTR || errno == ECONNABORTED)
				continue;
			err(1, "accept");
		}
		serve(c, api_uid, service, admin);
		(void)close(c);
	}
}
