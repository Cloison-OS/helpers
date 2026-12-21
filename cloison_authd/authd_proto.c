/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Lecture des requêtes de cloison-authd (voir authd_proto.h).
 */
#include <string.h>

#include "authd_proto.h"

size_t
authd_nul_count(const char *buf, size_t len)
{
	size_t i, n = 0;

	for (i = 0; i < len; i++)
		if (buf[i] == '\0')
			n++;
	return (n);
}

static int
field_ok(const char *s, size_t len, size_t max, int may_be_empty)
{
	size_t i;

	if (len > max || (len == 0 && !may_be_empty))
		return (0);
	for (i = 0; i < len; i++)
		if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f)
			return (0);
	return (1);
}

int
authd_parse(const char *buf, size_t len, struct authd_req *r)
{
	static const size_t max[4] = { AUTHD_USER_MAX, AUTHD_PASS_MAX,
	    AUTHD_CODE_MAX, AUTHD_ORIGIN_MAX };
	const char *f[4];
	size_t i, start = 0, flen;
	const char *end;

	if (len == 0 || len > AUTHD_REQ_MAX || buf[len - 1] != '\0' ||
	    authd_nul_count(buf, len) != 4)
		return (-1);
	for (i = 0; i < 4; i++) {
		end = memchr(buf + start, '\0', len - start);
		if (end == NULL)
			return (-1);
		flen = (size_t)(end - (buf + start));
		if (!field_ok(buf + start, flen, max[i], i == 3))
			return (-1);
		f[i] = buf + start;
		start += flen + 1;
	}
	r->user = f[0];
	r->pass = f[1];
	r->code = f[2];
	r->origin = f[3];
	return (0);
}
