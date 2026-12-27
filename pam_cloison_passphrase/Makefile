# SPDX-License-Identifier: BSD-2-Clause
# Compilation sur un builder FreeBSD (l'appliance n'a pas de compilateur).

CC?=		cc
CFLAGS+=	-O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
		-Wall -Wextra -Werror -Wno-unused-parameter
LDFLAGS+=	-Wl,-z,relro -Wl,-z,now -s

all: pam_cloison_passphrase.so test_passphrase

pam_cloison_passphrase.so: pam_cloison_passphrase.c passphrase.c passphrase.h
	${CC} ${CFLAGS} -shared ${LDFLAGS} -o ${.TARGET} \
	    pam_cloison_passphrase.c passphrase.c -lpam

test_passphrase: test_passphrase.c passphrase.c passphrase.h
	${CC} ${CFLAGS} ${LDFLAGS} -o ${.TARGET} test_passphrase.c passphrase.c

test: test_passphrase
	./test_passphrase

clean:
	rm -f pam_cloison_passphrase.so test_passphrase

.PHONY: all test clean
