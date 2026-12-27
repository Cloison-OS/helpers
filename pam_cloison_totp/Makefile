# SPDX-License-Identifier: BSD-2-Clause
# Compilation sur un builder FreeBSD (l'appliance n'a pas de compilateur).

CC?=		cc
CFLAGS+=	-O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
		-Wall -Wextra -Werror -Wno-unused-parameter
LDFLAGS+=	-Wl,-z,relro -Wl,-z,now -s
LIBS=		-lcrypto

all: pam_cloison_totp.so cloison-totp test_totp test_qr

pam_cloison_totp.so: pam_cloison_totp.c totp.c totp.h
	${CC} ${CFLAGS} -shared ${LDFLAGS} -o ${.TARGET} pam_cloison_totp.c totp.c ${LIBS} -lpam

cloison-totp: cloison-totp.c totp.c totp.h qr.c qr.h
	${CC} ${CFLAGS} -fPIE -pie ${LDFLAGS} -o ${.TARGET} cloison-totp.c totp.c qr.c ${LIBS}

test_totp: test_totp.c totp.c totp.h
	${CC} ${CFLAGS} ${LDFLAGS} -o ${.TARGET} test_totp.c totp.c ${LIBS}

test_qr: test_qr.c qr.c qr.h
	${CC} ${CFLAGS} ${LDFLAGS} -o ${.TARGET} test_qr.c qr.c

test: test_totp test_qr
	./test_totp
	./test_qr

clean:
	rm -f pam_cloison_totp.so cloison-totp test_totp test_qr

.PHONY: all test clean
