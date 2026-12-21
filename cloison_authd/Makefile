# SPDX-License-Identifier: BSD-2-Clause
# Compilation sur un builder FreeBSD (l'appliance n'a pas de compilateur).

CC?=		cc
CFLAGS+=	-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
		-Wall -Wextra -Werror -Wno-unused-parameter
LDFLAGS+=	-Wl,-z,relro -Wl,-z,now -s
TOTP=		../pam_cloison_totp/totp.c

all: cloison-authd test_authd

cloison-authd: cloison-authd.c authd_proto.c authd_proto.h ${TOTP}
	${CC} ${CFLAGS} -fPIE -pie ${LDFLAGS} -o ${.TARGET} cloison-authd.c \
	    authd_proto.c ${TOTP} -lcrypto -lpam

test_authd: test_authd.c authd_proto.c authd_proto.h
	${CC} ${CFLAGS} ${LDFLAGS} -o ${.TARGET} test_authd.c authd_proto.c

test: test_authd
	./test_authd

clean:
	rm -f cloison-authd test_authd

.PHONY: all test clean
