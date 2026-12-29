# SPDX-License-Identifier: BSD-2-Clause
# Compilation sur un builder FreeBSD (l'appliance n'a pas de compilateur).

CC?=		cc
CFLAGS+=	-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
		-Wall -Wextra -Werror -Wno-unused-parameter
LDFLAGS+=	-Wl,-z,relro -Wl,-z,now -s

all: cloison-pfd test_pfd

SRCS=		cloison-pfd.c pfd_jail.c pfd_proto.c pfd_states.c

cloison-pfd: ${SRCS} pfd_jail.h pfd_proto.h pfd_states.h
	${CC} ${CFLAGS} -fPIE -pie ${LDFLAGS} -o ${.TARGET} ${SRCS} -ljail

test_pfd: test_pfd.c pfd_proto.c pfd_proto.h
	${CC} ${CFLAGS} ${LDFLAGS} -o ${.TARGET} test_pfd.c pfd_proto.c

test: test_pfd
	./test_pfd testdata

clean:
	rm -f cloison-pfd test_pfd

.PHONY: all test clean
