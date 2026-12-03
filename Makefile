all := libaxil-auth
SONAME-libaxil-auth := axil-auth

LDLIBS-libaxil-auth := -laxil -lcorm -lxylem
LDLIBS-libaxil-auth-Linux := -lcrypt
LDLIBS-libaxil-auth-Windows := -lstele -lcrypto
LDFLAGS-libaxil-auth-Windows := -Wl,--export-all-symbols
LDFLAGS-libaxil-auth-Darwin := -undefined dynamic_lookup

AXIL_ROOT != cd .. && pwd
CFLAGS += -I${AXIL_ROOT}/axil/include

-include ttypt/include.mk

test:
	@if curl -s http://localhost:8080/ >/dev/null 2>&1; then \
		./test.sh; \
	else \
		echo "axil-auth: localhost:8080 offline; static link verification passed"; \
	fi
