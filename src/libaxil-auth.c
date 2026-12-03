#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE 1

#include <ttypt/xy-mod.h>
#include <ttypt/axil.h>
#include <ttypt/corm.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <pwd.h>
#include <grp.h>
#else
#include <direct.h>
#define mkdir(p, m) _mkdir(p)
#endif
#include <unistd.h>
#include <errno.h>
#include "auth-privsep-crypto.h"

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(__linux__) && !defined(__ANDROID__)
#include <crypt.h>
#elif defined(__ANDROID__) || (defined(__APPLE__) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE) || defined(_WIN32)
#include <openssl/evp.h>
#include <openssl/rand.h>
static char *
axil_mobile_crypt(const char *password, const char *setting)
{
	static char out[160];
	unsigned char dk[32];
	const char *salt_end;
	size_t salt_len;

	if (!password || !setting || !setting[0] ||
	    setting[0] == '*' || setting[0] == '!')
		return NULL;
	/* Match salt prefix: for "$2b$12$<22-char-salt>..." or "$p5$<22-char>$<hex>"
	 * take up to the 3rd '$' + 22 chars so verification reproduces the exact hash. */
	salt_end = setting;
	{
		int dollars = 0;
		for (const char *p = setting; *p; p++) {
			if (*p == '$') {
				dollars++;
				if (dollars == 3) {
					salt_end = p + 1;
					while (*salt_end && *salt_end != '$' &&
					       (size_t)(salt_end - setting) < 40)
						salt_end++;
					break;
				}
			}
		}
		if (dollars < 3)
			salt_end = setting + strlen(setting);
	}
	salt_len = (size_t)(salt_end - setting);
	if (salt_len == 0 || salt_len > 64)
		return NULL;
	if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
	                      (const unsigned char *)setting, (int)salt_len,
	                      100000, EVP_sha256(), (int)sizeof(dk), dk) != 1)
		return NULL;
	int n = snprintf(out, sizeof(out), "%.*s$", (int)salt_len, setting);
	if (n < 0 || (size_t)n + sizeof(dk) * 2 + 1 > sizeof(out))
		return NULL;
	for (size_t i = 0; i < sizeof(dk); i++)
		snprintf(out + n + i * 2, 3, "%02x", dk[i]);
	return out;
}
#define crypt(pw, st) axil_mobile_crypt((pw), (st))
#endif

#include <ttypt/auth-outcome.h>
#include <ttypt/auth-config.h>

int auth_create_group(const char *grp_name);
int auth_group_add_member(const char *grp_name, const char *username);

/* ------------------------------------------------------------------ */
/* Config — defaults; site writes fields before calling auth_init()   */
/* ------------------------------------------------------------------ */

struct auth_config auth_config = {
	.cookie_name  = "QSESSION",
	.cookie_attrs = "; Path=/; SameSite=Lax; HttpOnly",
	.etc_dir      = "./etc",
	.users_dir    = "./users",
	.home_dir     = "./home",
	.route_prefix = "/auth",
	.www_gid      = 67,
	.max_sessions = 0xFF,
	.max_users    = 0xFFFF,
	.session_ttl  = 86400,
};

/* ------------------------------------------------------------------ */
/* Internal state                                                      */
/* ------------------------------------------------------------------ */

static unsigned users_map;
static unsigned sessions_map;
static unsigned groups_map;
static unsigned pending_tickets_map;

struct auth_user {
	char active;
	int  uid;
	char hash[64];
};

struct grp_rec {
	int gid;
	char members[1024];
};

struct session {
	char username[64];
	time_t created_at;
	char tty_ticket[AUTH_TICKET_MAX_LEN];
};

struct pending_ticket {
	time_t created_at;
	char ticket[AUTH_TICKET_MAX_LEN];
};

#ifndef _WIN32
enum auth_priv_op {
	AUTH_PRIV_VERIFY     = 1,
	AUTH_PRIV_REGISTER   = 2,
	AUTH_PRIV_CONFIRM    = 3,
	AUTH_PRIV_GROUP_SYNC = 4,
};

#define AUTH_PRIV_FLAG_SKIP_CONFIRM 1U
#define AUTH_PRIV_MAX_BODY          65536U

struct auth_priv_req {
	uint32_t op;
	uint32_t flags;
	uint32_t ttl;
	uint32_t body_len;
	char     username[64];
	char     password[128];
	char     email[128];
	char     code[128];
	char     site_url[128];
};

struct auth_priv_rep {
	int32_t  status;
	int32_t  http_status;
	int32_t  uid;
	uint32_t active;
	char     ticket[AUTH_TICKET_MAX_LEN];
	char     msg[128];
};

static int auth_priv_fd = -1;
static pid_t auth_worker_pid = -1;
static int auth_privsep_deferred = 0;

static int auth_priv_call(const struct auth_priv_req *req,
                          const void *body, size_t body_len,
                          struct auth_priv_rep *rep);
#endif

/* Outcome hook defaults — plain-text / redirect fallbacks used when no module
 * listens for a hook on the xy bus.  A site (e.g. mods/auth) may render richer
 * responses (an HTML login form) by implementing a hook with XY_IMPL
 * (define AUTH_OUTCOME_IMPL before including auth.h). */

static int
auth_default_login_ok(int fd, const char *username, const char *redirect)
{
	(void)username;
	return axil_redirect(fd, (redirect && *redirect) ? redirect : "/");
}

static int
auth_default_login_error(int fd, int status, const char *msg, const char *redirect)
{
	(void)redirect;
	return axil_respond_plain(fd, status, msg);
}

static int
auth_default_register_ok(int fd, const char *username, const char *redirect)
{
	(void)username;
	return axil_redirect(fd, (redirect && *redirect) ? redirect : "/");
}

static int
auth_default_register_error(int fd, int status, const char *msg, const char *redirect)
{
	(void)redirect;
	return axil_respond_plain(fd, status, msg);
}

static int
auth_default_logout(int fd, const char *redirect)
{
	return axil_redirect(fd, (redirect && *redirect) ? redirect : "/");
}

static int
auth_default_confirm_ok(int fd, const char *username)
{
	(void)username;
	return axil_redirect(fd, "/");
}

static int
auth_default_confirm_error(int fd, int status, const char *msg)
{
	return axil_respond_plain(fd, status, msg);
}

/* Outcome hook dispatch — route through the xy bus so the site can provide
 * richer responses (e.g. an HTML login form).  xy.last() reports whether the
 * dispatch actually ran a listener, so a listener that returns 0 is not
 * mistaken for "nobody listened"; when no module implements the hook we fall
 * back to the plain defaults above. */

static int
auth_login_ok(int fd, const char *username, const char *redirect)
{
	int rc = on_auth_login_ok(fd, username, redirect);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_login_ok(fd, username, redirect);
}

static int
auth_login_error(int fd, int status, const char *msg, const char *redirect)
{
	int rc = on_auth_login_error(fd, status, msg, redirect);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_login_error(fd, status, msg, redirect);
}

static int
auth_register_ok(int fd, const char *username, const char *redirect)
{
	int rc = on_auth_register_ok(fd, username, redirect);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_register_ok(fd, username, redirect);
}

static int
auth_register_error(int fd, int status, const char *msg, const char *redirect)
{
	int rc = on_auth_register_error(fd, status, msg, redirect);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_register_error(fd, status, msg, redirect);
}

static int
auth_logout(int fd, const char *redirect)
{
	int rc = on_auth_logout(fd, redirect);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_logout(fd, redirect);
}

static int
auth_confirm_ok(int fd, const char *username)
{
	int rc = on_auth_confirm_ok(fd, username);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_confirm_ok(fd, username);
}

static int
auth_confirm_error(int fd, int status, const char *msg)
{
	int rc = on_auth_confirm_error(fd, status, msg);
	if (xy.last(NULL) == XY_OK)
		return rc;
	return auth_default_confirm_error(fd, status, msg);
}

/* Helpers */

static int
skip_confirm_required(void)
{
	const char *env = getenv("AUTH_SKIP_CONFIRM");
	if (!env || !*env)
		return 0;
	return strcmp(env, "0")     != 0
	    && strcmp(env, "false") != 0
	    && strcmp(env, "FALSE") != 0
	    && strcmp(env, "no")    != 0
	    && strcmp(env, "NO")    != 0;
}

static const char *
redirect_target(const char *path)
{
	if (!path || !*path)
		return "/";

	/* Must be a same-origin relative path */
	if (path[0] != '/')
		return "/";
	if (path[1] == '/')
		return "/";

	/* Reject control characters that survive URL-decode */
	for (const char *p = path; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c < 0x20 || c == 0x7f)
			return "/";
	}
	return path;
}

static void
strip_trailing_nl(char *s)
{
	size_t l = strlen(s);
	while (l > 0 && (s[l-1] == '\n' || s[l-1] == '\r'))
		s[--l] = '\0';
}

/* Path helpers */

static void
shadow_path(char *buf, size_t len)
{
#ifdef __OpenBSD__
	snprintf(buf, len, "%s/master.passwd", auth_config.etc_dir);
#else
	snprintf(buf, len, "%s/shadow", auth_config.etc_dir);
#endif
}

static void
passwd_path(char *buf, size_t len)
{
	snprintf(buf, len, "%s/passwd", auth_config.etc_dir);
}

/* UID allocation — keep web-registered accounts above host service UIDs
 * (e.g. host CI/service accounts in 1000..9999) so chroot pwd.db never aliases them. */
#define AUTH_UID_MIN 10000

static int
next_uid(void)
{
	char path[512];
	passwd_path(path, sizeof(path));
	FILE *f = fopen(path, "r");
	int max_uid = AUTH_UID_MIN - 1;
	if (!f)
		return AUTH_UID_MIN;
	char line[512];
	while (fgets(line, sizeof(line), f)) {
		char *p = line;
		int field = 0;
		while (*p && field < 2) {
			if (*p == ':') field++;
			p++;
		}
		if (field == 2) {
			int uid = (int)strtol(p, NULL, 10);
			if (uid > max_uid)
				max_uid = uid;
		}
	}
	fclose(f);
	return max_uid + 1;
}

/* Session helpers */

static int
auth_verify_internal(const char *username, const char *password,
                     char *ticket_out, size_t ticket_len)
{
	if (ticket_out && ticket_len > 0)
		ticket_out[0] = '\0';

	if (!username || !*username || !password || !*password)
		return 0;

#ifndef _WIN32
	if (auth_priv_fd >= 0) {
		struct auth_priv_req req;
		struct auth_priv_rep rep;
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.op = AUTH_PRIV_VERIFY;
		req.ttl = auth_config.session_ttl;
		snprintf(req.username, sizeof(req.username), "%s", username);
		snprintf(req.password, sizeof(req.password), "%s", password);
		int rc = auth_priv_call(&req, NULL, 0, &rep);
		auth_memzero(req.password, sizeof(req.password));
		if (rc != 0 || rep.status != 0)
			return 0;

		if (users_map) {
			struct auth_user u;
			memset(&u, 0, sizeof(u));
			u.active = 1;
			u.uid = rep.uid;
			corm_put(users_map, username, &u);
		}
		if (ticket_out && ticket_len > 0) {
			strncpy(ticket_out, rep.ticket, ticket_len - 1);
			ticket_out[ticket_len - 1] = '\0';
		}
		return 1;
	}
#endif

	const struct auth_user *user = corm_get(users_map, username);
	if (!user)
		return 0;

	/* A no-op stored hash ("*", "!", "!!") makes crypt() return NULL, which is
	 * how a locked system account is kept from authenticating at all. */
	char *hash = crypt(password, user->hash);
	if (!hash || !auth_ct_streq(hash, user->hash))
		return 0;

	if (!user->active)
		return 0;

	return 1;
}

/* Non-zero on success: the xy bus zero-fills a hook result when no module
 * implements it, so a "0 means valid" predicate would authenticate everyone the
 * moment axil-auth is not loaded. */
XY_IMPL(int, auth_password_matches,
	const char *, username, const char *, password)
{
	char ticket[AUTH_TICKET_MAX_LEN] = {0};
	if (!auth_verify_internal(username, password, ticket, sizeof(ticket)))
		return 0;

	if (ticket[0] && pending_tickets_map) {
		struct pending_ticket pt;
		memset(&pt, 0, sizeof(pt));
		pt.created_at = time(NULL);
		strncpy(pt.ticket, ticket, sizeof(pt.ticket) - 1);
		pt.ticket[sizeof(pt.ticket) - 1] = '\0';
		corm_put(pending_tickets_map, username, &pt);
	}
	return 1;
}

XY_IMPL(const char *, get_session_user, const char *, token)
{
	if (!token || !*token)
		return NULL;
	const struct session *s = corm_get(sessions_map, token);
	if (!s)
		return NULL;
	if (auth_config.session_ttl > 0 &&
	    (time(NULL) - s->created_at) > (time_t)auth_config.session_ttl) {
		corm_del(sessions_map, token);
		return NULL;
	}
	return s->username;
}

static int extract_cookie_val(const char *cookie, const char *name, char *token, size_t len)
{
	const char *p;
	size_t nlen;

	if (!cookie || !*cookie || !name || !*name)
		return -1;

	nlen = strlen(name);
	p = cookie;

	while (*p) {
		while (*p == ' ' || *p == '\t') p++;

		if (strncmp(p, name, nlen) == 0 && p[nlen] == '=') {
			p += nlen + 1;
			/* cookies are separated by "; " */
			const char *end = p;
			while (*end && *end != ';') end++;
			/* trim trailing whitespace */
			while (end > p && end[-1] == ' ') end--;
			size_t tlen = (size_t)(end - p);
			if (tlen >= len) tlen = len - 1;
			strncpy(token, p, tlen);
			token[tlen] = '\0';
			return 0;
		}

		/* advance past this cookie */
		while (*p && *p != ';') p++;
		if (*p == ';') p++;
	}

	return -1;
}

XY_IMPL(int, get_cookie,
	const char *, cookie, char *, token, size_t, len)
{
	token[0] = '\0';

	if (!cookie || !*cookie)
		return -1;

	if (extract_cookie_val(cookie, auth_config.cookie_name, token, len) == 0)
		return 0;

	if (strcmp(auth_config.cookie_name, "QSESSION") != 0) {
		if (extract_cookie_val(cookie, "QSESSION", token, len) == 0)
			return 0;
	}

	return -1;
}

XY_IMPL(const char *, get_request_user, int, fd)
{
	char cookie[256] = {0};
	char token[128]  = {0};
	axil_env_get(fd, cookie, sizeof(cookie), "HTTP_COOKIE");
	get_cookie(cookie, token, sizeof(token));
	return get_session_user(token);
}

XY_IMPL(int, require_login, int, fd, const char *, username)
{
	if (username && *username)
		return 0;
	return auth_login_error(fd, 401, "Login required", "");
}

/* Fail-closed: returns 1 when a signed TTY ticket was retrieved into `out`,
 * 0 when absent/unauthenticated (matching xy_call's zero-fill when unloaded). */
XY_IMPL(int, auth_get_tty_ticket, int, fd, char *, out, size_t, len)
{
	if (!out || len == 0)
		return 0;
	out[0] = '\0';

	char remote_user[64] = {0};
	axil_env_get(fd, remote_user, sizeof(remote_user), "REMOTE_USER");

	/* 1. Cookie session on this connection */
	char cookie[256] = {0}, token[128] = {0};
	axil_env_get(fd, cookie, sizeof(cookie), "HTTP_COOKIE");
	if (get_cookie(cookie, token, sizeof(token)) == 0 && token[0] && sessions_map) {
		const struct session *s = corm_get(sessions_map, token);
		if (s) {
			if (auth_config.session_ttl > 0 &&
			    (time(NULL) - s->created_at) > (time_t)auth_config.session_ttl) {
				corm_del(sessions_map, token);
			} else if (s->tty_ticket[0] &&
			           (!remote_user[0] || strcmp(s->username, remote_user) == 0)) {
				strncpy(out, s->tty_ticket, len - 1);
				out[len - 1] = '\0';
				return 1;
			}
		}
	}

	/* 2. Already bound to this connection's environment */
	char env_ticket[AUTH_TICKET_MAX_LEN] = {0};
	if (axil_env_get(fd, env_ticket, sizeof(env_ticket), "AXIL_TTY_TICKET") == 0 &&
	    env_ticket[0]) {
		strncpy(out, env_ticket, len - 1);
		out[len - 1] = '\0';
		return 1;
	}

	/* 3. Pending ticket minted by auth_password_matches() (e.g. NeverDark connect) */
	if (remote_user[0] && pending_tickets_map) {
		const struct pending_ticket *pt = corm_get(pending_tickets_map, remote_user);
		if (pt) {
			time_t age = time(NULL) - pt->created_at;
			char bound[AUTH_TICKET_MAX_LEN] = {0};
			if (age >= 0 && age <= 60 && pt->ticket[0]) {
				strncpy(bound, pt->ticket, sizeof(bound) - 1);
				bound[sizeof(bound) - 1] = '\0';
			}
			corm_del(pending_tickets_map, remote_user);
			if (bound[0]) {
				axil_env_put(fd, "AXIL_TTY_TICKET", bound);
				strncpy(out, bound, len - 1);
				out[len - 1] = '\0';
				return 1;
			}
		}
	}

	return 0;
}

/* Token generation */

static int
generate_token(char *buf, size_t len)
{
#ifdef _WIN32
	for (size_t i = 0; i + 1 < len; ) {
		unsigned char b = 0;
		if (RAND_bytes(&b, 1) != 1)
			return -1;
		buf[i++] = "0123456789abcdef"[(b >> 4) & 15];
		buf[i++] = "0123456789abcdef"[b & 15];
	}
	buf[len - 1] = '\0';
	return 0;
#else
	FILE *f = fopen("/dev/urandom", "r");
	if (!f)
		return -1;
	for (size_t i = 0; i + 1 < len; ) {
		int c = fgetc(f);
		if (c == EOF) { fclose(f); return -1; }
		buf[i++] = "0123456789abcdef"[(c >> 4) & 15];
		buf[i++] = "0123456789abcdef"[c & 15];
	}
	buf[len - 1] = '\0';
	fclose(f);
	return 0;
#endif
}

/* Password hashing */

static int
generate_bcrypt_salt(char *buf, size_t len)
{
	static const char b64[] =
		"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		"0123456789";
	unsigned char rnd[16];
	int cost = 12;
	const char *cost_env = getenv("AUTH_BCRYPT_COST");
	if (cost_env && *cost_env) {
		int v = atoi(cost_env);
		if (v >= 4 && v <= 31) cost = v;
	}

#ifdef _WIN32
	if (RAND_bytes(rnd, (int)sizeof(rnd)) != 1)
		return -1;
#else
	FILE *f = fopen("/dev/urandom", "r");
	if (!f)
		return -1;
	if (fread(rnd, 1, sizeof(rnd), f) != sizeof(rnd)) {
		fclose(f);
		return -1;
	}
	fclose(f);
#endif

	char salt[23];
	unsigned int bbuf = 0;
	int bits_left = 0, out = 0;
	for (int i = 0; i < 16 && out < 22; i++) {
		bbuf = (bbuf << 8) | rnd[i];
		bits_left += 8;
		while (bits_left >= 6 && out < 22) {
			bits_left -= 6;
			salt[out++] = b64[(bbuf >> bits_left) & 0x3f];
		}
	}
	if (out < 22 && bits_left > 0)
		salt[out++] = b64[(bbuf << (6 - bits_left)) & 0x3f];
	salt[22] = '\0';

	snprintf(buf, len, "$2b$%02d$%s", cost, salt);
	return 0;
}

/* Shadow / passwd / group file I/O */

/* SECURITY: the shell field below is the enforcement point for terminal access,
 * not a convenience default. Downstream code (axil-tty) grants a login shell
 * only when the passwd entry for an authenticated identity names a real shell;
 * /bin/sh here would hand every registered account a shell on the server. Do not
 * "fix" this to a login shell. */
#define AUTH_DEFAULT_SHELL "/bin/false"

static int
shadow_append(const char *username, const char *hash, int uid)
{
	char path[512];
	shadow_path(path, sizeof(path));
	int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
	if (fd < 0) return -1;
	FILE *f = fdopen(fd, "a");
	if (!f) { close(fd); return -1; }
#ifdef __OpenBSD__
	fprintf(f, "%s:%s:%d:%d::0:0:%s:%s/%s:" AUTH_DEFAULT_SHELL "\n",
		username, hash, uid, auth_config.www_gid,
		username, auth_config.home_dir, username);
#else
	long lastchg = (long)(time(NULL) / 86400);
	fprintf(f, "%s:%s:%ld:0:99999:7:::\n", username, hash, lastchg);
	(void)uid;
#endif
	fclose(f);
	return 0;
}

static int
passwd_append(const char *username, int uid)
{
	char path[512];
	passwd_path(path, sizeof(path));
	int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd < 0) return -1;
	FILE *f = fdopen(fd, "a");
	if (!f) { close(fd); return -1; }
#ifdef __OpenBSD__
	fprintf(f, "%s:*:%d:%d::0:0:%s:%s/%s:" AUTH_DEFAULT_SHELL "\n",
		username, uid, auth_config.www_gid,
		username, auth_config.home_dir, username);
#else
	fprintf(f, "%s:x:%d:%d::%s/%s:" AUTH_DEFAULT_SHELL "\n",
		username, uid, auth_config.www_gid,
		auth_config.home_dir, username);
#endif
	fclose(f);
	return 0;
}

static int
group_is_privileged(const char *name)
{
	static const char *const deny[] = {
		"root", "wheel", "sudo", "adm", "shadow", "staff", "operator",
		"daemon", "bin", "sys", "disk", "kmem", "tty", "utmp",
		"docker", "lxd", "libvirt", "kvm", "video", "plugdev",
		NULL
	};
	if (!name || !*name)
		return 1;
	for (int i = 0; deny[i]; i++) {
		if (strcmp(name, deny[i]) == 0)
			return 1;
	}
	return 0;
}

static int
group_is_managed(const char *name, int gid)
{
	if (group_is_privileged(name))
		return 0;
	if (gid <= 0 || gid > 65534)
		return 0;
	if (gid != auth_config.www_gid && gid < 2000)
		return 0;
	return 1;
}

static int
sync_group_file_disk(void)
{
	char path[512], tmp[520];
	snprintf(path, sizeof(path), "%s/group", auth_config.etc_dir);
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	int out_fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out_fd < 0) return -1;
	FILE *out = fdopen(out_fd, "w");
	if (!out) { close(out_fd); return -1; }

	if (groups_map) {
		uint32_t cur = corm_iter(groups_map, NULL, 0);
		const void *k, *v;
		while (corm_next(&k, &v, cur)) {
			const struct grp_rec *g = v;
			if (g) {
				fprintf(out, "%s:x:%d:%s\n", (const char *)k, g->gid, g->members);
			}
		}
		corm_fin(cur);
	}

	fclose(out);
	rename(tmp, path);
	return 0;
}

static int
sync_group_file(void)
{
#ifndef _WIN32
	if (auth_priv_fd >= 0) {
		char *buf = malloc(AUTH_PRIV_MAX_BODY);
		if (!buf)
			return -1;
		size_t off = 0;
		if (groups_map) {
			uint32_t cur = corm_iter(groups_map, NULL, 0);
			const void *k, *v;
			while (corm_next(&k, &v, cur)) {
				const char *gname = (const char *)k;
				const struct grp_rec *g = v;
				if (!g || !group_is_managed(gname, g->gid))
					continue;
				int n = snprintf(buf + off, AUTH_PRIV_MAX_BODY - off,
				                 "%s:x:%d:%s\n", gname, g->gid, g->members);
				if (n < 0 || (size_t)n >= AUTH_PRIV_MAX_BODY - off) {
					corm_fin(cur);
					free(buf);
					return -1;
				}
				off += (size_t)n;
			}
			corm_fin(cur);
		}
		struct auth_priv_req req;
		struct auth_priv_rep rep;
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.op = AUTH_PRIV_GROUP_SYNC;
		req.body_len = (uint32_t)off;
		int rc = auth_priv_call(&req, buf, off, &rep);
		free(buf);
		return (rc == 0 && rep.status == 0) ? 0 : -1;
	}
#endif
	return sync_group_file_disk();
}

static int
group_append(const char *username)
{
	return auth_group_add_member("www", username);
}

#ifdef __OpenBSD__
static void
run_pwd_mkdb(void)
{
	char master[512];
	snprintf(master, sizeof(master), "%s/master.passwd", auth_config.etc_dir);
	pid_t pid = fork();
	if (pid == 0) {
		char *argv[] = {
			"pwd_mkdb", "-d", (char *)auth_config.etc_dir,
			master, NULL
		};
		execv("/usr/sbin/pwd_mkdb", argv);
		_exit(1);
	} else if (pid > 0) {
		waitpid(pid, NULL, 0);
	}
}
#endif

static int
shadow_update(const char *username, const char *new_hash)
{
	char path[512], tmp[520];
	shadow_path(path, sizeof(path));
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	FILE *in  = fopen(path, "r");
	int out_fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (out_fd < 0) { if (in) fclose(in); return -1; }
	FILE *out = fdopen(out_fd, "w");
	if (!out) { if (in) fclose(in); close(out_fd); return -1; }

	if (in) {
		char line[512];
		while (fgets(line, sizeof(line), in)) {
			strip_trailing_nl(line);
			char *colon1 = strchr(line, ':');
			if (!colon1) { fprintf(out, "%s\n", line); continue; }
			size_t ulen = (size_t)(colon1 - line);
			if (ulen == strlen(username) &&
			    strncmp(line, username, ulen) == 0) {
				char *colon2 = strchr(colon1 + 1, ':');
				if (colon2)
					fprintf(out, "%s:%s%s\n", username, new_hash, colon2);
				else
					fprintf(out, "%s:%s\n", username, new_hash);
				continue;
			}
			fprintf(out, "%s\n", line);
		}
		fclose(in);
	}
	fclose(out);
	rename(tmp, path);
	return 0;
}

/* Startup: load users from shadow + passwd */

static void
load_shadow(void)
{
	char path[512];
	shadow_path(path, sizeof(path));
	FILE *f = fopen(path, "r");
	if (!f) return;

	char line[512];
	while (fgets(line, sizeof(line), f)) {
		strip_trailing_nl(line);

		char *colon1 = strchr(line, ':');
		if (!colon1) continue;
		*colon1 = '\0';
		const char *uname = line;
		if (!*uname) continue;

		char *hash_start = colon1 + 1;
		char *colon2 = strchr(hash_start, ':');
		size_t hash_len = colon2
			? (size_t)(colon2 - hash_start)
			: strlen(hash_start);
		if (!hash_len) continue;

		struct auth_user u = {0};
		if (hash_len >= sizeof(u.hash))
			hash_len = sizeof(u.hash) - 1;
		memcpy(u.hash, hash_start, hash_len);
		u.hash[hash_len] = '\0';

#ifdef __OpenBSD__
		if (colon2) {
			char *colon3 = strchr(colon2 + 1, ':');
			size_t uid_len = colon3
				? (size_t)(colon3 - (colon2 + 1))
				: strlen(colon2 + 1);
			char uid_str[16] = {0};
			if (uid_len < sizeof(uid_str)) {
				memcpy(uid_str, colon2 + 1, uid_len);
				u.uid = (int)strtol(uid_str, NULL, 10);
			}
		}
#endif

		char rcode_path[1024];
		snprintf(rcode_path, sizeof(rcode_path),
			"%s/%s/rcode", auth_config.users_dir, uname);
		struct stat st;
		u.active = (stat(rcode_path, &st) != 0) ? 1 : 0;

		corm_put(users_map, uname, &u);
	}
	fclose(f);
}

static int
next_gid(void)
{
	char path[512];
	snprintf(path, sizeof(path), "%s/group", auth_config.etc_dir);
	FILE *f = fopen(path, "r");
	int max_gid = 1999;
	if (f) {
		char line[4096];
		while (fgets(line, sizeof(line), f)) {
			strip_trailing_nl(line);
			char *c1 = strchr(line, ':'); if (!c1) continue;
			char *c2 = strchr(c1 + 1, ':'); if (!c2) continue;
			char *c3 = strchr(c2 + 1, ':');
			size_t gid_len = c3 ? (size_t)(c3 - (c2 + 1)) : strlen(c2 + 1);
			char gid_str[16] = { 0 };
			if (gid_len > 0 && gid_len < sizeof(gid_str)) {
				memcpy(gid_str, c2 + 1, gid_len);
				int gid = (int)strtol(gid_str, NULL, 10);
				if (gid > max_gid)
					max_gid = gid;
			}
		}
		fclose(f);
	}
	return max_gid + 1;
}

static void
load_groups(void)
{
	char path[512];
	snprintf(path, sizeof(path), "%s/group", auth_config.etc_dir);
	FILE *f = fopen(path, "r");
	if (!f) return;

	char line[4096];
	while (fgets(line, sizeof(line), f)) {
		strip_trailing_nl(line);
		char *c1 = strchr(line, ':'); if (!c1) continue;
		*c1 = '\0';
		const char *gname = line;
		if (!*gname) continue;

		char *c2 = strchr(c1 + 1, ':'); if (!c2) continue;
		char *c3 = strchr(c2 + 1, ':');
		size_t gid_len = c3 ? (size_t)(c3 - (c2 + 1)) : strlen(c2 + 1);
		char gid_str[16] = { 0 };
		if (!gid_len || gid_len >= sizeof(gid_str)) continue;
		memcpy(gid_str, c2 + 1, gid_len);
		int gid = (int)strtol(gid_str, NULL, 10);

		struct grp_rec gr = { 0 };
		gr.gid = gid;
		if (c3 && *(c3 + 1)) {
			strncpy(gr.members, c3 + 1, sizeof(gr.members) - 1);
		}
		corm_put(groups_map, gname, &gr);
	}
	fclose(f);
}

#ifndef __OpenBSD__
static void
load_passwd(void)
{
	char path[512];
	passwd_path(path, sizeof(path));
	FILE *f = fopen(path, "r");
	if (!f) return;

	char line[512];
	while (fgets(line, sizeof(line), f)) {
		strip_trailing_nl(line);
		char *c1 = strchr(line, ':'); if (!c1) continue;
		*c1 = '\0';
		const char *uname = line;
		char *c2 = strchr(c1 + 1, ':'); if (!c2) continue;
		char *c3 = strchr(c2 + 1, ':');
		size_t uid_len = c3
			? (size_t)(c3 - (c2 + 1))
			: strlen(c2 + 1);
		char uid_str[16] = {0};
		if (!uid_len || uid_len >= sizeof(uid_str)) continue;
		memcpy(uid_str, c2 + 1, uid_len);
		int uid = (int)strtol(uid_str, NULL, 10);
		struct auth_user *u = (struct auth_user *)corm_get(users_map, uname);
		if (u) u->uid = uid;
	}
	fclose(f);
}
#endif

#ifndef _WIN32
/* Populate _www's public user directory (username + uid only, never hashes)
 * from etc/passwd so etc/shadow is never opened outside the credential worker. */
static void
load_passwd_public(void)
{
	char path[512];
	passwd_path(path, sizeof(path));
	FILE *f = fopen(path, "r");
	if (!f) return;

	char line[512];
	while (fgets(line, sizeof(line), f)) {
		strip_trailing_nl(line);
		char *c1 = strchr(line, ':'); if (!c1) continue;
		*c1 = '\0';
		const char *uname = line;
		if (!*uname) continue;
		char *c2 = strchr(c1 + 1, ':'); if (!c2) continue;
		char *c3 = strchr(c2 + 1, ':');
		size_t uid_len = c3
			? (size_t)(c3 - (c2 + 1))
			: strlen(c2 + 1);
		char uid_str[16] = {0};
		if (!uid_len || uid_len >= sizeof(uid_str)) continue;
		memcpy(uid_str, c2 + 1, uid_len);

		struct auth_user u;
		memset(&u, 0, sizeof(u));
		u.uid = (int)strtol(uid_str, NULL, 10);
		u.active = 1;
		corm_put(users_map, uname, &u);
	}
	fclose(f);
}

static void
clear_users_map_hashes(void)
{
	if (!users_map)
		return;
	/* Scrub all entries and remove them so no shadow hash lingers in _www. */
	char keys[64][64];
	for (;;) {
		size_t n = 0;
		uint32_t cur = corm_iter(users_map, NULL, 0);
		const void *k, *v;
		while (n < 64 && corm_next(&k, &v, cur)) {
			struct auth_user *u = (struct auth_user *)v;
			if (u)
				auth_memzero(u->hash, sizeof(u->hash));
			strncpy(keys[n], (const char *)k, sizeof(keys[n]) - 1);
			keys[n][sizeof(keys[n]) - 1] = '\0';
			n++;
		}
		corm_fin(cur);
		if (n == 0)
			break;
		for (size_t i = 0; i < n; i++)
			corm_del(users_map, keys[i]);
	}
}
#endif

static void
auth_load_disk_state(void)
{
	mkdir(auth_config.etc_dir,   0755);
	mkdir(auth_config.users_dir, 0755);
	mkdir(auth_config.home_dir,  0755);

#if !defined(__OpenBSD__) && !defined(_WIN32)
	{
		char ns_path[512];
		snprintf(ns_path, sizeof(ns_path), "%s/nsswitch.conf",
			auth_config.etc_dir);
		FILE *ns = fopen(ns_path, "wx");
		if (ns) {
			fputs("passwd:     files\n", ns);
			fputs("shadow:     files\n", ns);
			fputs("group:      files\n", ns);
			fclose(ns);
		}
	}
#endif

	load_shadow();
#ifndef __OpenBSD__
	load_passwd();
#endif
	load_groups();
}

/* HTTP handlers */

static int
handle_session(socket_t fd, char *body)
{
	(void)body;
	char cookie[256] = {0}, token[128] = {0};
	axil_env_get(fd, cookie, sizeof(cookie), "HTTP_COOKIE");
	get_cookie(cookie, token, sizeof(token));
	const char *username = get_session_user(token);
	axil_header_set(fd, "Content-Type", "text/plain");
	axil_respond(fd, 200, username ? username : "");
	return 1;
}

static int
login_as_with_ticket(socket_t fd, const char *username, const char *target,
                     const char *tty_ticket)
{
	/* Evict oldest session for this user if at cap */
	enum { MAX_PER_USER = 8 };
	uint32_t cur = corm_iter(sessions_map, NULL, 0);
	const void *k, *v;
	time_t oldest_time = 0;
	char oldest_token[128] = {0};
	int count = 0;

	while (corm_next(&k, &v, cur)) {
		const struct session *s = v;
		if (strcmp(s->username, username) == 0) {
			count++;
			if (oldest_time == 0 || s->created_at < oldest_time) {
				oldest_time = s->created_at;
				strncpy(oldest_token, k, sizeof(oldest_token) - 1);
			}
		}
	}
	corm_fin(cur);

	if (count >= MAX_PER_USER && *oldest_token)
		corm_del(sessions_map, oldest_token);

	char token[128], cookie[512];
	if (generate_token(token, sizeof(token)) != 0)
		return auth_login_error((int)fd, 500, "Token generation failed", target);

	struct session sess;
	memset(&sess, 0, sizeof(sess));
	strncpy(sess.username, username, sizeof(sess.username) - 1);
	sess.username[sizeof(sess.username) - 1] = '\0';
	sess.created_at = time(NULL);
	if (tty_ticket && *tty_ticket) {
		strncpy(sess.tty_ticket, tty_ticket, sizeof(sess.tty_ticket) - 1);
		sess.tty_ticket[sizeof(sess.tty_ticket) - 1] = '\0';
	}
	corm_put(sessions_map, token, &sess);

	snprintf(cookie, sizeof(cookie), "%s=%s%s",
		auth_config.cookie_name, token, auth_config.cookie_attrs);
	axil_header_set(fd, "Set-Cookie", cookie);
	return auth_login_ok((int)fd, username, target);
}

static int
login_as(socket_t fd, const char *username, const char *target)
{
	return login_as_with_ticket(fd, username, target, NULL);
}

static int
handle_login(socket_t fd, char *body)
{
	char username[64] = {0}, password[128] = {0}, redirect_path[256] = {0};
	char ticket[AUTH_TICKET_MAX_LEN] = {0};

	axil_query_parse(body);
	axil_query_param("username", username,      sizeof(username));
	axil_query_param("password", password,      sizeof(password));
	axil_query_param("ret",      redirect_path, sizeof(redirect_path));

	const char *ret = redirect_target(redirect_path);

	if (!*username || !*password) {
		auth_memzero(password, sizeof(password));
		return auth_login_error((int)fd, 400, "Missing username or password", ret);
	}

	int ok = auth_verify_internal(username, password, ticket, sizeof(ticket));
	auth_memzero(password, sizeof(password));
	if (!ok) {
		/* One message for every failure so the form is not an account
		 * oracle; "not confirmed" is folded in deliberately. */
		return auth_login_error((int)fd, 401, "Invalid credentials", ret);
	}

	return login_as_with_ticket(fd, username, ret, ticket);
}

static int
handle_logout(socket_t fd, char *body)
{
	(void)body;
	char cookie[256] = {0}, token[128] = {0}, clear[256];
	char ret[256] = {0};

	axil_env_get(fd, cookie, sizeof(cookie), "HTTP_COOKIE");
	get_cookie(cookie, token, sizeof(token));
	if (*token)
		corm_del(sessions_map, token);

	snprintf(clear, sizeof(clear), "%s=; Path=/; Max-Age=0%s",
		auth_config.cookie_name, auth_config.cookie_attrs);
	axil_header_set(fd, "Set-Cookie", clear);

	/* allow ?ret= on logout too */
	char query[256] = {0};
	axil_env_get(fd, query, sizeof(query), "QUERY_STRING");
	axil_query_parse(query);
	axil_query_param("ret", ret, sizeof(ret));

	return auth_logout((int)fd, redirect_target(ret));
}

static int
valid_username_char(char c)
{
	return (c >= 'a' && c <= 'z')
	    || (c >= 'A' && c <= 'Z')
	    || (c >= '0' && c <= '9')
	    || c == '_' || c == '-';
}

static int
valid_header_str(const char *s, size_t max_len)
{
	if (!s)
		return 0;
	size_t n = strlen(s);
	if (n == 0 || n > max_len)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c < 0x20 || c >= 0x7f)
			return 0;
	}
	return 1;
}

static int
valid_email_addr(const char *email)
{
	if (!email)
		return 0;
	size_t n = strlen(email);
	if (n < 3 || n > 120)
		return 0;
	const char *at = NULL;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)email[i];
		if (c <= 0x20 || c >= 0x7f || c == '<' || c == '>' ||
		    c == ',' || c == ';' || c == '"' || c == '\\' ||
		    c == '(' || c == ')')
			return 0;
		if (c == '@') {
			if (at)
				return 0;
			at = email + i;
		}
	}
	if (!at || at == email)
		return 0;
	const char *dom = at + 1;
	size_t dlen = strlen(dom);
	if (dlen < 3 || dom[0] == '.' || dom[dlen - 1] == '.')
		return 0;
	if (!strchr(dom, '.'))
		return 0;
	return 1;
}

static void
derive_request_origin(socket_t fd, char *out, size_t out_sz)
{
	out[0] = '\0';
	const char *cfg_url = (auth_config.site_url && *auth_config.site_url)
	                      ? auth_config.site_url : getenv("AUTH_SITE_URL");
	if (cfg_url && *cfg_url && valid_header_str(cfg_url, out_sz - 1)) {
		snprintf(out, out_sz, "%s", cfg_url);
		size_t len = strlen(out);
		while (len > 0 && out[len - 1] == '/')
			out[--len] = '\0';
		return;
	}

	char host[128] = {0};
	axil_header_get(fd, "Host", host, sizeof(host));
	if (!host[0])
		return;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		         (c >= '0' && c <= '9') || c == '.' || c == '-' ||
		         c == ':' || c == '[' || c == ']';
		if (!ok)
			return;
	}
	const char *scheme = "https";
	if (strncmp(host, "localhost", 9) == 0 ||
	    strncmp(host, "127.0.0.1", 9) == 0 ||
	    strncmp(host, "[::1]", 5) == 0)
		scheme = "http";
	snprintf(out, out_sz, "%s://%s", scheme, host);
}

/* Resolve confirmation mail transport.
 * Returns:
 *   1 = executable path written to *bin_out (send email; fail closed on error)
 *   0 = mail disabled or unavailable in non-required dev mode (log to stderr)
 *  -1 = mail required/explicitly configured but binary missing/not executable */
static int
auth_resolve_sendmail(const char **bin_out)
{
	*bin_out = NULL;
#ifdef _WIN32
	return 0;
#else
	const char *cfg = (auth_config.sendmail_bin && *auth_config.sendmail_bin)
	                  ? auth_config.sendmail_bin : getenv("AUTH_SENDMAIL");
	if (cfg && *cfg) {
		if (strcmp(cfg, "none") == 0 || strcmp(cfg, "stderr") == 0 ||
		    strcmp(cfg, "off") == 0)
			return 0;
		if (access(cfg, X_OK) != 0)
			return -1;
		*bin_out = cfg;
		return 1;
	}

	static const char *const candidates[] = {
		"/bin/femail",
		"/usr/sbin/sendmail",
		"/usr/bin/sendmail",
	};
	for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
		if (access(candidates[i], X_OK) == 0) {
			*bin_out = candidates[i];
			return 1;
		}
	}

	const char *req = getenv("AUTH_MAIL_REQUIRED");
	if (req && *req && strcmp(req, "0") != 0 &&
	    strcmp(req, "false") != 0 && strcmp(req, "no") != 0)
		return -1;
	return 0;
#endif
}

static int
auth_send_confirm_email(const char *username, const char *email,
                        const char *rcode, const char *origin)
{
	char confirm_url[512];
	const char *base = (origin && *origin && valid_header_str(origin, 127)) ? origin : NULL;
	if (!base) {
		const char *cfg_url = (auth_config.site_url && *auth_config.site_url)
		                      ? auth_config.site_url : getenv("AUTH_SITE_URL");
		if (cfg_url && *cfg_url && valid_header_str(cfg_url, 127))
			base = cfg_url;
	}
	if (base) {
		size_t blen = strlen(base);
		while (blen > 0 && base[blen - 1] == '/')
			blen--;
		snprintf(confirm_url, sizeof(confirm_url), "%.*s%s/confirm?u=%s&r=%s",
		         (int)blen, base, auth_config.route_prefix, username, rcode);
	} else {
		snprintf(confirm_url, sizeof(confirm_url), "%s/confirm?u=%s&r=%s",
		         auth_config.route_prefix, username, rcode);
	}

	const char *bin = NULL;
	int mode = auth_resolve_sendmail(&bin);
	if (mode < 0) {
		fprintf(stderr, "axil-auth: confirmation mail binary unavailable\n");
		return -1;
	}
	if (mode == 0) {
		fprintf(stderr, "axil-auth: confirm: %s\n", confirm_url);
		return 0;
	}

#ifndef _WIN32
	const char *from = (auth_config.mail_from && *auth_config.mail_from)
	                   ? auth_config.mail_from : getenv("AUTH_MAIL_FROM");
	if (!from || !*from)
		from = "noreply@localhost";
	if (!valid_header_str(from, 120) || !valid_email_addr(email))
		return -1;

	char msg[1536];
	int mlen = snprintf(msg, sizeof(msg),
	                    "From: %s\n"
	                    "To: %s\n"
	                    "Subject: Confirm your account\n"
	                    "Content-Type: text/plain; charset=utf-8\n"
	                    "Auto-Submitted: auto-generated\n"
	                    "\n"
	                    "Hello %s,\n"
	                    "\n"
	                    "Please confirm your account by opening the link below:\n"
	                    "\n"
	                    "%s\n"
	                    "\n"
	                    "If you did not request this account, you can ignore this message.\n",
	                    from, email, username, confirm_url);
	if (mlen <= 0 || (size_t)mlen >= sizeof(msg))
		return -1;

	int pfd[2];
	if (pipe(pfd) != 0)
		return -1;
	pid_t pid = fork();
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (pid == 0) {
		if (dup2(pfd[0], STDIN_FILENO) < 0)
			_exit(127);
		close(pfd[0]);
		close(pfd[1]);
		char *const argv[] = {
			(char *)bin,
			"-t",
			"-i",
			"-f",
			(char *)from,
			NULL
		};
		execv(bin, argv);
		_exit(127);
	}
	close(pfd[0]);

	size_t off = 0;
	int write_err = 0;
	while (off < (size_t)mlen) {
		ssize_t n = write(pfd[1], msg + off, (size_t)mlen - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			write_err = 1;
			break;
		}
		off += (size_t)n;
	}
	close(pfd[1]);

	int status = 0;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (write_err || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "axil-auth: sendmail '%s' failed (status=%d)\n",
		        bin, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return -1;
	}
	return 0;
#else
	fprintf(stderr, "axil-auth: confirm: %s\n", confirm_url);
	return 0;
#endif
}

static int
handle_register(socket_t fd, char *body)
{
	char username[64] = {0}, password[128] = {0}, password_confirm[128] = {0}, email[128] = {0};
	char salt[64], redirect_path[256] = {0}, origin[128] = {0};
	char user_dir[1024], rcode_path[1088], rcode[128];
	const char *target;
	int skip_confirm;
	struct auth_user user = {0};

	axil_query_parse(body);
	axil_query_param("username",  username,         sizeof(username));
	axil_query_param("password",  password,         sizeof(password));
	axil_query_param("password2", password_confirm, sizeof(password_confirm));
	axil_query_param("email",     email,            sizeof(email));
	axil_query_param("ret",       redirect_path,    sizeof(redirect_path));
	target = redirect_target(redirect_path);

	size_t ulen = strlen(username);
	if (ulen < 2 || ulen > 32) {
		auth_memzero(password, sizeof(password));
		auth_memzero(password_confirm, sizeof(password_confirm));
		return auth_register_error((int)fd, 400, "Username must be 2-32 characters", target);
	}
	for (char *p = username; *p; p++)
		if (!valid_username_char(*p)) {
			auth_memzero(password, sizeof(password));
			auth_memzero(password_confirm, sizeof(password_confirm));
			return auth_register_error((int)fd, 400, "Invalid username character", target);
		}
	if (strlen(password) < 8) {
		auth_memzero(password, sizeof(password));
		auth_memzero(password_confirm, sizeof(password_confirm));
		return auth_register_error((int)fd, 400, "Password must be at least 8 characters", target);
	}
	if (strcmp(password, password_confirm) != 0) {
		auth_memzero(password, sizeof(password));
		auth_memzero(password_confirm, sizeof(password_confirm));
		return auth_register_error((int)fd, 400, "Passwords do not match", target);
	}
	auth_memzero(password_confirm, sizeof(password_confirm));

	skip_confirm = skip_confirm_required();
	if ((!skip_confirm || email[0]) && !valid_email_addr(email)) {
		auth_memzero(password, sizeof(password));
		return auth_register_error((int)fd, 400, "Valid email address is required", target);
	}
	if (auth_username_taken(username)) {
		auth_memzero(password, sizeof(password));
		return auth_register_error((int)fd, 400, "Username already exists", target);
	}

	derive_request_origin(fd, origin, sizeof(origin));

#ifndef _WIN32
	if (auth_priv_fd >= 0) {
		struct auth_priv_req req;
		struct auth_priv_rep rep;
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.op = AUTH_PRIV_REGISTER;
		req.flags = skip_confirm ? AUTH_PRIV_FLAG_SKIP_CONFIRM : 0U;
		req.ttl = auth_config.session_ttl;
		snprintf(req.username, sizeof(req.username), "%s", username);
		snprintf(req.password, sizeof(req.password), "%s", password);
		snprintf(req.email,    sizeof(req.email),    "%s", email);
		snprintf(req.site_url, sizeof(req.site_url), "%s", origin);
		auth_memzero(password, sizeof(password));
		int rc = auth_priv_call(&req, NULL, 0, &rep);
		auth_memzero(req.password, sizeof(req.password));
		if (rc != 0 || rep.status != 0) {
			return auth_register_error((int)fd,
			    rep.http_status ? rep.http_status : 500,
			    rep.msg[0] ? rep.msg : "Registration failed", target);
		}
		memset(&user, 0, sizeof(user));
		user.uid = rep.uid;
		user.active = (char)(rep.active ? 1 : 0);
		corm_put(users_map, username, &user);
		load_groups();
		if (skip_confirm)
			return login_as_with_ticket(fd, username, target, rep.ticket);
		return auth_register_ok((int)fd, username, target);
	}
#endif

	if (generate_bcrypt_salt(salt, sizeof(salt)) != 0) {
		auth_memzero(password, sizeof(password));
		return auth_register_error((int)fd, 500, "Salt generation failed", target);
	}
	char *hash = crypt(password, salt);
	auth_memzero(password, sizeof(password));
	if (!hash)
		return auth_register_error((int)fd, 500, "Password hashing failed", target);

	snprintf(user_dir,   sizeof(user_dir),   "%s/%s",       auth_config.users_dir, username);
	snprintf(rcode_path, sizeof(rcode_path), "%s/rcode",    user_dir);

	if (!skip_confirm) {
		if (generate_token(rcode, sizeof(rcode)) != 0)
			return auth_register_error((int)fd, 500, "Token generation failed", target);
		if (mkdir(user_dir, 0700) && errno != EEXIST)
			fprintf(stderr, "axil-auth: warning: could not create %s\n", user_dir);
		int rf_fd = open(rcode_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (rf_fd < 0)
			return auth_register_error((int)fd, 500, "Could not create confirmation", target);
		ssize_t rlen = (ssize_t)strlen(rcode);
		if (write(rf_fd, rcode, rlen) != rlen) {
			close(rf_fd);
			remove(rcode_path);
			return auth_register_error((int)fd, 500, "Could not create confirmation", target);
		}
		close(rf_fd);
		/* Deliver confirmation email BEFORE committing account rows so
		 * mail failures never leave an unconfirmable orphan account. */
		if (auth_send_confirm_email(username, email, rcode, origin) != 0) {
			remove(rcode_path);
			rmdir(user_dir);
			return auth_register_error((int)fd, 500, "Could not send confirmation email", target);
		}
	} else {
		if (mkdir(user_dir, 0700) && errno != EEXIST)
			fprintf(stderr, "axil-auth: warning: could not create %s\n", user_dir);
		remove(rcode_path);
	}

	int uid = next_uid();
	strncpy(user.hash, hash, sizeof(user.hash) - 1);
	user.uid    = uid;
	user.active  = skip_confirm ? 1 : 0;

	corm_put(users_map, username, &user);

	if (shadow_append(username, user.hash, uid) != 0)
		fprintf(stderr, "axil-auth: warning: could not write shadow\n");
	if (passwd_append(username, uid) != 0)
		fprintf(stderr, "axil-auth: warning: could not write passwd\n");
	if (group_append(username) != 0)
		fprintf(stderr, "axil-auth: warning: could not update group\n");

#ifdef __OpenBSD__
	run_pwd_mkdb();
#endif

	char home_dir[1024];
	snprintf(home_dir, sizeof(home_dir), "%s/%s", auth_config.home_dir, username);
	if (mkdir(home_dir, 0700) && errno != EEXIST)
		fprintf(stderr, "axil-auth: warning: could not create %s\n", home_dir);

	if (*email) {
		char email_path[1088];
		snprintf(email_path, sizeof(email_path), "%s/email", user_dir);
		int ef_fd = open(email_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (ef_fd >= 0) {
			ssize_t elen = (ssize_t)strlen(email);
			if (write(ef_fd, email, elen) < 0) { /* ignore */ }
			close(ef_fd);
		}
	}

	if (skip_confirm)
		return login_as(fd, username, target);

	return auth_register_ok((int)fd, username, target);
}

static int
handle_confirm(socket_t fd, char *body)
{
	(void)body;
	char query[256] = {0}, username[64] = {0}, code[128] = {0};
	char rcode_path[1024], stored_rcode[128] = {0};
	struct auth_user user, *existing;

	axil_env_get(fd, query, sizeof(query), "QUERY_STRING");
	axil_query_parse(query);
	axil_query_param("u", username, sizeof(username));
	axil_query_param("r", code,     sizeof(code));

	if (!*username || !*code)
		return auth_confirm_error((int)fd, 400, "Missing parameters");

#ifndef _WIN32
	if (auth_priv_fd >= 0) {
		struct auth_priv_req req;
		struct auth_priv_rep rep;
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.op = AUTH_PRIV_CONFIRM;
		snprintf(req.username, sizeof(req.username), "%s", username);
		snprintf(req.code,     sizeof(req.code),     "%s", code);
		int rc = auth_priv_call(&req, NULL, 0, &rep);
		if (rc != 0 || rep.status != 0) {
			return auth_confirm_error((int)fd,
			    rep.http_status ? rep.http_status : 400,
			    rep.msg[0] ? rep.msg : "Invalid confirmation");
		}
		memset(&user, 0, sizeof(user));
		user.uid = rep.uid;
		user.active = 1;
		corm_put(users_map, username, &user);
		return auth_confirm_ok((int)fd, username);
	}
#endif

	existing = (struct auth_user *)corm_get(users_map, username);
	if (!existing || existing->active)
		return auth_confirm_error((int)fd, 400, "Invalid confirmation");

	snprintf(rcode_path, sizeof(rcode_path),
		"%s/%s/rcode", auth_config.users_dir, username);

	FILE *rf = fopen(rcode_path, "r");
	if (!rf)
		return auth_confirm_error((int)fd, 400, "No confirmation pending");
	if (!fgets(stored_rcode, sizeof(stored_rcode), rf)) {
		fclose(rf);
		return auth_confirm_error((int)fd, 400, "Could not read confirmation code");
	}
	fclose(rf);
	strip_trailing_nl(stored_rcode);

	if (!auth_ct_streq(code, stored_rcode))
		return auth_confirm_error((int)fd, 400, "Wrong confirmation code");

	memcpy(&user, existing, sizeof(user));
	user.active = 1;
	corm_put(users_map, username, &user);
	remove(rcode_path);

	if (shadow_update(username, user.hash) != 0)
		fprintf(stderr, "axil-auth: warning: could not update shadow\n");

	return auth_confirm_ok((int)fd, username);
}

/* auth_init — call after writing auth_config fields */

void
auth_init(void)
{
	static int initialized = 0;
	if (initialized)
		return;
	initialized = 1;

	const char *env_cookie = getenv("AXIL_COOKIE_NAME");
	if (env_cookie && *env_cookie) {
		auth_config.cookie_name = env_cookie;
	} else if (axil_config.port != 0 && axil_config.port != 80 && axil_config.port != 443 && axil_config.port != 8080) {
		static char port_cookie[64];
		snprintf(port_cookie, sizeof(port_cookie), "QSESSION_%u", axil_config.port);
		auth_config.cookie_name = port_cookie;
	}

	char route[512];

	users_map = corm_open(NULL, "users", CM_STR,
		corm_reg(sizeof(struct auth_user)),
		auth_config.max_users, 0);
	sessions_map = corm_open(NULL, "sess", CM_STR,
		corm_reg(sizeof(struct session)),
		auth_config.max_sessions, 0);
	groups_map = corm_open(NULL, "grps", CM_STR,
		corm_reg(sizeof(struct grp_rec)),
		0x7FF, 0);
	pending_tickets_map = corm_open(NULL, "ptkt", CM_STR,
		corm_reg(sizeof(struct pending_ticket)),
		auth_config.max_sessions, 0);

#ifndef _WIN32
	/* When starting as root with -u USER, defer disk/shadow loading until
	 * on_axil_post_chroot() forks the jailed credential worker so _www never
	 * opens etc/shadow or holds password hashes in memory. */
	if (geteuid() == 0 && axil_config.user && axil_config.user[0]) {
		auth_privsep_deferred = 1;
	} else {
		auth_load_disk_state();
	}
#else
	auth_load_disk_state();
#endif

	snprintf(route, sizeof(route), "POST:%s/login",     auth_config.route_prefix);
	axil_register_handler(route, handle_login);
	snprintf(route, sizeof(route), "POST:%s/register",  auth_config.route_prefix);
	axil_register_handler(route, handle_register);
	snprintf(route, sizeof(route), "GET:%s/api/session", auth_config.route_prefix);
	axil_register_handler(route, handle_session);
	snprintf(route, sizeof(route), "%s/logout",         auth_config.route_prefix);
	axil_register_handler(route, handle_logout);
	snprintf(route, sizeof(route), "%s/confirm",        auth_config.route_prefix);
	axil_register_handler(route, handle_confirm);
}

/* xy_install — sets nothing; site configures then calls auth_init() */

XY_IMPL(int, auth_get_uid, const char *, username)
{
	struct auth_user *u = (struct auth_user *)corm_get(users_map, username);
	return u ? u->uid : -1;
}

XY_IMPL(int, auth_get_username, int, uid, char *, out, size_t, len)
{
	if (!out || len == 0 || uid < 0)
		return -1;
	out[0] = '\0';
	if (users_map) {
		uint32_t cur = corm_iter(users_map, NULL, 0);
		const void *k, *v;
		while (corm_next(&k, &v, cur)) {
			const struct auth_user *u = v;
			if (u && u->uid == uid) {
				strncpy(out, (const char *)k, len - 1);
				out[len - 1] = '\0';
				corm_fin(cur);
				return 0;
			}
		}
		corm_fin(cur);
	}

#ifndef _WIN32
	struct passwd *pw = getpwuid((uid_t)uid);
	if (pw && pw->pw_name) {
		strncpy(out, pw->pw_name, len - 1);
		out[len - 1] = '\0';
		return 0;
	}
#endif

	return -1;
}

/* Whether the first colon-separated field of a passwd line matches `username`. */
static int
passwd_line_matches(const char *line, const char *username)
{
	size_t len = strlen(username);
	const char *c = strchr(line, ':');

	if (!c || (size_t)(c - line) != len)
		return 0;
	return strncmp(line, username, len) == 0;
}

/* True when username has a row in the passwd file this module owns. */
static int
passwd_file_contains(const char *username)
{
	char path[512];
	passwd_path(path, sizeof(path));
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;

	char line[512];
	int found = 0;
	while (!found && fgets(line, sizeof(line), f)) {
		strip_trailing_nl(line);
		if (passwd_line_matches(line, username))
			found = 1;
	}
	fclose(f);
	return found;
}

XY_IMPL(int, auth_username_taken, const char *, username)
{
	if (!username || !*username)
		return 0;

	/* Registered here. */
	if (users_map && corm_get(users_map, username))
		return 1;

	/* In the passwd file we own. load_passwd() deliberately does not seed the
	 * user map from passwd, so this is the check that covers a passwd-only
	 * account -- the one getpwnam() would later resolve for a squatted
	 * session name. */
	if (passwd_file_contains(username))
		return 1;

#ifndef _WIN32
	/* Resolvable by the C library. Under the production chroot this is the
	 * same file; outside one it is the host database, and a host account name
	 * must not be registrable either. */
	if (getpwnam(username))
		return 1;
#endif

	return 0;
}

XY_IMPL(int, auth_create_group, const char *, grp_name)
{
	if (!grp_name || !*grp_name)
		return -1;
#ifndef _WIN32
	if (auth_priv_fd >= 0 && group_is_privileged(grp_name))
		return -1;
#endif
	if (groups_map) {
		struct grp_rec *existing = (struct grp_rec *)corm_get(groups_map, grp_name);
		if (existing)
			return existing->gid;
	}
	int gid = next_gid();
	struct grp_rec g = { 0 };
	g.gid = gid;
	g.members[0] = '\0';
	if (groups_map)
		corm_put(groups_map, grp_name, &g);
	if (sync_group_file() != 0) {
		if (groups_map)
			corm_del(groups_map, grp_name);
		return -1;
	}
	return gid;
}

XY_IMPL(int, auth_get_gid, const char *, grp_name)
{
	if (!grp_name || !*grp_name)
		return -1;
	if (groups_map) {
		struct grp_rec *g = (struct grp_rec *)corm_get(groups_map, grp_name);
		if (g)
			return g->gid;
	}
#ifndef _WIN32
	struct group *gr = getgrnam(grp_name);
	if (gr)
		return (int)gr->gr_gid;
#endif
	return -1;
}

XY_IMPL(int, auth_get_grpname, int, gid, char *, out, size_t, len)
{
	if (!out || len == 0 || gid < 0)
		return -1;
	out[0] = '\0';
	if (groups_map) {
		uint32_t cur = corm_iter(groups_map, NULL, 0);
		const void *k, *v;
		while (corm_next(&k, &v, cur)) {
			const struct grp_rec *g = v;
			if (g && g->gid == gid) {
				strncpy(out, (const char *)k, len - 1);
				out[len - 1] = '\0';
				corm_fin(cur);
				return 0;
			}
		}
		corm_fin(cur);
	}
#ifndef _WIN32
	struct group *gr = getgrgid((gid_t)gid);
	if (gr && gr->gr_name) {
		strncpy(out, gr->gr_name, len - 1);
		out[len - 1] = '\0';
		return 0;
	}
#endif
	return -1;
}

static int
is_member_in_list(const char *members, const char *username)
{
	if (!members || !*members || !username || !*username)
		return 0;
	size_t ulen = strlen(username);
	const char *p = members;
	while (*p) {
		while (*p == ' ' || *p == ',')
			p++;
		if (!*p)
			break;
		const char *end = p;
		while (*end && *end != ',')
			end++;
		size_t token_len = (size_t)(end - p);
		if (token_len == ulen && strncmp(p, username, ulen) == 0)
			return 1;
		p = end;
	}
	return 0;
}

XY_IMPL(int, auth_user_in_group, const char *, username, const char *, grp_name)
{
	if (!username || !*username || !grp_name || !*grp_name)
		return 0;
	if (groups_map) {
		struct grp_rec *g = (struct grp_rec *)corm_get(groups_map, grp_name);
		if (g)
			return is_member_in_list(g->members, username);
	}
#ifndef _WIN32
	struct group *gr = getgrnam(grp_name);
	if (gr && gr->gr_mem) {
		for (char **m = gr->gr_mem; *m; m++) {
			if (strcmp(*m, username) == 0)
				return 1;
		}
	}
#endif
	return 0;
}

XY_IMPL(int, auth_group_add_member, const char *, grp_name, const char *, username)
{
	if (!grp_name || !*grp_name || !username || !*username)
		return -1;
	if (!groups_map)
		return -1;
#ifndef _WIN32
	if (auth_priv_fd >= 0 && group_is_privileged(grp_name))
		return -1;
#endif
	struct grp_rec *g = (struct grp_rec *)corm_get(groups_map, grp_name);
	struct grp_rec local_g, prev_g;
	if (!g) {
		int gid = auth_create_group(grp_name);
		if (gid < 0)
			return -1;
		g = (struct grp_rec *)corm_get(groups_map, grp_name);
		if (!g)
			return -1;
	}
#ifndef _WIN32
	if (auth_priv_fd >= 0 && !group_is_managed(grp_name, g->gid))
		return -1;
#endif
	if (is_member_in_list(g->members, username))
		return 0;

	memcpy(&prev_g, g, sizeof(prev_g));
	memcpy(&local_g, g, sizeof(local_g));
	size_t cur_len = strlen(local_g.members);
	if (cur_len == 0) {
		snprintf(local_g.members, sizeof(local_g.members), "%s", username);
	} else {
		snprintf(local_g.members + cur_len, sizeof(local_g.members) - cur_len, ",%s", username);
	}
	corm_put(groups_map, grp_name, &local_g);
	if (sync_group_file() != 0) {
		corm_put(groups_map, grp_name, &prev_g);
		return -1;
	}
	return 0;
}

XY_IMPL(int, auth_group_del_member, const char *, grp_name, const char *, username)
{
	if (!grp_name || !*grp_name || !username || !*username || !groups_map)
		return -1;
#ifndef _WIN32
	if (auth_priv_fd >= 0 && group_is_privileged(grp_name))
		return -1;
#endif
	struct grp_rec *g = (struct grp_rec *)corm_get(groups_map, grp_name);
	if (!g)
		return -1;
#ifndef _WIN32
	if (auth_priv_fd >= 0 && !group_is_managed(grp_name, g->gid))
		return -1;
#endif
	if (!is_member_in_list(g->members, username))
		return 0;

	struct grp_rec local_g, prev_g;
	memcpy(&prev_g, g, sizeof(prev_g));
	memcpy(&local_g, g, sizeof(local_g));
	char new_members[sizeof(local_g.members)] = { 0 };
	size_t ulen = strlen(username);
	const char *p = local_g.members;
	int first = 1;

	while (*p) {
		while (*p == ' ' || *p == ',')
			p++;
		if (!*p)
			break;
		const char *end = p;
		while (*end && *end != ',')
			end++;
		size_t token_len = (size_t)(end - p);
		if (token_len != ulen || strncmp(p, username, ulen) != 0) {
			if (!first)
				strncat(new_members, ",", sizeof(new_members) - strlen(new_members) - 1);
			strncat(new_members, p, token_len < sizeof(new_members) - strlen(new_members) - 1 ? token_len : sizeof(new_members) - strlen(new_members) - 1);
			first = 0;
		}
		p = end;
	}
	strncpy(local_g.members, new_members, sizeof(local_g.members) - 1);
	local_g.members[sizeof(local_g.members) - 1] = '\0';
	corm_put(groups_map, grp_name, &local_g);
	if (sync_group_file() != 0) {
		corm_put(groups_map, grp_name, &prev_g);
		return -1;
	}
	return 0;
}

XY_IMPL(int, auth_group_get_members, const char *, grp_name, char *, out, size_t, len)
{
	if (!grp_name || !*grp_name || !out || len == 0)
		return -1;
	out[0] = '\0';
	if (groups_map) {
		struct grp_rec *g = (struct grp_rec *)corm_get(groups_map, grp_name);
		if (g) {
			strncpy(out, g->members, len - 1);
			out[len - 1] = '\0';
			return 0;
		}
	}
	return -1;
}

XY_IMPL(int, auth_www_gid, void)
{
	return auth_config.www_gid;
}

/* ------------------------------------------------------------------ */
/* Jailed privsep credential worker (POSIX)                            */
/* ------------------------------------------------------------------ */

#ifndef _WIN32

static int
auth_read_full(int fd, void *buf, size_t n)
{
	unsigned char *p = (unsigned char *)buf;
	size_t got = 0;
	while (got < n) {
		ssize_t r = read(fd, p + got, n - got);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		got += (size_t)r;
	}
	return 0;
}

static int
auth_write_full(int fd, const void *buf, size_t n)
{
	const unsigned char *p = (const unsigned char *)buf;
	size_t sent = 0;
	while (sent < n) {
#ifdef MSG_NOSIGNAL
		ssize_t w = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
#else
		ssize_t w = write(fd, p + sent, n - sent);
#endif
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		sent += (size_t)w;
	}
	return 0;
}

static int
auth_priv_call(const struct auth_priv_req *req,
               const void *body, size_t body_len,
               struct auth_priv_rep *rep)
{
	if (auth_priv_fd < 0 || !req || !rep)
		return -1;
	if (body_len > AUTH_PRIV_MAX_BODY || (body_len > 0 && !body))
		return -1;
	if (auth_write_full(auth_priv_fd, req, sizeof(*req)) != 0)
		return -1;
	if (body_len > 0 && auth_write_full(auth_priv_fd, body, body_len) != 0)
		return -1;
	if (auth_read_full(auth_priv_fd, rep, sizeof(*rep)) != 0)
		return -1;
	return 0;
}

static void
auth_priv_handle_verify(const unsigned char key[32],
                        const struct auth_priv_req *req,
                        struct auth_priv_rep *rep)
{
	rep->status = -1;
	rep->http_status = 401;

	if (!req->username[0] || !req->password[0])
		return;

	const struct auth_user *user = corm_get(users_map, req->username);
	if (!user || !user->active)
		return;

	char *hash = crypt(req->password, user->hash);
	if (!hash || !auth_ct_streq(hash, user->hash))
		return;

	if (auth_ticket_mint(key, req->username, user->uid, req->ttl,
	                     rep->ticket, sizeof(rep->ticket)) != 0) {
		rep->http_status = 500;
		return;
	}

	rep->status = 0;
	rep->http_status = 200;
	rep->uid = user->uid;
	rep->active = 1;
}

static void
auth_priv_handle_register(const unsigned char key[32],
                          const struct auth_priv_req *req,
                          struct auth_priv_rep *rep)
{
	char salt[64], user_dir[1024], rcode_path[1088], rcode[128], home_dir[1024];
	struct auth_user user;
	memset(&user, 0, sizeof(user));

	rep->status = -1;
	rep->http_status = 400;

	size_t ulen = strlen(req->username);
	if (ulen < 2 || ulen > 32) {
		snprintf(rep->msg, sizeof(rep->msg), "Username must be 2-32 characters");
		return;
	}
	for (size_t i = 0; i < ulen; i++) {
		if (!valid_username_char(req->username[i])) {
			snprintf(rep->msg, sizeof(rep->msg), "Invalid username character");
			return;
		}
	}
	if (strlen(req->password) < 8) {
		snprintf(rep->msg, sizeof(rep->msg), "Password must be at least 8 characters");
		return;
	}
	int skip_confirm = (req->flags & AUTH_PRIV_FLAG_SKIP_CONFIRM) != 0;
	if ((!skip_confirm || req->email[0]) && !valid_email_addr(req->email)) {
		snprintf(rep->msg, sizeof(rep->msg), "Valid email address is required");
		return;
	}
	if (auth_username_taken(req->username)) {
		snprintf(rep->msg, sizeof(rep->msg), "Username already exists");
		return;
	}

	if (generate_bcrypt_salt(salt, sizeof(salt)) != 0) {
		rep->http_status = 500;
		snprintf(rep->msg, sizeof(rep->msg), "Salt generation failed");
		return;
	}
	char *hash = crypt(req->password, salt);
	if (!hash) {
		rep->http_status = 500;
		snprintf(rep->msg, sizeof(rep->msg), "Password hashing failed");
		return;
	}

	snprintf(user_dir, sizeof(user_dir), "%s/%s", auth_config.users_dir, req->username);
	snprintf(rcode_path, sizeof(rcode_path), "%s/rcode", user_dir);

	if (!skip_confirm) {
		if (generate_token(rcode, sizeof(rcode)) != 0) {
			rep->http_status = 500;
			snprintf(rep->msg, sizeof(rep->msg), "Token generation failed");
			return;
		}
		if (mkdir(user_dir, 0700) && errno != EEXIST)
			fprintf(stderr, "axil-auth: warning: could not create %s\n", user_dir);
		int rf_fd = open(rcode_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (rf_fd < 0) {
			rep->http_status = 500;
			snprintf(rep->msg, sizeof(rep->msg), "Could not create confirmation");
			return;
		}
		ssize_t rlen = (ssize_t)strlen(rcode);
		if (write(rf_fd, rcode, rlen) != rlen) {
			close(rf_fd);
			remove(rcode_path);
			rep->http_status = 500;
			snprintf(rep->msg, sizeof(rep->msg), "Could not create confirmation");
			return;
		}
		close(rf_fd);
		/* Deliver confirmation email BEFORE committing account rows so
		 * mail failures never leave an unconfirmable orphan account. */
		if (auth_send_confirm_email(req->username, req->email, rcode, req->site_url) != 0) {
			remove(rcode_path);
			rmdir(user_dir);
			rep->http_status = 500;
			snprintf(rep->msg, sizeof(rep->msg), "Could not send confirmation email");
			return;
		}
	} else {
		if (mkdir(user_dir, 0700) && errno != EEXIST)
			fprintf(stderr, "axil-auth: warning: could not create %s\n", user_dir);
		remove(rcode_path);
	}

	int uid = next_uid();
	if (uid < AUTH_UID_MIN)
		uid = AUTH_UID_MIN;

	strncpy(user.hash, hash, sizeof(user.hash) - 1);
	user.uid = uid;
	user.active = skip_confirm ? 1 : 0;

	if (shadow_append(req->username, user.hash, uid) != 0) {
		if (!skip_confirm) {
			remove(rcode_path);
			rmdir(user_dir);
		}
		rep->http_status = 500;
		snprintf(rep->msg, sizeof(rep->msg), "Could not write shadow");
		return;
	}
	if (passwd_append(req->username, uid) != 0) {
		if (!skip_confirm) {
			remove(rcode_path);
			rmdir(user_dir);
		}
		rep->http_status = 500;
		snprintf(rep->msg, sizeof(rep->msg), "Could not write passwd");
		return;
	}

	corm_put(users_map, req->username, &user);

	if (groups_map && !corm_get(groups_map, "www")) {
		struct grp_rec wg;
		memset(&wg, 0, sizeof(wg));
		wg.gid = auth_config.www_gid;
		corm_put(groups_map, "www", &wg);
	}
	if (group_append(req->username) != 0)
		fprintf(stderr, "axil-auth: warning: could not update group\n");

#ifdef __OpenBSD__
	run_pwd_mkdb();
#endif

	snprintf(home_dir, sizeof(home_dir), "%s/%s", auth_config.home_dir, req->username);
	if (mkdir(home_dir, 0700) && errno != EEXIST)
		fprintf(stderr, "axil-auth: warning: could not create %s\n", home_dir);
	if (geteuid() == 0) {
		if (chown(home_dir, (uid_t)uid, (gid_t)auth_config.www_gid) != 0) { /* ignore */ }
	}

	if (req->email[0]) {
		char email_path[1088];
		snprintf(email_path, sizeof(email_path), "%s/email", user_dir);
		int ef_fd = open(email_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (ef_fd >= 0) {
			ssize_t elen = (ssize_t)strlen(req->email);
			if (write(ef_fd, req->email, elen) < 0) { /* ignore */ }
			close(ef_fd);
		}
	}

	if (skip_confirm) {
		if (auth_ticket_mint(key, req->username, uid, req->ttl,
		                     rep->ticket, sizeof(rep->ticket)) != 0) {
			rep->http_status = 500;
			snprintf(rep->msg, sizeof(rep->msg), "Ticket generation failed");
			return;
		}
		rep->status = 0;
		rep->http_status = 200;
		rep->uid = uid;
		rep->active = 1;
		return;
	}

	rep->status = 0;
	rep->http_status = 200;
	rep->uid = uid;
	rep->active = 0;
}

static void
auth_priv_handle_confirm(const struct auth_priv_req *req,
                         struct auth_priv_rep *rep)
{
	char rcode_path[1024], stored_rcode[128] = {0};
	struct auth_user user;

	rep->status = -1;
	rep->http_status = 400;

	size_t ulen = strlen(req->username);
	if (ulen == 0 || ulen > 32 || !req->code[0]) {
		snprintf(rep->msg, sizeof(rep->msg), "Missing parameters");
		return;
	}
	for (size_t i = 0; i < ulen; i++) {
		if (!valid_username_char(req->username[i])) {
			snprintf(rep->msg, sizeof(rep->msg), "Invalid confirmation");
			return;
		}
	}

	struct auth_user *existing = (struct auth_user *)corm_get(users_map, req->username);
	if (!existing || existing->active) {
		snprintf(rep->msg, sizeof(rep->msg), "Invalid confirmation");
		return;
	}

	snprintf(rcode_path, sizeof(rcode_path),
		"%s/%s/rcode", auth_config.users_dir, req->username);
	FILE *rf = fopen(rcode_path, "r");
	if (!rf) {
		snprintf(rep->msg, sizeof(rep->msg), "No confirmation pending");
		return;
	}
	if (!fgets(stored_rcode, sizeof(stored_rcode), rf)) {
		fclose(rf);
		snprintf(rep->msg, sizeof(rep->msg), "Could not read confirmation code");
		return;
	}
	fclose(rf);
	strip_trailing_nl(stored_rcode);

	if (!auth_ct_streq(req->code, stored_rcode)) {
		snprintf(rep->msg, sizeof(rep->msg), "Wrong confirmation code");
		return;
	}

	memcpy(&user, existing, sizeof(user));
	user.active = 1;
	corm_put(users_map, req->username, &user);
	remove(rcode_path);

	if (shadow_update(req->username, user.hash) != 0)
		fprintf(stderr, "axil-auth: warning: could not update shadow\n");
#ifdef __OpenBSD__
	run_pwd_mkdb();
#endif

	rep->status = 0;
	rep->http_status = 200;
	rep->uid = user.uid;
	rep->active = 1;
}

static int
validate_group_line(const char *line)
{
	const char *c1 = strchr(line, ':');
	if (!c1) return -1;
	const char *c2 = strchr(c1 + 1, ':');
	if (!c2) return -1;
	const char *c3 = strchr(c2 + 1, ':');
	if (!c3) return -1;
	if (strchr(c3 + 1, ':') != NULL)
		return -1;

	size_t nlen = (size_t)(c1 - line);
	if (nlen == 0 || nlen >= 64)
		return -1;
	char gname[64];
	memcpy(gname, line, nlen);
	gname[nlen] = '\0';
	for (size_t i = 0; i < nlen; i++) {
		if (!valid_username_char(gname[i]))
			return -1;
	}

	size_t pwlen = (size_t)(c2 - (c1 + 1));
	if (pwlen > 1 || (pwlen == 1 && c1[1] != 'x' && c1[1] != '*'))
		return -1;

	size_t gidlen = (size_t)(c3 - (c2 + 1));
	if (gidlen == 0 || gidlen >= 12)
		return -1;
	char gidbuf[16];
	memcpy(gidbuf, c2 + 1, gidlen);
	gidbuf[gidlen] = '\0';
	for (size_t i = 0; i < gidlen; i++) {
		if (gidbuf[i] < '0' || gidbuf[i] > '9')
			return -1;
	}
	long gid = strtol(gidbuf, NULL, 10);
	if (!group_is_managed(gname, (int)gid))
		return -1;

	for (const char *m = c3 + 1; *m; m++) {
		if (!valid_username_char(*m) && *m != ',')
			return -1;
	}
	return 0;
}

static void
auth_priv_handle_group_sync(const char *body, size_t body_len,
                            struct auth_priv_rep *rep)
{
	rep->status = -1;
	rep->http_status = 403;

	if (memchr(body, '\0', body_len) != NULL) {
		snprintf(rep->msg, sizeof(rep->msg), "Invalid group payload");
		return;
	}

	/* First pass: strictly validate every requested group line. */
	size_t pos = 0;
	while (pos < body_len) {
		size_t end = pos;
		while (end < body_len && body[end] != '\n')
			end++;
		size_t llen = end - pos;
		if (llen > 0) {
			if (llen >= 2048) {
				snprintf(rep->msg, sizeof(rep->msg), "Group line too long");
				return;
			}
			char line[2048];
			memcpy(line, body + pos, llen);
			line[llen] = '\0';
			if (validate_group_line(line) != 0) {
				snprintf(rep->msg, sizeof(rep->msg), "Forbidden group entry");
				return;
			}
		}
		pos = (end < body_len) ? end + 1 : body_len;
	}

	/* Second pass: preserve existing non-managed (system/privileged) lines
	 * verbatim, then append the validated managed lines atomically. */
	char path[512], tmp[520];
	snprintf(path, sizeof(path), "%s/group", auth_config.etc_dir);
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	int out_fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out_fd < 0) {
		rep->http_status = 500;
		return;
	}
	FILE *out = fdopen(out_fd, "w");
	if (!out) {
		close(out_fd);
		unlink(tmp);
		rep->http_status = 500;
		return;
	}

	FILE *in = fopen(path, "r");
	if (in) {
		char line[4096];
		while (fgets(line, sizeof(line), in)) {
			char copy[4096];
			strncpy(copy, line, sizeof(copy) - 1);
			copy[sizeof(copy) - 1] = '\0';
			strip_trailing_nl(copy);

			int managed = 0;
			char *c1 = strchr(copy, ':');
			char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
			char *c3 = c2 ? strchr(c2 + 1, ':') : NULL;
			if (c1 && c2) {
				*c1 = '\0';
				size_t gidlen = c3 ? (size_t)(c3 - (c2 + 1)) : strlen(c2 + 1);
				if (gidlen > 0 && gidlen < 16) {
					char gbuf[16];
					memcpy(gbuf, c2 + 1, gidlen);
					gbuf[gidlen] = '\0';
					int gid = (int)strtol(gbuf, NULL, 10);
					managed = group_is_managed(copy, gid);
				}
			}
			if (!managed)
				fputs(line, out);
		}
		fclose(in);
	}

	if (body_len > 0) {
		if (fwrite(body, 1, body_len, out) != body_len) {
			fclose(out);
			unlink(tmp);
			rep->http_status = 500;
			return;
		}
		if (body[body_len - 1] != '\n')
			fputc('\n', out);
	}

	if (fclose(out) != 0 || rename(tmp, path) != 0) {
		unlink(tmp);
		rep->http_status = 500;
		return;
	}

	load_groups();
	rep->status = 0;
	rep->http_status = 200;
}

static void
auth_priv_worker_loop(int sock_fd, const unsigned char key[32])
{
	for (;;) {
		struct auth_priv_req req;
		struct auth_priv_rep rep;
		char *body = NULL;

		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));

		if (auth_read_full(sock_fd, &req, sizeof(req)) != 0)
			break;

		/* Always force NUL termination on untrusted IPC string fields. */
		req.username[sizeof(req.username) - 1] = '\0';
		req.password[sizeof(req.password) - 1] = '\0';
		req.email[sizeof(req.email) - 1]       = '\0';
		req.code[sizeof(req.code) - 1]         = '\0';
		req.site_url[sizeof(req.site_url) - 1] = '\0';

		if (req.body_len > AUTH_PRIV_MAX_BODY) {
			auth_memzero(&req, sizeof(req));
			break;
		}
		if (req.body_len > 0) {
			body = malloc(req.body_len + 1);
			if (!body) {
				auth_memzero(&req, sizeof(req));
				break;
			}
			if (auth_read_full(sock_fd, body, req.body_len) != 0) {
				free(body);
				auth_memzero(&req, sizeof(req));
				break;
			}
			body[req.body_len] = '\0';
		}

		switch ((enum auth_priv_op)req.op) {
		case AUTH_PRIV_VERIFY:
			auth_priv_handle_verify(key, &req, &rep);
			break;
		case AUTH_PRIV_REGISTER:
			auth_priv_handle_register(key, &req, &rep);
			break;
		case AUTH_PRIV_CONFIRM:
			auth_priv_handle_confirm(&req, &rep);
			break;
		case AUTH_PRIV_GROUP_SYNC:
			auth_priv_handle_group_sync(body ? body : "", req.body_len, &rep);
			break;
		default:
			rep.status = -1;
			rep.http_status = 400;
			break;
		}

		free(body);
		auth_memzero(&req, sizeof(req));

		if (auth_write_full(sock_fd, &rep, sizeof(rep)) != 0)
			break;
	}
}

int
auth_privsep_start_with_key(const unsigned char key[32])
{
	if (!key)
		return -1;
	if (auth_priv_fd >= 0)
		auth_privsep_stop();

	if (!users_map)
		auth_init();

	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return -1;
	fcntl(sv[0], F_SETFD, FD_CLOEXEC);
	fcntl(sv[1], F_SETFD, FD_CLOEXEC);

	pid_t pid = fork();
	if (pid < 0) {
		close(sv[0]);
		close(sv[1]);
		return -1;
	}

	if (pid == 0) {
		unsigned char worker_key[32];
		memcpy(worker_key, key, 32);

		close(sv[0]);
		auth_priv_fd = -1;
		auth_worker_pid = -1;
		axil_fork_child_reset();
		signal(SIGPIPE, SIG_IGN);

		/* Worker loads shadow + passwd + groups inside the jail. */
		clear_users_map_hashes();
		auth_load_disk_state();

		auth_priv_worker_loop(sv[1], worker_key);

		auth_memzero(worker_key, sizeof(worker_key));
		close(sv[1]);
		_exit(0);
	}

	close(sv[1]);
	auth_priv_fd = sv[0];
	auth_worker_pid = pid;
	auth_privsep_deferred = 0;

	/* Parent (_www) scrubs any hashes and loads ONLY public passwd + group. */
	clear_users_map_hashes();
	load_passwd_public();
	load_groups();
	return 0;
}

void
auth_privsep_stop(void)
{
	if (auth_priv_fd >= 0) {
		close(auth_priv_fd);
		auth_priv_fd = -1;
	}
	if (auth_worker_pid > 1) {
		int status = 0;
		while (waitpid(auth_worker_pid, &status, 0) < 0 && errno == EINTR)
			;
		auth_worker_pid = -1;
	}
}

int
auth_ticket_verify(const unsigned char key[32], const char *username,
                   const char *ticket, int *uid_out)
{
	return auth_ticket_verify_internal(key, username, ticket, uid_out);
}

int
auth_privsep_register(const char *username, const char *password,
                      const char *email, int skip_confirm,
                      int *uid_out, char *ticket_out, size_t ticket_len)
{
	if (ticket_out && ticket_len > 0)
		ticket_out[0] = '\0';
	if (auth_priv_fd < 0 || !username || !password)
		return -1;

	struct auth_priv_req req;
	struct auth_priv_rep rep;
	memset(&req, 0, sizeof(req));
	memset(&rep, 0, sizeof(rep));
	req.op = AUTH_PRIV_REGISTER;
	req.flags = skip_confirm ? AUTH_PRIV_FLAG_SKIP_CONFIRM : 0U;
	req.ttl = auth_config.session_ttl;
	snprintf(req.username, sizeof(req.username), "%s", username);
	snprintf(req.password, sizeof(req.password), "%s", password);
	if (email)
		snprintf(req.email, sizeof(req.email), "%s", email);

	int rc = auth_priv_call(&req, NULL, 0, &rep);
	auth_memzero(req.password, sizeof(req.password));
	if (rc != 0 || rep.status != 0)
		return -1;

	struct auth_user user;
	memset(&user, 0, sizeof(user));
	user.uid = rep.uid;
	user.active = (char)(rep.active ? 1 : 0);
	corm_put(users_map, username, &user);
	load_groups();

	if (uid_out)
		*uid_out = rep.uid;
	if (ticket_out && ticket_len > 0 && rep.ticket[0]) {
		strncpy(ticket_out, rep.ticket, ticket_len - 1);
		ticket_out[ticket_len - 1] = '\0';
	}
	return 0;
}

int
auth_privsep_confirm(const char *username, const char *code)
{
	if (auth_priv_fd < 0 || !username || !code)
		return -1;

	struct auth_priv_req req;
	struct auth_priv_rep rep;
	memset(&req, 0, sizeof(req));
	memset(&rep, 0, sizeof(rep));
	req.op = AUTH_PRIV_CONFIRM;
	snprintf(req.username, sizeof(req.username), "%s", username);
	snprintf(req.code, sizeof(req.code), "%s", code);

	int rc = auth_priv_call(&req, NULL, 0, &rep);
	if (rc != 0 || rep.status != 0)
		return -1;

	struct auth_user user;
	memset(&user, 0, sizeof(user));
	user.uid = rep.uid;
	user.active = 1;
	corm_put(users_map, username, &user);
	return 0;
}

XY_IMPL(int, on_axil_post_chroot, void)
{
	unsigned char key[32];
	if (axil_privsep_key(key) == 0) {
		int rc = auth_privsep_start_with_key(key);
		auth_memzero(key, sizeof(key));
		if (rc != 0) {
			fprintf(stderr, "axil-auth: FATAL: failed to start privsep credential worker\n");
			return -1;
		}
		return 0;
	}
	if (auth_privsep_deferred) {
		auth_privsep_deferred = 0;
		auth_load_disk_state();
	}
	return 0;
}

XY_IMPL(int, on_axil_exit, int, i)
{
	(void)i;
	auth_privsep_stop();
	return 0;
}

#endif /* !_WIN32 */

void
xy_install(void)
{
	const char *e;
	if ((e = getenv("AXIL_AUTH_ETC")) && *e)
		auth_config.etc_dir = e;
	if ((e = getenv("AXIL_AUTH_USERS")) && *e)
		auth_config.users_dir = e;
	if ((e = getenv("AXIL_AUTH_HOME")) && *e)
		auth_config.home_dir = e;
	if ((e = getenv("AXIL_AUTH_ROUTE")) && *e)
		auth_config.route_prefix = e;
	if ((e = getenv("AXIL_AUTH_GID")) && *e)
		auth_config.www_gid = atoi(e);
	if ((e = getenv("AUTH_SENDMAIL")) && *e)
		auth_config.sendmail_bin = e;
	if ((e = getenv("AUTH_MAIL_FROM")) && *e)
		auth_config.mail_from = e;
	if ((e = getenv("AUTH_SITE_URL")) && *e)
		auth_config.site_url = e;
	auth_init();
}
