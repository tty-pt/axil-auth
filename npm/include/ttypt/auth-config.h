#ifndef AXIL_AUTH_CONFIG_H
#define AXIL_AUTH_CONFIG_H

/**
 * @file auth-config.h
 * @brief Direct configuration and standalone prototypes for axil-auth.
 *
 * Used by libaxil-auth internally and standalone unit tests.
 * Never included by site modules or XY bus callers.
 */

#include <stddef.h>

struct auth_config {
	const char *cookie_name;
	const char *cookie_attrs;
	const char *etc_dir;
	const char *users_dir;
	const char *home_dir;
	const char *route_prefix;
	int         www_gid;
	unsigned    max_sessions;
	unsigned    max_users;
	unsigned    session_ttl;
	const char *sendmail_bin;
	const char *mail_from;
	const char *site_url;
};

extern struct auth_config auth_config;

void auth_init(void);
int auth_username_taken(const char *username);

#ifndef _WIN32
int auth_privsep_start_with_key(const unsigned char key[32]);
void auth_privsep_stop(void);
int auth_ticket_verify(const unsigned char key[32], const char *username,
                       const char *ticket, int *uid_out);
int auth_privsep_register(const char *username, const char *password,
                          const char *email, int skip_confirm,
                          int *uid_out, char *ticket_out, size_t ticket_len);
int auth_privsep_confirm(const char *username, const char *code);
#endif

#endif /* AXIL_AUTH_CONFIG_H */
