

#ifndef schema_h
#define schema_h

PRBool schema_supports_domain(const char *domain);
void schema_get(const char *domain, const char *map,
		char **base, int *scope, char **key, char **format);

#endif
