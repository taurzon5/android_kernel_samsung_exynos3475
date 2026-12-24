// asuid UID CMD [ARGS...]: run CMD as app UID (gid UID, groups like a zygote app: inet, everybody,
// cache and shared gids) so FUSE requests carry the app's uid. Test helper; this build has no su.
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s UID CMD [ARGS...]\n", argv[0]); return 2; }
    uid_t u = atoi(argv[1]); unsigned a = u % 100000;
    gid_t g[] = { 3003, 9997, 20000 + (a - 10000), 50000 + (a - 10000) };
    if (setgroups(4, g) || setgid(u) || setuid(u)) { perror("set ids"); return 2; }
    execvp(argv[2], argv + 2); perror("exec"); return 127;
}
