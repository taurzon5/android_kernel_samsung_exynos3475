/* memctx <pid> <start-hex> <end-hex>: count SELinux contexts ("u:r:...:s0") in a range of
 * another process's memory (used to see binder security contexts in a context manager's buffer) */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char path[64], *buf;
	unsigned long long start, end, len;
	int fd, found = 0;
	size_t i;
	ssize_t r;

	if (argc != 4)
		return 2;
	snprintf(path, sizeof(path), "/proc/%s/mem", argv[1]);
	start = strtoull(argv[2], NULL, 16);
	end = strtoull(argv[3], NULL, 16);
	len = end - start;
	buf = malloc(len);
	fd = open(path, O_RDONLY);
	if (fd < 0 || !buf)
		return perror(path), 1;
	r = pread64(fd, buf, len, start);
	printf("read %zd of %llu bytes\n", r, len);
	for (i = 0; r > 0 && i + 8 < (size_t)r; i++) {
		if (!memcmp(buf + i, "u:r:", 4)) {
			size_t n = strnlen(buf + i, 96);

			if (found < 8)
				printf("ctx @+0x%zx: %.*s\n", i, (int)n, buf + i);
			found++;
			i += n;
		}
	}
	printf("contexts found: %d\n", found);
	return 0;
}
