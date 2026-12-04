#define _GNU_SOURCE
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include "detector.h"

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    double h = 0.0;
    for (int b = 0; b < 256; b++) {
        if (count[b] > 0) {
            double p = (double)count[b] / len;
            h -= p * log2(p);
        }
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t max = 1024 * 1024, len = 0;
    uint8_t *buf = malloc(max);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    ssize_t n = 0;
    while (len < max && (n = read(fd, buf + len, max - len)) > 0)
        len += n;
    close(fd);

    int result = -1;
    if (n >= 0)
        result = len > 0 && shannon_entropy(buf, len) >= threshold;
    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *e;
    while (count < max && (e = readdir(d)) != NULL) {
        size_t size = strlen(dir) + strlen(e->d_name) + 2;
        char *path = malloc(size);
        if (path == NULL)
            break;
        snprintf(path, size, "%s/%s", dir, e->d_name);

        if (looks_encrypted(path, threshold) == 1)
            flagged[count++] = path;
        else
            free(path);
    }
    closedir(d);
    return count;
}