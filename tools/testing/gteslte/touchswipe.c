/*
 * touchswipe: one finger swipe written to the touchscreen's evdev node (multitouch protocol B with BTN_TOUCH),
 * so Android's InputReader handles it like a real touch, without the JVM start-up of `input swipe`.
 * (Injected evdev events skip the kernel input booster, which only hooks input_event() from drivers.)
 * usage: touchswipe x0 y0 x1 y1 duration_ms [device]   (screen pixels 800x1280; panel axes are 4x)
 */
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int fd;

static void ev(int type, int code, int value)
{
    struct input_event e;

    memset(&e, 0, sizeof(e));
    e.type = type;
    e.code = code;
    e.value = value;
    if (write(fd, &e, sizeof(e)) != sizeof(e)) {
        perror("write");
        exit(1);
    }
}

static void add_ns(struct timespec *t, long ns)
{
    t->tv_nsec += ns;
    while (t->tv_nsec >= 1000000000L) {
        t->tv_nsec -= 1000000000L;
        t->tv_sec++;
    }
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s x0 y0 x1 y1 duration_ms [device]\n", argv[0]);
        return 2;
    }
    int x0 = atoi(argv[1]) * 4, y0 = atoi(argv[2]) * 4, x1 = atoi(argv[3]) * 4, y1 = atoi(argv[4]) * 4;
    int dur = atoi(argv[5]);
    const char *dev = argc > 6 ? argv[6] : "/dev/input/event1";
    int steps = dur / 8 > 1 ? dur / 8 : 1;          /* 125 Hz reports, like a touch panel */
    struct timespec t;

    fd = open(dev, O_WRONLY);
    if (fd < 0) {
        perror(dev);
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t);
    ev(EV_ABS, ABS_MT_SLOT, 0);
    ev(EV_ABS, ABS_MT_TRACKING_ID, (int)(t.tv_nsec & 0xffff));
    ev(EV_ABS, ABS_MT_POSITION_X, x0);
    ev(EV_ABS, ABS_MT_POSITION_Y, y0);
    ev(EV_ABS, ABS_MT_TOUCH_MAJOR, 6);
    ev(EV_ABS, ABS_MT_WIDTH_MAJOR, 6);
    ev(EV_KEY, BTN_TOUCH, 1);
    ev(EV_SYN, SYN_REPORT, 0);
    for (int i = 1; i <= steps; i++) {
        add_ns(&t, (long)dur * 1000000L / steps);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
        ev(EV_ABS, ABS_MT_POSITION_X, x0 + (x1 - x0) * i / steps);
        ev(EV_ABS, ABS_MT_POSITION_Y, y0 + (y1 - y0) * i / steps);
        ev(EV_SYN, SYN_REPORT, 0);
    }
    ev(EV_ABS, ABS_MT_TRACKING_ID, -1);
    ev(EV_KEY, BTN_TOUCH, 0);
    ev(EV_SYN, SYN_REPORT, 0);
    close(fd);
    return 0;
}
