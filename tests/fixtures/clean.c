#include <sys/neutrino.h>
#include <stdint.h>

static volatile int ticks;

void *rt_thread(void *arg)
{
    int i = 0;
    while (i < 10) {        /* bounded: no finding */
        i++;
    }
    for (;;) {              /* unbounded but has return */
        if (ticks > 5) {
            return arg;
        }
    }
}

int main(void)
{
    return 0;
}
