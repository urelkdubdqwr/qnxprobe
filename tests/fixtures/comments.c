/* comment noise: malloc(0) printf("x") for (;;) should all be ignored */
#include <sys/neutrino.h>

static const char *msg = "call free( and printf( inside a string";

void quiet(void)
{
    /* while (1) { no break; } */
    const char *s = "for (;;) { }";
    (void)s;
    (void)msg;
}
