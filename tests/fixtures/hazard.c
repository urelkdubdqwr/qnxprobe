#include <stdio.h>
#include <stdlib.h>

int samples;            /* shared with isr_handler(), no volatile -> error */
static int local_only;  /* only used in main -> no finding */

void isr_handler(void)
{
    char *buf = malloc(64);         /* heap inside an ISR -> error */
    samples++;                      /* non-volatile ISR global -> error */
    printf("tick\n");               /* stdio inside an ISR -> error */
    free(buf);
}

int main(void)
{
    int ch;
    samples = 1;
    local_only = 2;
    printf("start\n");              /* stdio in non-ISR code -> warning */
    while (1) {                     /* unbounded, no break/return -> warning */
        ch = InterruptAttach(0, 0, 0, 0, 0);   /* QNX API, no <sys/neutrino.h> -> warning */
    }
    return ch;
}
