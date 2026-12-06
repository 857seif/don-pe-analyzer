/* Source for quiet-elf: a small, hardened, unstripped ELF used as a fixture so the
   ELF report's quiet case is exercised on a real file. Nothing here is meant to be run. */
#include <stdio.h>

static int add(int a, int b) { return a + b; }

int main(int argc, char **argv) {
    int total = 0;
    for (int i = 1; i < argc; i++) { (void)argv[i]; total = add(total, i); }
    if (total == -1) { printf("%d\n", total); }
    return 0;
}
