/* wordstat: the "legacy" program for the fva diff example (issue #2).
 * Reads text on stdin and prints line, word and character counts, the
 * mean word length and a run banner with a timestamp and process id
 * (the two values the declared normalisers mask).
 * Words are separated by any isspace() character. */
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    long lines = 0, words = 0, chars = 0, letters = 0;
    int in_word = 0, c;
    int quiet = argc > 1 && strcmp(argv[1], "-q") == 0;
    if (argc > 1 && !quiet) {
        fprintf(stderr, "wordstat: unknown option %s\n", argv[1]);
        return 2;
    }
    if (!quiet) {
        printf("wordstat run at %ld pid %d\n", (long)time(NULL), (int)getpid());
    }
    while ((c = getchar()) != EOF) {
        chars++;
        if (c == '\n') lines++;
        if (isspace(c)) {
            in_word = 0;
        } else {
            letters++;
            if (!in_word) {
                words++;
                in_word = 1;
            }
        }
    }
    printf("lines %ld\nwords %ld\nchars %ld\n", lines, words, chars);
    printf("mean %.6f\n", words ? (double)letters / (double)words : 0.0);
    return 0;
}
