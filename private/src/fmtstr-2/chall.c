#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    setvbuf(stdout, NULL, _IONBF, 0);

    FILE *file_ptr;
    char flag[50];
    char name[64];

    file_ptr = fopen("flag.txt", "r");

    if (NULL == file_ptr) {
        printf("File can't be opened \n");
        exit(0);
    }

    // Read Flag
    fgets(flag, 50, file_ptr);

    printf("Input your name: ");
    read(0, name, 64);
    printf("Hello ");
    printf(name);
    return 0;
}

// gcc -o chall chall.c

