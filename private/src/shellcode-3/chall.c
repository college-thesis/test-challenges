#include <stdio.h>
#include <stdlib.h>

int main(int argc, char const *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char name[10] = "AAAAAAAAB";
    int select;

    // Free Stuff
    printf("Free for you: %p\n", (void*) &select);

    printf("Where: ");
    if (scanf("%d", &select) != 1) exit(1);

    // Error, BOF
    while(select >= 0){
        printf("Here is your input %d\n", name[select]);
        printf("Where: ");
        if (scanf("%d", &select) != 1) exit(1);
    }
    
    getchar();
    printf("Change data: ");
    gets(name);
    puts(name);
    return 0;
}

// gcc -fstack-protector -z execstack -no-pie -o chall chall.c