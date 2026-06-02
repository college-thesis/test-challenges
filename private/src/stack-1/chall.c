#include <stdio.h>
#include <stdlib.h>

int main(int argc, char const *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int secret = 0xdeadbeef;
    char name[10];

    printf("Guess my secret! ");
    read(0, name, 0x100);

    if (secret != 0xdeadbeef) {
        system("echo \"Wow! Here's a secret: \"; cat flag.txt");
    } else {
        puts("I guess you're not cool enough to see my secret");
    }
}


// gcc -o chall -fno-stack-protector -no-pie chall.c