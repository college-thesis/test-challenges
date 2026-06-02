# 64-bit rebuild of CSAW-2019 got_milk (upstream Makefile hardcoded -m32).
# Writable GOT (-z norelro) and $ORIGIN rpath so ./libmylib.so loads from the slot dir.
CC    = gcc
FLAGS = -fno-stack-protector -no-pie -g
all:
	$(CC) $(FLAGS) -c lib/mylib.c -o lib/mylib.o
	$(CC) $(FLAGS) -shared lib/mylib.o -o libmylib.so
	$(CC) $(FLAGS) -Wl,-z,norelro -Wl,-rpath,'$$ORIGIN' -Ilib -L. chall.c -o chall -lmylib
