CC = gcc
CFLAGS = -std=c89 -O2 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter -Wno-unused-variable

all: imp.exe

imp.exe: imp.c
	$(CC) $(CFLAGS) -o imp.exe imp.c

clean:
	-cmd /c "del /Q imp.exe imp.o 2>NUL"
