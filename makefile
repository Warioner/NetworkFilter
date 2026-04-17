FLAGS = 

all:
	gcc $(FLAGS) main.c -o a.out

run: all
	./a.out