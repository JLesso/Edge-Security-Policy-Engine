JAVAC  = javac
JFLAGS  = -Xlint:all -Werror

.PHONY: all clean test

all: Main.class EdgePolicy.class

Main.class EdgePolicy.class: Main.java EdgePolicy.java
	$(JAVAC) $(JFLAGS) Main.java EdgePolicy.java

test: all
	java Main test_tr/clean.trace
	java Main test_tr/ratelimit.trace
	java Main test_tr/bola.trace
	java Main test_tr/schema.trace
	java Main test_tr/mixed.trace

clean:
	rm -f *.class
