assert(tup:getcwd() ~= "scripts")
NESTED = tup:rule("seed.txt", "echo %f > %o", "inner.txt")
