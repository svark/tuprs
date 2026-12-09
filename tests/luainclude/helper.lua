assert(LAZY == TAG .. "-lazy")
assert(FILES[1] == "first" and FILES[2] == "second")
local generated = tup:glob("before.txt")
assert(#generated == 1)
assert(generated[1] == "before.txt")
local first = tup:rule("{before}", "!copy", {TAG .. "-lua.txt", "^" .. TAG .. "-optional[.]exp$", verify_output_presence = true})
assert(first[1] == TAG .. "-lua.txt")
CHAIN = first
OUTPUT_PATTERN = "%B-next.txt"
local second = tup:foreach_rule("$(CHAIN)", "echo $(TAG) %f > %o", {"$(OUTPUT_PATTERN)", extra_outputs = "<lua>", verify_output_presence = true})
assert(second[1] == TAG .. "-lua-next.txt")
RESULT = second
FROM_LUA = "returned"
FILES[2] = "changed"
CALLBACKS = {function() end}
