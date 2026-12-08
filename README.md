# tuprs

![Build Status](https://github.com/svark/tuprs/actions/workflows/rust.yml/badge.svg)
---
[Tup](https://gittup.org/tup) is a build system that works with files and has a light syntax describing rules, its
inputs and outputs. It provides strong build guarantees in each run, executing only the rules affected by changes in
file system. Furthermore, it can dynamically track rule dependencies as they are being run avoiding any manual tracking
of inputs to rule commands. This library parses a tup file into resolved rules, its inputs and outputs.
Rules can be specificed in Tupfile syntax or in lua as described in the tup manual.

First version works with directly with a Tupfile or the Tupfile.lua.

```rust
use tupparser::TupParser;
let p = TupParser::new();
let tupf = p.parse("Tupfile") ?;
```

or a lua file

```rust
let tupf = p.parse("Tupfile.lua")?;
```

## Including Lua from a Tupfile

An ordinary Tupfile can include a Lua helper:

```make
SOURCES := hello.c world.c
include build.lua
: $(OBJECTS) |> cc %f -o %o |> hello
```

```lua
-- build.lua
OBJECTS = tup:foreach_rule(SOURCES, "cc -c %f -o %o", {"%B.o"})
```

The helper receives the variables defined before the include as Lua globals.
Empty or single-word values are strings; multi-word values are sequence tables.
Lazy variables are evaluated for this view without changing their lazy assignment
in the caller. Unchanged variables retain their original assignment semantics.
Configuration remains available through `tup:getconfig("NAME")`.

Global strings, numbers, and sequence tables of strings/numbers assigned by Lua
are written back as Tup variables before Lua rule calls and when the include
returns. Lua `local` variables, functions, keyed tables, and runtime globals are
not exported. `TUP_CWD` and `TUP_ROOT` are managed by the parser.

Rules retain source order across the include. Lua can use earlier outputs,
bins, and rule macros (for example, `tup:rule(inputs, "!copy", outputs)`), and its
generated outputs remain available to following Tup rules. Rule inputs, outputs,
and returned filenames are relative to the enclosing Tupfile's directory;
include filenames are relative to the file containing the include.

Nested `tup:include("helper.lua")` calls share the Lua environment and restore the
caller's include context on exit. `include_rules` also accepts `Tuprules.lua`.
Explicit Lua includes do not automatically reload parent rule files.

Lua execution stays local to the resolver worker, so the
`parse_tupfile` / `process_raw_statements` channel pipeline supports Lua includes
without transferring Lua state between threads.

`parse` and `process_raw_statements` return a `ParsedTupfile`, containing `rules`,
`outputs`, and parse-time dependency metadata. Use `get_tupfiles_read()` on this
result to register include dependencies, including Tupfiles that emit no rules.
The metadata is moved from the parsing state rather than accumulated again in
`ResolvedRules`.

If you are inside a directory that is already initialized with tup init, the following will locate the root folder that
contains Tupfile.ini and load config vars from tup.config automatically.

```rust
let curdir = std::env::current_dir().unwrap();
let p = TupParser::try_new_from(curdir).expect("Root not found");
let resolved_rules = p.parse(tupfile);
```

The second version scans the directory tree and runs the parser over all Tupfiles it finds.
This version assumes that group references will be completely resolved and errors out if there are no group providers
for a group reference. See [Tup manual](https://gittup.org/tup/manual.html)

```rust
use tupparser::parse_dir;
let tupf = parse_dir("/tuproot") ?;
```

