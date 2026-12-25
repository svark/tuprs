//! Crate for parsing a tupfile and thereafter de-globbing and decoding variables in a Tupfile
#![warn(missing_docs)]
#[cfg(test)]
extern crate env_logger;
extern crate hashbrown;
extern crate log;
extern crate mlua;
#[macro_use]
extern crate nom;
extern crate alloc;
extern crate core;
extern crate crossbeam_channel;
extern crate nom_language;
extern crate nom_locate;
extern crate nonempty;
extern crate parking_lot;
extern crate regex;
extern crate thiserror;
extern crate tupcompat;
extern crate tuppaths;
extern crate walkdir;

pub use buffers::EnvDescriptor;
pub use buffers::GeneratedFiles;
pub use buffers::RuleDescriptor;
pub use buffers::RuleRefDescriptor;
pub use buffers::TaskDescriptor;
pub use decode::ResolvedLink;
use log::warn;
pub use transform::locate_file;
pub use transform::ParsedTupfile;
pub use transform::ReadWriteBufferObjects;
pub use transform::ResolvedRules;
pub use transform::TupParser;
pub use tuppaths::descs::BinDescriptor;
pub use tuppaths::descs::GlobPathDescriptor;
pub use tuppaths::descs::GroupPathDescriptor;
pub use tuppaths::descs::PathDescriptor;
pub use tuppaths::descs::PathSym;
pub use tuppaths::descs::RelativeDirEntry;
pub use tuppaths::descs::TupPathDescriptor;

pub mod buffers;
pub mod decode;
pub mod errors;
/// Parser for tupfiles
pub mod parser;
pub mod ruleio;
mod scriptloader;
pub mod statements;
pub mod transform;
pub mod writer;

/// Rule flag that checks whether declared output files are present after execution.
pub const OUTPUT_PRESENCE_FLAG: char = 'p';

/// Rule flag for commands deferred until the regular build succeeds.
pub const INSTALL_FLAG: char = 'i';

#[test]
fn test_parse() {
    use crate::buffers::PathBuffers;
    use nom_locate::LocatedSpan;
    use statements::LocatedStatement;
    use transform::*;
    type Span<'a> = LocatedSpan<&'a [u8]>;
    use env_logger;
    let _ = env_logger::try_init();
    use decode::*;
    use statements::Loc;
    use std::path::Path;
    let mut bo = BufferObjects::new(Path::new("."));
    let mut dir_searcher = DirSearcher::new();
    let tup_desc = bo.add_tup(Path::new("./Tupfile"));
    let rule1 = parser::parse_rule(Span::new(b": file.txt |> type %f|>"))
        .unwrap()
        .1
        .statement;
    use crate::statements::*;
    let mut file = std::fs::File::create("file.txt").expect("cannot open file");
    use buffers::BufferObjects;
    use std::io::Write;
    file.write_all("-".as_bytes()).expect("file write error");
    let mut dir = DirSearcher::new();
    use crate::buffers::OutputHolder;
    let mut output_holder = OutputHolder::new();
    let (decodedrule1, _outs) = LocatedStatement::new(rule1, Loc::new(0, 0, 0))
        .resolve_paths(&tup_desc, &mut dir, &mut output_holder, &mut bo, &vec![])
        .unwrap();
    if let Some(deglobbed_link) = decodedrule1.get_resolved_links().first() {
        let rf = bo.get_rule(&deglobbed_link.get_rule_desc());
        let mut rule_exp = String::new();
        rule_exp.push_str("type file.txt");
        assert_eq!(rf.get_formula().cat(), rule_exp);
    }
    let mut d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/tuptest");

    // test
    let stmt = parser::parse_statement(Span::new(
        b"SOURCES := $(foreach suffix,*.cxx *.c, $(wildcard a/$(suffix)))\n",
    ))
    .unwrap()
    .1;
    let mut m = ParseState::new_at(d.join("Tupfile").as_path());
    //use transform::Subst;
    let path_searcher = DirSearcher::new();
    let stmt = stmt.subst(&mut m, &path_searcher).expect("subst failure");
    let stmt2 = parser::parse_statement(Span::new(b"SOURCES := t1.cxx t2.c\n"))
        .unwrap()
        .1;
    let mut m = ParseState::default();

    let stmt2 = stmt2.subst(&mut m, &path_searcher).expect("subst falure");

    assert_eq!(stmt, stmt2);
    // assert_eq!(deglob(&prog[0]).len(), 18);

    let stmts = parser::parse_statements_until_eof(Span::new(
        b"CXX_FLAGS := -W3\nCXX_FLAGS \
         := $(subst -W3,-W4 -wd4100 -wd4324 -wd4127 -wd4244 -wd4505,$(CXX_FLAGS))\n",
    ))
    .expect("parse failure");
    let mut m = ParseState::new_at(Path::new("."));
    let stmts = m.to_statements_in_file(stmts);
    stmts.subst(&mut m, &path_searcher).expect("subst failure");
    assert_eq!(
        m.expr_map.get("CXX_FLAGS").unwrap().cat(),
        "-W4 -wd4100 -wd4324 -wd4127 -wd4244 -wd4505"
    );

    let stmts = vec![
        parser::parse_statements_until_eof(Span::new(b"task{setup}:\n-echo hi\nendtask\n"))
            .unwrap()
            .first()
            .unwrap()
            .clone(),
        parser::parse_statements_until_eof(Span::new(
            b"task{process}: &task{setup}\n\techo processing...\nendtask\n",
        ))
        .unwrap()
        .first()
        .unwrap()
        .clone(),
    ];
    //use crate::transform::Subst;
    let stmts = m.to_statements_in_file(stmts);
    let stmts = stmts.subst(&mut m, &path_searcher).expect("subst failure");
    let write_guard = m.path_buffers;
    let mut output_holder = OutputHolder::new();
    stmts
        .resolve_paths(
            &tup_desc,
            &mut dir_searcher,
            &mut output_holder,
            write_guard.as_ref(),
            &vec![],
        )
        .expect("resolve failure");
}

#[test]
fn tup_root_abs_stays_fixed_across_includes() {
    use crate::buffers::{BufferObjects, PathBuffers};
    use crate::statements::Cat;
    use crate::transform::ParseState;
    use std::path::Path;
    use std::sync::Arc;

    let root = std::env::current_dir()
        .unwrap()
        .join("workspace with spaces");
    let buffers = Arc::new(BufferObjects::new(&root));
    let file = buffers.add_tup(Path::new("hwdesktop/module/Tupfile"));
    let rules = buffers.add_tup(Path::new("TupRules.tup"));
    let mut state = ParseState::new(&Default::default(), file, Default::default(), buffers);
    let expected = root.to_string_lossy();
    assert_eq!(state.expr_map["TUP_ROOT_ABS"].cat(), expected);
    assert!(state.push_tup(&rules).unwrap());
    assert_eq!(state.expr_map["TUP_ROOT_ABS"].cat(), expected);
    state.pop_tup().unwrap();
    assert_eq!(state.expr_map["TUP_ROOT_ABS"].cat(), expected);
}

#[test]
fn tup_root_abs_expands_in_a_make_assignment() {
    use crate::decode::DirSearcher;
    use crate::parser::{parse_statements_until_eof, Span};
    use crate::statements::Cat;
    use crate::transform::ParseState;

    let root = std::env::current_dir().unwrap();
    let mut state = ParseState::new_at(root.join("Tupfile"));
    let source = b"HW_ROOTDIR := $(TUP_ROOT_ABS)/hwdesktop\n";
    let statements = parse_statements_until_eof(Span::new(source)).unwrap();
    let statements = state.to_statements_in_file(statements);
    statements.subst(&mut state, &DirSearcher::new()).unwrap();
    assert_eq!(
        state.expr_map["HW_ROOTDIR"].cat(),
        format!("{}/hwdesktop", root.display())
    );
}

#[test]
fn conditional_assignment_preserves_an_explicitly_empty_variable() {
    use crate::parser::{parse_statements_until_eof, Span};
    use crate::transform::testing::subst_statements;
    use std::path::Path;

    let source = b"SOURCES := \nSOURCES ?= fallback.cpp\nUNSET ?= default.cpp\n";
    let statements = parse_statements_until_eof(Span::new(source)).unwrap();
    let (_, vars) = subst_statements(Path::new("Tupfile"), statements).unwrap();
    assert_eq!(vars.get("SOURCES").unwrap().join(" "), "");
    assert_eq!(vars.get_func("SOURCES"), None);
    assert_eq!(vars.get_func("UNSET").as_deref(), Some("default.cpp"));
}

#[test]
fn eager_assignment_keeps_lazy_evaluation_local() {
    use crate::decode::DirSearcher;
    use crate::parser::{parse_statements_until_eof, Span};
    use crate::statements::Cat;
    use crate::transform::ParseState;
    use std::path::Path;

    let source = b"SOURCE := first\n\
        DEFERRED = $(SOURCE)\n\
        SNAPSHOT := $(DEFERRED)\n\
        SOURCE := second\n\
        OBSERVED := $(DEFERRED)\n";
    let mut state = ParseState::new_at(Path::new("./Tupfile"));
    let statements = parse_statements_until_eof(Span::new(source)).unwrap();
    let statements = state.to_statements_in_file(statements);
    statements.subst(&mut state, &DirSearcher::new()).unwrap();
    assert_eq!(state.expr_map["SNAPSHOT"].cat(), "first");
    assert_eq!(state.expr_map["OBSERVED"].cat(), "second");
    assert!(state.func_map.contains_key("DEFERRED"));
}

#[test]
fn or_returns_first_nonempty_argument_without_evaluating_the_rest() {
    use crate::decode::DirSearcher;
    use crate::parser::{parse_statements_until_eof, Span};
    use crate::statements::Cat;
    use crate::transform::ParseState;
    use std::path::Path;

    let source = b"or := variable\n\
        HOST := $(or $(MISSING),$(or build host,fallback),$(error unexpected evaluation))\n\
        EMPTY := $(or $(MISSING),,$(ALSO_MISSING))\n\
        VARIABLE := $(or)\n\
        define choose\n\
        $(or $(1),$(2))\n\
        endef\n\
        CALLED := $(eval $(call choose,,call fallback))\n";
    let statements = parse_statements_until_eof(Span::new(source)).unwrap();
    let mut serialized = String::new();
    for statement in &statements {
        crate::writer::write_statement(&mut serialized, statement, 0).unwrap();
    }
    let statements = parse_statements_until_eof(Span::new(serialized.as_bytes())).unwrap();
    let mut state = ParseState::new_at(Path::new("./Tupfile"));
    let statements = state.to_statements_in_file(statements);
    statements.subst(&mut state, &DirSearcher::new()).unwrap();
    assert_eq!(state.expr_map["HOST"].cat(), "build host");
    assert_eq!(state.expr_map["EMPTY"].cat(), "");
    assert_eq!(state.expr_map["VARIABLE"].cat(), "variable");
    assert_eq!(state.expr_map["CALLED"].cat(), "call fallback");
}

//#[test]
/*fn parse_x() {
    use env_logger;
    let _ = env_logger::try_init();
    let root = "c:/ws/nxt/HmMshgNxt";
    std::env::set_current_dir(root).unwrap();
    let mut parser = TupParser::<crate::decode::DirSearcher>::try_new_from(
        root,
        crate::decode::DirSearcher::new(),
    )
    .unwrap();
    let _arts = parser
        .parse("hwdesktop/hm/dgfi/Tupfile")
        .map_err(|e| {
            eprintln!("{:?}", e.to_string());
            e
        })
        .unwrap();
    let defaul_path_desc = PathDescriptor::default();
    log::warn!("default: {:?}", defaul_path_desc);
    for l in _arts.rules.get_resolved_links() {
        let ss = l.get_sources();
        for s in ss {
            let p = s.get_resolved_path_desc().unwrap_or(&defaul_path_desc);
            log::warn!("{}", p.get_path_ref());
        }
    }
    //assert_eq!(arts.get_resolved_links().len(), 375);
} */
