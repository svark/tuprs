use std::path::PathBuf;

use crossbeam_channel::unbounded;
use tupparser::decode::{DirSearcher, OutputHandler};
use tupparser::transform::ResolvedRules;
use tupparser::{ParsedTupfile, TupParser};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("luainclude")
}

fn parser() -> TupParser<DirSearcher> {
    let root = root();
    TupParser::try_new_from(&root, DirSearcher::new_at(&root)).unwrap()
}

fn targets(rules: &ResolvedRules) -> Vec<String> {
    rules
        .get_resolved_links()
        .iter()
        .map(|rule| {
            rule.get_targets()
                .map(|path| path.get_path_ref().to_string().replace('\\', "/"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn resolve_file(file: &str) -> ParsedTupfile {
    resolve_file_with(&mut parser(), file)
}

fn resolve_file_with(parser: &mut TupParser<DirSearcher>, file: &str) -> ParsedTupfile {
    let (sender, receiver) = unbounded();
    let path = file
        .split('\\')
        .fold(root(), |path, component| path.join(component));
    parser.parse_tupfile(path, sender).unwrap();
    parser
        .process_raw_statements(receiver.recv().unwrap())
        .unwrap()
}

#[test]
fn lua_include_preserves_variables_rules_and_outputs() {
    let mut parser = parser();
    let parsed = resolve_file_with(&mut parser, "a\\Tupfile");
    let buffers = parser.read_write_buffers();
    let rules = &parsed.rules;
    let outputs = &parsed.outputs;
    assert_eq!(
        targets(rules),
        [
            "a/before.txt",
            "a/a-lua.txt",
            "a/a-lua-next.txt",
            "a/changed-lazy.txt",
        ]
    );
    assert_eq!(outputs.get_output_files().len(), 4);
    assert_eq!(outputs.get_groups().values().next().unwrap().len(), 1);
    assert_eq!(outputs.get_bins().values().next().unwrap().len(), 1);
    let links = rules.get_resolved_links();
    for link in &links[..3] {
        assert_eq!(buffers.get_rule(link.get_rule_desc()).get_flags(), "p");
    }
    assert!(buffers
        .get_rule(links[3].get_rule_desc())
        .get_flags()
        .is_empty());
    let exclusions = links[1].get_excluded_targets();
    assert_eq!(exclusions.len(), 1);
    assert_eq!(
        exclusions[0].get_file_name().to_string(),
        "^a-optional[.]exp$"
    );
    assert!(links[2].get_rule_desc().to_string().contains("echo a "));
    assert!(links[3]
        .get_rule_desc()
        .to_string()
        .contains("echo returned first changed "));
    assert!(!links[3].has_unresolved_inputs());
    assert!(links[3]
        .get_sources()
        .next()
        .unwrap()
        .get_resolved_path_desc()
        .unwrap()
        .get_path_ref()
        .to_string()
        .ends_with("a-lua-next.txt"));
    assert!(parsed
        .get_tupfiles_read()
        .iter()
        .any(|path| path.get_path_ref().to_string().ends_with("helper.lua")));
    assert!(links.iter().all(|rule| rule
        .get_tupfiles_read()
        .iter()
        .any(|path| path.get_path_ref().to_string().ends_with("helper.lua"))));
}

#[test]
fn lua_include_works_in_parallel_channel_pipeline() {
    let parser = parser();
    let (sender, receiver) = unbounded();
    let results = std::thread::scope(|scope| {
        for directory in ["a", "b"] {
            let mut parser = parser.clone();
            let sender = sender.clone();
            scope.spawn(move || {
                parser
                    .parse_tupfile(root().join(directory).join("Tupfile"), sender)
                    .unwrap()
            });
        }
        drop(sender);
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let parser = parser.clone();
                let receiver = receiver.clone();
                scope.spawn(move || {
                    parser
                        .process_raw_statements(receiver.recv().unwrap())
                        .unwrap()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    for parsed in results {
        let targets = targets(&parsed.rules);
        let directory = if targets[0].starts_with("a/") {
            "a"
        } else {
            "b"
        };
        assert_eq!(targets[1], format!("{directory}/{directory}-lua.txt"));
        assert_eq!(targets.len(), 4);
        assert_eq!(parsed.outputs.get_output_files().len(), 4);
    }
}

#[test]
fn include_rules_accepts_lua() {
    let parsed = resolve_file("rules\\child\\Tupfile");
    assert_eq!(
        targets(&parsed.rules),
        ["rules/child/rules.txt", "rules/child/final.txt"]
    );
    assert!(!parsed.rules.get_resolved_links()[1].has_unresolved_inputs());
}

#[test]
fn nested_lua_includes_restore_context_after_errors() {
    let parsed = resolve_file("nested\\Tupfile");
    let rules = &parsed.rules;
    assert_eq!(
        targets(rules),
        ["nested/inner.txt", "nested/outer.txt", "nested/final.txt",]
    );
    assert!(!rules.get_resolved_links()[1].has_unresolved_inputs());
    assert!(!rules.get_resolved_links()[2].has_unresolved_inputs());
    let final_command = rules.get_resolved_links()[2].get_rule_desc().to_string();
    assert!(!final_command.contains("scripts"));
    for file in ["outer.lua", "inner.lua", "broken.lua"] {
        assert!(parsed
            .get_tupfiles_read()
            .iter()
            .any(|path| path.get_path_ref().to_string().ends_with(file)));
    }
}

#[test]
fn invalid_lua_include_returns_an_error() {
    let mut parser = parser();
    let (sender, receiver) = unbounded();
    parser
        .parse_tupfile(root().join("errors").join("Tupfile"), sender)
        .unwrap();
    let error = parser
        .process_raw_statements(receiver.recv().unwrap())
        .unwrap_err()
        .to_string();
    assert!(error.contains("broken.lua"), "{error}");
    assert!(error.contains("syntax error"), "{error}");
}

#[test]
fn lua_include_dependencies_survive_without_rules() {
    let parsed = resolve_file("only_vars\\Tupfile");
    assert!(parsed.rules.is_empty());
    assert!(parsed
        .get_tupfiles_read()
        .iter()
        .any(|path| path.get_path_ref().to_string().ends_with("variables.lua")));
}

#[test]
fn standalone_lua_tracks_automatically_included_rules() {
    let parsed = parser()
        .parse(root().join("rules").join("child").join("Tupfile.lua"))
        .unwrap();
    assert_eq!(
        targets(&parsed.rules),
        ["rules/child/rules.txt", "rules/child/standalone.txt"]
    );
    assert!(parsed
        .get_tupfiles_read()
        .iter()
        .any(|path| path.get_path_ref().to_string().ends_with("Tuprules.lua")));
}
