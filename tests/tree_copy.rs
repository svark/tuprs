use std::fs;
use std::path::PathBuf;
use tupparser::decode::DirSearcher;
use tupparser::{PathDescriptor, TupParser};

struct Project(PathBuf);

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn tree_copy_mirrors_source_files_relative_to_the_tupfile() {
    let root = std::env::temp_dir().join(format!("tuprs-tree-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let _project = Project(root.clone());
    fs::write(root.join("Tupfile.ini"), "").unwrap();
    let dir = root.join("package");
    fs::create_dir_all(dir.join("src/icons/empty")).unwrap();
    fs::create_dir_all(dir.join("dest")).unwrap();
    fs::write(dir.join("src/icons/logo.png"), "").unwrap();
    fs::write(dir.join("src/.hidden"), "").unwrap();
    fs::write(dir.join("dest/stale"), "").unwrap();
    let tupfile = dir.join("Tupfile");
    let parse = |rules: &str| {
        fs::write(&tupfile, rules).unwrap();
        TupParser::try_new_from(&root, DirSearcher::new_at(&root))
            .unwrap()
            .parse(&tupfile)
    };
    let parsed = parse(concat!(
        ": src/.hidden |> generate %o |> src/generated/data\n",
        ": $(tree src/) |> copy src dest |> $(tree dest)\n",
        ": dest/icons/logo.png |> use %f |> result\n",
    ))
    .unwrap();
    let path = |p: &PathDescriptor| p.get_path_ref().to_string().replace('\\', "/");
    let rules = parsed.rules.get_resolved_links();
    assert_eq!(rules.len(), 3);
    let copy = &rules[1];
    assert_eq!(
        copy.get_targets().map(path).collect::<Vec<_>>(),
        [
            "package/dest/.hidden",
            "package/dest/generated/data",
            "package/dest/icons/logo.png",
        ]
    );
    assert!(!rules[2].has_unresolved_inputs());
    assert_eq!(
        parsed
            .rules
            .get_globs_read()
            .iter()
            .map(path)
            .collect::<Vec<_>>(),
        ["package/src/**/*"]
    );

    for rule in [
        ": $(tree src) |> copy |> dest\n",
        ": src/.hidden |> copy |> $(tree dest)\n",
        ": foreach $(tree src) |> copy |> $(tree dest)\n",
        ": $(tree src) |> copy |> $(tree src/child)\n",
        ": $(tree missing) |> copy |> $(tree dest)\n",
    ] {
        assert!(parse(rule).is_err(), "{rule}");
    }
}
