use std::fs;
use std::path::PathBuf;
use tupparser::decode::DirSearcher;
use tupparser::transform::TaskRecipeMode;
use tupparser::TupParser;

struct Project(PathBuf);
impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn final_exports_apply_to_rules_and_installs_across_includes() {
    let root = std::env::temp_dir().join(format!("tuprs-exports-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let _project = Project(root.clone());
    fs::write(root.join("Tupfile.ini"), "").unwrap();
    fs::write(
        root.join("exports.tup"),
        concat!(
            "export LATE = $(BASE)\n",
            "export EARLY := $(BASE)\n",
            "export EARLY+=two words\n",
            "export DEFAULT?=fallback\n",
            "export DEFAULT ?=ignored\n",
            "NAMES := EMPTY MISSING_TEST_NAME\n",
            "export $(NAMES) OTHER\n",
            "export\n",
            "unexport EXCLUDED\n",
        ),
    )
    .unwrap();
    let file = root.join("Tupfile");
    fs::write(root.join("input"), "").unwrap();
    fs::write(
        &file,
        concat!(
            ": input |> echo hello > %o |> out\n",
            "defineinstall test :\n  echo hello\nendinstall\n",
            "BASE := one\n",
            "include exports.tup\n",
            "BASE := changed\n",
            "EMPTY =\n",
            "export EMPTY ?=ignored\n",
            "OTHER := value\n",
            "EXCLUDED := secret\n",
            "not-automatic := hidden\n",
        ),
    )
    .unwrap();
    let mut parser = TupParser::try_new_from(&root, DirSearcher::new_at(&root)).unwrap();
    let parsed = parser.parse(&file).unwrap();
    let env = &parsed.exports;
    assert_eq!(env["LATE"].as_deref(), Some("changed"));
    assert_eq!(env["EARLY"].as_deref(), Some("one two words"));
    assert_eq!(env["DEFAULT"].as_deref(), Some("fallback"));
    assert_eq!(env["EMPTY"].as_deref(), Some(""));
    assert_eq!(env["MISSING_TEST_NAME"].as_deref(), Some(""));
    assert_eq!(env["EXCLUDED"], None);
    assert!(!env.contains_key("not-automatic"));
    assert_eq!(&parsed.install_tasks[0].env, env);
    let rule = parsed.rules.get_rules()[0]
        .get_env_list()
        .get_key_value_pairs();
    assert_eq!(rule["BASE"], "changed");
    assert_eq!(rule["OTHER"], "value");
    assert!(!rule.contains_key("EXCLUDED"));

    fs::write(
        &file,
        "export\nA := a\nexport B C\nB := b\nC := c\nunexport\nunexport C\n",
    )
    .unwrap();
    let parsed = parser.parse(&file).unwrap();
    assert!(!parsed.exports.contains_key("A"));
    assert_eq!(parsed.exports["B"].as_deref(), Some("b"));
    assert_eq!(parsed.exports["C"], None);

    fs::write(&file, "include helper.lua\n").unwrap();
    fs::write(
        root.join("helper.lua"),
        "tup:export('FROM_LUA')\nFROM_LUA = 'lua value'\n",
    )
    .unwrap();
    let parsed = parser.parse(&file).unwrap();
    assert_eq!(parsed.exports["FROM_LUA"].as_deref(), Some("lua value"));

    fs::write(&file, "INVALID := NAME=value\nexport $(INVALID)\n").unwrap();
    assert!(parser.parse(&file).is_err());
}

#[test]
fn shared_install_recipe_expands_macros_in_each_owner() {
    let root = std::env::temp_dir().join(format!("tuprs-install-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let _project = Project(root.clone());
    fs::write(root.join("Tupfile.ini"), "").unwrap();
    fs::write(
        root.join("recipe.tup"),
        concat!(
            "define copies\n@echo start\n-cp $(LIB) bin/\nendef\n",
            "defineinstall copy.libs : ../runtime::libs\n",
            "  $(call copies)\n",
            "  echo \"a b\" && echo c | cat\n",
            "endinstall\n"
        ),
    )
    .unwrap();
    let mut parser = TupParser::try_new_from(&root, DirSearcher::new_at(&root)).unwrap();
    for name in ["first", "second"] {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        let file = dir.join("Tupfile");
        fs::write(&file, format!("LIB = {name}\ninclude ../recipe.tup\n")).unwrap();
        let parsed = parser.parse(&file).unwrap();
        assert_eq!(parsed.install_tasks.len(), 1);
        let task = &parsed.install_tasks[0];
        assert_eq!(task.predecessors, ["../runtime::libs"]);
        assert_eq!(task.commands.len(), 3, "{:?}", task.commands);
        assert!(task.commands[0].quiet);
        assert_eq!(task.commands[1].text, format!("cp {name} bin/"));
        assert!(task.commands[1].ignore_error);
        assert_eq!(task.commands[2].text, "echo \"a b\" && echo c | cat");
        assert_eq!(task.commands[2].line, 7);
    }
}

#[test]
fn direct_install_macro_expands_named_variables_without_binding_positional_references() {
    let root = std::env::temp_dir().join(format!("tuprs-direct-install-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let _project = Project(root.clone());
    fs::write(root.join("Tupfile.ini"), "").unwrap();
    let file = root.join("Tupfile");
    fs::write(
        &file,
        concat!(
            "1 := from_named_map\n",
            "HWE_INSTALL_ROOTDIR := hw/hwe\n",
            "define install_udmrt_config\n",
            "  echo $(HWE_INSTALL_ROOTDIR)/config $1\n",
            "endef\n",
            "definetask install :\n",
            "  $(install_udmrt_config)\n",
            "endtask\n"
        ),
    )
    .unwrap();

    let mut parser = TupParser::try_new_from(&root, DirSearcher::new_at(&root)).unwrap();
    let parsed = parser
        .parse_with_task_mode(&file, TaskRecipeMode::Expanded, &["install".to_owned()])
        .unwrap();
    let mut definitions = parsed.task_definitions("install");
    let recipe = definitions.next().unwrap().get_recipe();
    assert!(definitions.next().is_none());
    assert_eq!(recipe.len(), 1);
    assert_eq!(recipe[0].trim(), "echo hw/hwe/config $1");
}
