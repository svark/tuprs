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
