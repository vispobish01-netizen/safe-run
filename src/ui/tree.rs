use crate::diff::{ChangeKind, FileChange};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".cache",
    "dist",
    "build",
];

const MAX_TREE_NODES: usize = 8_000;

/// One flattened row rendered in the Project Tree explorer.
#[derive(Debug, Clone)]
pub(crate) struct TreeEntry {
    pub rel_path: PathBuf,
    pub name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub collapsed: bool,
    pub change_idx: Option<usize>,
    pub has_changed_descendant: bool,
}

#[derive(Default)]
struct Node {
    is_dir: bool,
    change_idx: Option<usize>,
    has_changed_descendant: bool,
    children: BTreeMap<String, Node>,
}

/// Builds a fast, flattened project tree combining the host workspace with all
/// sandbox mutations (including newly added and deleted entries).
pub(crate) fn build_project_tree(
    target_dir: &Path,
    changes: &[FileChange],
    hide_ignored: bool,
    collapsed: &HashSet<PathBuf>,
    filter_query: &str,
) -> Vec<TreeEntry> {
    let mut root = Node {
        is_dir: true,
        ..Node::default()
    };

    let mut visited = 0usize;
    scan_host(target_dir, Path::new(""), &mut root, &mut visited);

    let change_map: HashMap<&Path, usize> = changes
        .iter()
        .enumerate()
        .filter(|(_, c)| !hide_ignored || !c.is_ignored)
        .map(|(i, c)| (c.rel_path.as_path(), i))
        .collect();

    for (idx, ch) in changes.iter().enumerate() {
        if hide_ignored && ch.is_ignored {
            continue;
        }
        insert_change(&mut root, &ch.rel_path, ch.is_dir, ch.kind, idx);
    }

    // Mark parent directories that contain any modified descendant.
    propagate_changed_flags(&mut root, &change_map, Path::new(""));

    let needle = filter_query.trim().to_ascii_lowercase();
    let mut flat = Vec::new();
    flatten(&root, Path::new(""), 0, collapsed, &needle, &mut flat);
    flat
}

fn scan_host(target_dir: &Path, rel: &Path, node: &mut Node, visited: &mut usize) {
    if *visited >= MAX_TREE_NODES {
        return;
    }
    let Ok(entries) = fs::read_dir(target_dir.join(rel)) else {
        return;
    };

    for entry in entries.flatten() {
        if *visited >= MAX_TREE_NODES {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let is_dir = meta.is_dir();
        if is_dir && IGNORED_DIRS.contains(&name.as_str()) {
            continue;
        }

        *visited += 1;
        let child = node.children.entry(name.clone()).or_default();
        child.is_dir = is_dir;
        if is_dir {
            scan_host(target_dir, &rel.join(&name), child, visited);
        }
    }
}

fn insert_change(root: &mut Node, rel_path: &Path, is_dir: bool, kind: ChangeKind, idx: usize) {
    let comps: Vec<String> = rel_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if comps.is_empty() {
        return;
    }

    let mut cur = root;
    for (i, comp) in comps.iter().enumerate() {
        let last = i + 1 == comps.len();
        cur = cur.children.entry(comp.clone()).or_default();
        if last {
            if kind == ChangeKind::TypeChanged {
                cur.is_dir = is_dir;
                if !is_dir {
                    cur.children.clear();
                }
            } else {
                cur.is_dir = cur.is_dir || is_dir;
            }
            cur.change_idx = Some(idx);
        } else {
            cur.is_dir = true;
        }
    }
}

fn propagate_changed_flags(
    node: &mut Node,
    change_map: &HashMap<&Path, usize>,
    rel: &Path,
) -> bool {
    if node.change_idx.is_none()
        && let Some(&idx) = change_map.get(rel)
    {
        node.change_idx = Some(idx);
    }

    let mut any_child = false;
    for (name, child) in &mut node.children {
        if propagate_changed_flags(child, change_map, &rel.join(name)) {
            any_child = true;
        }
    }
    node.has_changed_descendant = any_child;
    node.change_idx.is_some() || any_child
}

fn flatten(
    node: &Node,
    rel: &Path,
    depth: usize,
    collapsed: &HashSet<PathBuf>,
    needle: &str,
    out: &mut Vec<TreeEntry>,
) {
    // Directories first, then files, each sorted alphabetically.
    let mut keys: Vec<&String> = node.children.keys().collect();
    keys.sort_by(|a, b| {
        let na = &node.children[*a];
        let nb = &node.children[*b];
        nb.is_dir.cmp(&na.is_dir).then_with(|| a.cmp(b))
    });

    for name in keys {
        let child = &node.children[name];
        let child_rel = rel.join(name);
        let is_collapsed = child.is_dir && needle.is_empty() && collapsed.contains(&child_rel);

        if !needle.is_empty() {
            let self_match = child_rel
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains(needle);
            if !self_match && !subtree_matches(child, &child_rel, needle) {
                continue;
            }
        }

        out.push(TreeEntry {
            rel_path: child_rel.clone(),
            name: name.clone(),
            depth,
            is_dir: child.is_dir,
            collapsed: is_collapsed,
            change_idx: child.change_idx,
            has_changed_descendant: child.has_changed_descendant,
        });

        if child.is_dir && !is_collapsed {
            flatten(child, &child_rel, depth + 1, collapsed, needle, out);
        }
    }
}

fn subtree_matches(node: &Node, rel: &Path, needle: &str) -> bool {
    for (name, child) in &node.children {
        let p = rel.join(name);
        if p.to_string_lossy().to_ascii_lowercase().contains(needle)
            || (child.is_dir && subtree_matches(child, &p, needle))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::RiskLevel;

    #[test]
    fn type_changed_dir_to_file_clears_old_children_in_project_tree() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("swap")).unwrap();
        fs::write(dir.path().join("swap/old_child.txt"), "x").unwrap();

        let changes = vec![FileChange {
            rel_path: "swap".into(),
            kind: ChangeKind::TypeChanged,
            is_dir: false,
            is_ignored: false,
            is_deferred_exec: false,
            risk: RiskLevel::High,
            risk_reason: "type replaced",
            lines_added: 1,
            lines_removed: 0,
            size_delta: 5,
        }];

        let tree = build_project_tree(dir.path(), &changes, true, &HashSet::new(), "");
        let swap = tree.iter().find(|e| e.name == "swap").expect("swap node");
        assert!(!swap.is_dir, "type-changed dir->file must render as file");
        assert!(
            !tree.iter().any(|e| e.name == "old_child.txt"),
            "old dir children must be cleared"
        );
    }
}
