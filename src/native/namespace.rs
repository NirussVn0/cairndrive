use std::collections::{BTreeMap, HashSet};
use std::io;

use serde::{Deserialize, Deserializer, Serialize};

pub(crate) const ROOT_INODE: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileReference {
    pub(crate) id: String,
    pub(crate) revision: String,
    pub(crate) size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum NodeKind {
    Directory,
    File(FileReference),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Node {
    pub(crate) inode: u64,
    pub(crate) parent: u64,
    pub(crate) name: String,
    pub(crate) kind: NodeKind,
}

// A sequence, rather than a map, makes duplicate inode IDs detectable on decode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Namespace {
    next_inode: u64,
    #[serde(serialize_with = "serialize_nodes")]
    nodes: BTreeMap<u64, Node>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    next_inode: u64,
    nodes: Vec<Node>,
}

// Checkpoints are always validated at the serde boundary, regardless of caller.
impl<'de> Deserialize<'de> for Namespace {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let checkpoint = Checkpoint::deserialize(deserializer)?;
        let mut nodes = BTreeMap::new();
        for node in checkpoint.nodes {
            if nodes.insert(node.inode, node).is_some() {
                return Err(D::Error::custom("duplicate inode"));
            }
        }
        let namespace = Self {
            next_inode: checkpoint.next_inode,
            nodes,
        };
        namespace.validate().map_err(D::Error::custom)?;
        Ok(namespace)
    }
}

impl Namespace {
    pub(crate) fn new() -> Self {
        let root = Node {
            inode: ROOT_INODE,
            parent: ROOT_INODE,
            name: String::new(),
            kind: NodeKind::Directory,
        };
        Self {
            next_inode: ROOT_INODE + 1,
            nodes: [(ROOT_INODE, root)].into_iter().collect(),
        }
    }

    pub(crate) fn get(&self, inode: u64) -> Option<&Node> {
        self.nodes.get(&inode)
    }

    pub(crate) fn lookup(&self, parent: u64, name: &str) -> Option<&Node> {
        self.nodes
            .values()
            .find(|node| node.inode != ROOT_INODE && node.parent == parent && node.name == name)
    }

    pub(crate) fn children(&self, parent: u64) -> impl Iterator<Item = &Node> {
        self.nodes
            .values()
            .filter(move |node| node.inode != ROOT_INODE && node.parent == parent)
    }

    pub(crate) fn insert_directory(&mut self, parent: u64, name: &str) -> io::Result<u64> {
        self.insert(parent, name, NodeKind::Directory)
    }

    pub(crate) fn insert_file(
        &mut self,
        parent: u64,
        name: &str,
        reference: FileReference,
    ) -> io::Result<u64> {
        self.insert(parent, name, NodeKind::File(reference))
    }

    fn insert(&mut self, parent: u64, name: &str, kind: NodeKind) -> io::Result<u64> {
        self.directory(parent)?;
        valid_name(name)?;
        if self.lookup(parent, name).is_some() {
            return Err(errno(libc::EEXIST));
        }
        if let NodeKind::File(reference) = &kind {
            if reference.id.is_empty() || reference.revision.is_empty() {
                return Err(errno(libc::EINVAL));
            }
        }
        let inode = self.next_inode;
        let next = inode.checked_add(1).ok_or_else(|| errno(libc::ENOSPC))?;
        self.nodes.insert(
            inode,
            Node {
                inode,
                parent,
                name: name.to_owned(),
                kind,
            },
        );
        self.next_inode = next;
        Ok(inode)
    }

    pub(crate) fn rename(
        &mut self,
        parent: u64,
        name: &str,
        target_parent: u64,
        target: &str,
        no_replace: bool,
    ) -> io::Result<()> {
        self.directory(parent)?;
        self.directory(target_parent)?;
        valid_name(name)?;
        valid_name(target)?;
        let source = self
            .lookup(parent, name)
            .ok_or_else(|| errno(libc::ENOENT))?;
        let source_inode = source.inode;
        let source_is_dir = matches!(source.kind, NodeKind::Directory);
        if parent == target_parent && name == target {
            return Ok(());
        }
        if source_is_dir {
            let mut ancestor = target_parent;
            loop {
                if ancestor == source_inode {
                    return Err(errno(libc::EINVAL));
                }
                if ancestor == ROOT_INODE {
                    break;
                }
                ancestor = self.nodes[&ancestor].parent;
            }
        }
        let replaced = self.lookup(target_parent, target);
        if let Some(node) = replaced {
            if no_replace {
                return Err(errno(libc::EEXIST));
            }
            let target_is_dir = matches!(node.kind, NodeKind::Directory);
            if source_is_dir && !target_is_dir {
                return Err(errno(libc::ENOTDIR));
            }
            if !source_is_dir && target_is_dir {
                return Err(errno(libc::EISDIR));
            }
            if target_is_dir && self.children(node.inode).next().is_some() {
                return Err(errno(libc::ENOTEMPTY));
            }
        }
        let replaced_inode = replaced.map(|node| node.inode);
        if let Some(inode) = replaced_inode {
            self.nodes.remove(&inode);
        }
        let source = self
            .nodes
            .get_mut(&source_inode)
            .expect("source was present");
        source.parent = target_parent;
        source.name = target.to_owned();
        Ok(())
    }

    pub(crate) fn rmdir(&mut self, parent: u64, name: &str) -> io::Result<()> {
        self.directory(parent)?;
        valid_name(name)?;
        let node = self
            .lookup(parent, name)
            .ok_or_else(|| errno(libc::ENOENT))?;
        if !matches!(node.kind, NodeKind::Directory) {
            return Err(errno(libc::ENOTDIR));
        }
        if self.children(node.inode).next().is_some() {
            return Err(errno(libc::ENOTEMPTY));
        }
        let inode = node.inode;
        self.nodes.remove(&inode);
        Ok(())
    }

    fn directory(&self, inode: u64) -> io::Result<()> {
        match self.nodes.get(&inode) {
            None => Err(errno(libc::ENOENT)),
            Some(Node {
                kind: NodeKind::Directory,
                ..
            }) => Ok(()),
            Some(_) => Err(errno(libc::ENOTDIR)),
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        let root = self.nodes.get(&ROOT_INODE).ok_or("missing root")?;
        if root.inode != ROOT_INODE
            || root.parent != ROOT_INODE
            || !root.name.is_empty()
            || !matches!(root.kind, NodeKind::Directory)
        {
            return Err("invalid root");
        }
        if self.next_inode <= *self.nodes.keys().next_back().unwrap_or(&0) {
            return Err("invalid next inode");
        }
        let mut names = HashSet::new();
        for node in self.nodes.values() {
            if node.inode == ROOT_INODE {
                continue;
            }
            if node.inode == 0 || valid_name(&node.name).is_err() {
                return Err("invalid node");
            }
            if !names.insert((node.parent, node.name.as_str())) {
                return Err("duplicate name");
            }
            if let NodeKind::File(reference) = &node.kind {
                if reference.id.is_empty() || reference.revision.is_empty() {
                    return Err("invalid file reference");
                }
            }
            let mut current = node.parent;
            let mut visited = HashSet::new();
            loop {
                if !visited.insert(current) {
                    return Err("cycle");
                }
                let parent = self.nodes.get(&current).ok_or("missing parent")?;
                if !matches!(parent.kind, NodeKind::Directory) {
                    return Err("parent is not a directory");
                }
                if current == ROOT_INODE {
                    break;
                }
                current = parent.parent;
            }
        }
        Ok(())
    }
}

fn serialize_nodes<S: serde::Serializer>(
    nodes: &BTreeMap<u64, Node>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(nodes.values())
}

fn valid_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        Err(errno(libc::EINVAL))
    } else {
        Ok(())
    }
}
fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn file() -> FileReference {
        FileReference {
            id: "id".into(),
            revision: "revision".into(),
            size: 3,
        }
    }
    fn error(result: io::Result<()>, code: i32) {
        assert_eq!(result.unwrap_err().raw_os_error(), Some(code));
    }

    #[test]
    fn rename_moves_and_replaces_without_changing_inode() {
        let mut ns = Namespace::new();
        let dir = ns.insert_directory(1, "dir").unwrap();
        let inode = ns.insert_file(1, "a", file()).unwrap();
        ns.rename(1, "a", 1, "b", false).unwrap();
        ns.insert_file(dir, "c", file()).unwrap();
        ns.rename(1, "b", dir, "c", false).unwrap();
        assert_eq!(ns.lookup(dir, "c").unwrap().inode, inode);
        assert!(ns.lookup(1, "b").is_none());
        ns.rename(dir, "c", dir, "c", true).unwrap();
        assert_eq!(ns.lookup(dir, "c").unwrap().inode, inode);
    }

    #[test]
    fn directory_replacement_requires_empty_destination() {
        let mut ns = Namespace::new();
        let source = ns.insert_directory(1, "source").unwrap();
        let destination = ns.insert_directory(1, "destination").unwrap();
        ns.insert_file(destination, "child", file()).unwrap();
        let original = ns.clone();
        error(
            ns.rename(1, "source", 1, "destination", false),
            libc::ENOTEMPTY,
        );
        assert_eq!(ns, original);
        ns.rename(1, "destination", 1, "moved", false).unwrap();
        ns.insert_directory(1, "destination").unwrap();
        ns.rename(1, "source", 1, "destination", false).unwrap();
        assert_eq!(ns.lookup(1, "destination").unwrap().inode, source);
    }

    #[test]
    fn failed_mutations_leave_namespace_unchanged() {
        let mut ns = Namespace::new();
        let dir = ns.insert_directory(1, "dir").unwrap();
        let child = ns.insert_directory(dir, "child").unwrap();
        ns.insert_file(1, "file", file()).unwrap();
        let original = ns.clone();
        error(ns.rename(1, "file", 1, "dir", true), libc::EEXIST);
        error(ns.rename(1, "dir", child, "x", false), libc::EINVAL);
        error(ns.rename(1, "dir", 1, "file", false), libc::ENOTDIR);
        error(ns.rename(1, "file", 1, "dir", false), libc::EISDIR);
        error(ns.rmdir(1, "dir"), libc::ENOTEMPTY);
        error(ns.rmdir(1, "file"), libc::ENOTDIR);
        assert_eq!(ns, original);
        ns.rmdir(dir, "child").unwrap();
        ns.rmdir(1, "dir").unwrap();
        assert!(ns.get(dir).is_none());
    }

    #[test]
    fn checkpoints_round_trip_and_reject_invalid_trees() {
        let mut ns = Namespace::new();
        let dir = ns.insert_directory(1, "dir").unwrap();
        ns.insert_file(dir, "file", file()).unwrap();
        let encoded = serde_json::to_value(&ns).unwrap();
        assert_eq!(
            serde_json::from_value::<Namespace>(encoded.clone()).unwrap(),
            ns
        );
        let mut variants = Vec::new();
        let mut v = encoded.clone();
        v["nodes"][0]["kind"] = json!({"File": {"id":"x", "revision":"r", "size":0}});
        variants.push(v);
        let mut v = encoded.clone();
        v["nodes"]
            .as_array_mut()
            .unwrap()
            .push(encoded["nodes"][1].clone());
        variants.push(v);
        let mut v = encoded.clone();
        v["nodes"][2]["parent"] = json!(99);
        variants.push(v);
        let mut v = encoded.clone();
        v["nodes"][1]["parent"] = json!(2);
        variants.push(v);
        let mut v = encoded.clone();
        v["nodes"][2]["parent"] = json!(3);
        variants.push(v);
        let mut v = encoded.clone();
        v["nodes"][2]["parent"] = json!(1);
        v["nodes"][2]["name"] = json!("dir");
        variants.push(v);
        let mut v = encoded.clone();
        v["next_inode"] = json!(2);
        variants.push(v);
        for value in variants {
            assert!(serde_json::from_value::<Namespace>(value).is_err());
        }
    }
}
