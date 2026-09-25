//! Fixed-depth incremental note tree.
//!
//! This is the only note tree in the workspace: the ledger appends to it and the
//! circuit re-computes the same path with the same Poseidon parameters, so an
//! anchor accepted by consensus is exactly an anchor the circuit can prove
//! against.

use crate::field::{Field, FieldBytes, to_bytes};
use crate::poseidon::{Domain, hash};
use std::sync::OnceLock;
use thiserror::Error;

/// Depth of the note tree; capacity is `2^DEPTH` notes.
pub const DEPTH: usize = 20;

/// A sibling on the path from a leaf to the root, together with the position of
/// the node the sibling is paired with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathNode {
    pub sibling: Field,
    /// True when the node on the path is the *right* child at this level.
    pub is_right: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerklePath {
    pub leaf_index: u64,
    pub nodes: [PathNode; DEPTH],
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum TreeError {
    #[error("the note tree is full")]
    Full,
    #[error("leaf index {0} is not in the tree")]
    UnknownLeaf(u64),
}

/// Precomputed roots of empty subtrees, indexed by level.
fn empty_nodes() -> &'static [Field; DEPTH + 1] {
    static EMPTY: OnceLock<[Field; DEPTH + 1]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut nodes = [hash(Domain::EmptyLeaf, &[]); DEPTH + 1];
        for level in 1..=DEPTH {
            nodes[level] = hash_node(nodes[level - 1], nodes[level - 1]);
        }
        nodes
    })
}

pub fn hash_node(left: Field, right: Field) -> Field {
    hash(Domain::TreeNode, &[left, right])
}

pub fn empty_root() -> Field {
    empty_nodes()[DEPTH]
}

/// An append-only tree that keeps every filled node so that any leaf's path can
/// be produced later. Memory is `O(leaves)`; a production node would page the
/// lower levels to disk.
#[derive(Clone, Debug)]
pub struct NoteTree {
    /// `levels[0]` holds leaves, `levels[DEPTH]` holds the root.
    levels: Vec<Vec<Field>>,
    leaves: u64,
}

impl Default for NoteTree {
    fn default() -> Self {
        Self::new()
    }
}

impl NoteTree {
    pub fn new() -> Self {
        Self {
            levels: vec![Vec::new(); DEPTH + 1],
            leaves: 0,
        }
    }

    pub fn from_leaves(leaves: &[Field]) -> Result<Self, TreeError> {
        let mut tree = Self::new();
        for leaf in leaves {
            tree.append(*leaf)?;
        }
        Ok(tree)
    }

    pub fn len(&self) -> u64 {
        self.leaves
    }

    pub fn is_empty(&self) -> bool {
        self.leaves == 0
    }

    pub fn leaves(&self) -> &[Field] {
        &self.levels[0]
    }

    pub fn leaf(&self, index: u64) -> Option<Field> {
        self.levels[0].get(index as usize).copied()
    }

    pub fn root(&self) -> Field {
        self.node(DEPTH, 0)
    }

    pub fn root_bytes(&self) -> FieldBytes {
        to_bytes(self.root())
    }

    /// Appends a leaf and returns its index.
    pub fn append(&mut self, leaf: Field) -> Result<u64, TreeError> {
        if self.leaves >= 1u64 << DEPTH {
            return Err(TreeError::Full);
        }
        let index = self.leaves;
        self.set(0, index, leaf);
        let mut current = leaf;
        let mut position = index;
        for level in 0..DEPTH {
            let sibling = self.node(level, position ^ 1);
            current = if position.is_multiple_of(2) {
                hash_node(current, sibling)
            } else {
                hash_node(sibling, current)
            };
            position /= 2;
            self.set(level + 1, position, current);
        }
        self.leaves += 1;
        Ok(index)
    }

    /// Authentication path for a leaf against the *current* root.
    pub fn path(&self, leaf_index: u64) -> Result<MerklePath, TreeError> {
        if leaf_index >= self.leaves {
            return Err(TreeError::UnknownLeaf(leaf_index));
        }
        let mut nodes = [PathNode {
            sibling: Field::from(0u64),
            is_right: false,
        }; DEPTH];
        let mut position = leaf_index;
        for (level, node) in nodes.iter_mut().enumerate() {
            *node = PathNode {
                sibling: self.node(level, position ^ 1),
                is_right: !position.is_multiple_of(2),
            };
            position /= 2;
        }
        Ok(MerklePath { leaf_index, nodes })
    }

    fn node(&self, level: usize, index: u64) -> Field {
        self.levels[level]
            .get(index as usize)
            .copied()
            .unwrap_or(empty_nodes()[level])
    }

    fn set(&mut self, level: usize, index: u64, value: Field) {
        let index = index as usize;
        let nodes = &mut self.levels[level];
        if nodes.len() <= index {
            nodes.resize(index + 1, empty_nodes()[level]);
        }
        nodes[index] = value;
    }
}

/// Recomputes a root from a leaf and its path. This is the native mirror of the
/// in-circuit membership check.
pub fn root_from_path(leaf: Field, path: &MerklePath) -> Field {
    path.nodes.iter().fold(leaf, |current, node| {
        if node.is_right {
            hash_node(node.sibling, current)
        } else {
            hash_node(current, node.sibling)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(value: u64) -> Field {
        Field::from(value)
    }

    #[test]
    fn empty_tree_has_the_empty_root() {
        assert_eq!(NoteTree::new().root(), empty_root());
    }

    #[test]
    fn every_leaf_keeps_a_valid_path_as_the_tree_grows() {
        let mut tree = NoteTree::new();
        for value in 0..17u64 {
            tree.append(leaf(value)).unwrap();
        }
        let root = tree.root();
        for value in 0..17u64 {
            let path = tree.path(value).unwrap();
            assert_eq!(root_from_path(leaf(value), &path), root, "leaf {value}");
        }
    }

    #[test]
    fn appending_changes_the_root() {
        let mut tree = NoteTree::new();
        tree.append(leaf(1)).unwrap();
        let first = tree.root();
        tree.append(leaf(2)).unwrap();
        assert_ne!(first, tree.root());
    }

    #[test]
    fn a_wrong_sibling_does_not_reproduce_the_root() {
        let mut tree = NoteTree::new();
        tree.append(leaf(1)).unwrap();
        tree.append(leaf(2)).unwrap();
        let mut path = tree.path(0).unwrap();
        path.nodes[0].sibling = leaf(99);
        assert_ne!(root_from_path(leaf(0), &path), tree.root());
    }

    #[test]
    fn rebuilding_from_leaves_reproduces_the_root() {
        let mut tree = NoteTree::new();
        for value in 0..9u64 {
            tree.append(leaf(value)).unwrap();
        }
        let rebuilt = NoteTree::from_leaves(tree.leaves()).unwrap();
        assert_eq!(rebuilt.root(), tree.root());
    }

    #[test]
    fn unknown_leaves_have_no_path() {
        assert_eq!(NoteTree::new().path(0), Err(TreeError::UnknownLeaf(0)));
    }
}
