/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Verification of signatures with SLH-DSA (FIPS 205), which rely on nothing
//! but hashes. The variables have the names of the standard.

use shake::digest::{ExtendableOutput, Update, XofReader};

use crate::bytes::{sha256, sha512};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Hash {
    Sha2,
    Shake,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Parameters {
    hash: Hash,
    /// The length of a node in bytes.
    n: usize,
    /// The number of layers and the height of the trees within each.
    d: usize,
    height: usize,
    /// The height and the number of the trees that sign the message.
    a: usize,
    k: usize,
}

const WOTS_HASH: u32 = 0;
const WOTS_KEY: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

/// Where a hash belongs to: layer, tree (3 words), type and three more words.
#[derive(Clone, Copy, Default)]
struct Address([u32; 8]);

impl Address {
    fn of_type(self, kind: u32, key_pair: u32) -> Self {
        let mut words = self.0;
        words[4..].copy_from_slice(&[kind, key_pair, 0, 0]);
        Self(words)
    }

    fn at(self, second: u32, third: u32) -> Self {
        let mut words = self.0;
        (words[6], words[7]) = (second, third);
        Self(words)
    }

    fn bytes(self) -> Vec<u8> {
        self.0.iter().flat_map(|word| word.to_be_bytes()).collect()
    }
}

pub fn shake256(parts: &[&[u8]], length: usize) -> Vec<u8> {
    let mut shake = shake::Shake256::default();
    parts.iter().for_each(|part| shake.update(part));
    let mut out = vec![0; length];
    shake.finalize_xof().read(&mut out);
    out
}

fn shake128(message: &[u8], length: usize) -> Vec<u8> {
    let mut shake = shake::Shake128::default();
    shake.update(message);
    let mut out = vec![0; length];
    shake.finalize_xof().read(&mut out);
    out
}

/// The number in the lowest `bits` of the bytes.
fn low_bits(bytes: &[u8], bits: usize) -> u64 {
    let number = bytes.iter().fold(0, |number, byte| number << 8 | u64::from(*byte));
    if bits < 64 { number & ((1 << bits) - 1) } else { number }
}

/// What all hashes of a signature have in common.
struct Verifier<'a> {
    parameters: Parameters,
    seed: &'a [u8],
}

impl Verifier<'_> {
    /// The hash of one or more nodes.
    fn hash(&self, address: Address, nodes: &[u8]) -> Vec<u8> {
        let n = self.parameters.n;
        let address = address.bytes();
        if self.parameters.hash == Hash::Shake {
            return shake256(&[self.seed, &address, nodes], n);
        }
        let address = [&address[3..4], &address[8..16], &address[19..]].concat();
        // The larger parameters only use the shorter hash for single nodes.
        let is_long = n > 16 && nodes.len() > n;
        let padding = vec![0; if is_long { 128 } else { 64 } - n];
        let input = [self.seed, &padding, &address, nodes].concat();
        let mut hash = if is_long { sha512(&input) } else { sha256(&input) };
        hash.truncate(n);
        hash
    }

    /// The root above a leaf. `offset` is the number of leaves left of its tree.
    fn climb(&self, address: Address, mut node: Vec<u8>, leaf: u32, offset: u32, path: &[u8]) -> Vec<u8> {
        for (level, sibling) in (0u32..).zip(path.chunks(self.parameters.n)) {
            let nodes = if leaf >> level & 1 == 0 { [&node, sibling].concat() } else { [sibling, &node].concat() };
            node = self.hash(address.at(level + 1, (offset + leaf) >> (level + 1)), &nodes);
        }
        node
    }

    /// The key of a few-time signature of the message digest.
    fn fors(&self, address: Address, key_pair: u32, digest: &[u8], signature: &[u8]) -> Vec<u8> {
        let Parameters { n, a, .. } = self.parameters;
        let tree = address.of_type(FORS_TREE, key_pair);
        let roots: Vec<u8> = (0u32..).zip(signature.chunks((a + 1) * n)).flat_map(|(index, part)| {
            let start = index as usize * a;
            let leaf = (start..start + a).fold(0, |leaf, bit| leaf << 1 | u32::from(digest[bit / 8] >> (7 - bit % 8) & 1));
            let offset = index << a;
            let node = self.hash(tree.at(0, offset + leaf), &part[..n]);
            self.climb(tree, node, leaf, offset, &part[n..])
        }).collect();
        self.hash(address.of_type(FORS_ROOTS, key_pair), &roots)
    }

    /// The root of a tree, one of whose leaves signs the node.
    fn tree(&self, address: Address, leaf: u32, node: &[u8], signature: &[u8]) -> Vec<u8> {
        let n = self.parameters.n;
        let mut digits: Vec<u32> = node.iter().flat_map(|byte| [byte >> 4, byte & 15]).map(u32::from).collect();
        let checksum: u32 = digits.iter().map(|digit| 15 - digit).sum();
        digits.extend([checksum >> 8, checksum >> 4 & 15, checksum & 15]);
        let (chains, path) = signature.split_at(digits.len() * n);
        let chain = address.of_type(WOTS_HASH, leaf);
        let ends: Vec<u8> = (0u32..).zip(digits).zip(chains.chunks(n)).flat_map(|((index, digit), start)| {
            (digit..15).fold(start.to_vec(), |value, step| self.hash(chain.at(index, step), &value))
        }).collect();
        let key = self.hash(address.of_type(WOTS_KEY, leaf), &ends);
        self.climb(address.of_type(TREE, 0), key, leaf, 0, path)
    }
}

impl Parameters {
    /// By a name like `sha2-128s`.
    pub fn from_name(name: &str) -> Option<Self> {
        let (hash, size) = name.split_once('-')?;
        let hash = match hash { "sha2" => Hash::Sha2, "shake" => Hash::Shake, _ => return None };
        let (n, d, height, a, k) = match size {
            "128s" => (16, 7, 9, 12, 14),
            "128f" => (16, 22, 3, 6, 33),
            "192s" => (24, 7, 9, 14, 17),
            "192f" => (24, 22, 3, 8, 33),
            "256s" => (32, 8, 8, 14, 22),
            "256f" => (32, 17, 4, 9, 35),
            _ => return None,
        };
        Some(Self { hash, n, d, height, a, k })
    }

    pub fn public_key_size(self) -> usize {
        2 * self.n
    }

    /// Verifies the signature of a message, which was hashed before with a
    /// hash of its own when it is `prehashed`. There is no context.
    pub fn verify(self, message: &[u8], signature: &[u8], key: &[u8], prehashed: bool) -> bool {
        let Self { hash, n, d, height, a, k } = self;
        let layer = (2 * n + 3 + height) * n;
        if key.len() != 2 * n || signature.len() != n + k * (a + 1) * n + d * layer {
            return false;
        }
        let digest;
        let message = if prehashed {
            let (id, hashed) = match (hash, n) {
                (Hash::Sha2, 16) => (1, sha256(message)),
                (Hash::Sha2, _) => (3, sha512(message)),
                (Hash::Shake, 16) => (11, shake128(message, 32)),
                (Hash::Shake, _) => (12, shake256(&[message], 64)),
            };
            digest = [&[1, 0, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, id], &hashed[..]].concat();
            &digest
        } else {
            digest = [&[0, 0], message].concat();
            &digest
        };

        let (seed, root) = key.split_at(n);
        let (random, rest) = signature.split_at(n);
        let (fors, layers) = rest.split_at(k * (a + 1) * n);
        let (tree_bits, leaf_bits) = ((d - 1) * height, height);
        let ends = [(k * a).div_ceil(8), tree_bits.div_ceil(8), leaf_bits.div_ceil(8)];
        let length = ends.iter().sum();
        let selected = match hash {
            Hash::Shake => shake256(&[random, seed, root, message], length),
            Hash::Sha2 => {
                let hash = if n == 16 { sha256 } else { sha512 };
                let inner = hash(&[random, seed, root, message].concat());
                (0u32..3).flat_map(|counter| hash(&[random, seed, &inner, &counter.to_be_bytes()].concat())).take(length).collect()
            }
        };
        let (digest, indices) = selected.split_at(ends[0]);
        let (tree, leaf) = indices.split_at(ends[1]);
        let mut tree = low_bits(tree, tree_bits);
        let mut leaf = low_bits(leaf, leaf_bits) as u32;

        let verifier = Verifier { parameters: self, seed };
        let address = |layer: u32, tree: u64| Address([layer, 0, (tree >> 32) as u32, tree as u32, 0, 0, 0, 0]);
        let mut node = verifier.fors(address(0, tree), leaf, digest, fors);
        for (index, part) in (0u32..).zip(layers.chunks(layer)) {
            node = verifier.tree(address(index, tree), leaf, &node, part);
            leaf = low_bits(&tree.to_be_bytes(), height) as u32;
            tree >>= height;
        }
        node == root
    }
}
