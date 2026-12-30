//! Folder collection, ported from the legacy `BaseImporter.processFolder`.

use std::collections::HashMap;

use bitwarden_exporters::ImportingCipher;

use super::is_null_or_whitespace;
use crate::pipeline::ParsedImport;

/// Collects folder paths and cipher-to-folder relationships while a parser walks its input,
/// producing the `folders` / `folder_relationships` fields of [`ParsedImport`].
///
/// Port of `processFolder`; folder order and indices match the legacy importer exactly.
#[derive(Debug, Default)]
pub(crate) struct FolderBuilder {
    folders: Vec<String>,
    folder_relationships: Vec<(usize, usize)>,
    /// Folder name -> index in `folders`, so de-duplication stays O(1) per lookup.
    index: HashMap<String, usize>,
}

impl FolderBuilder {
    /// An empty builder.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Adds `folder_name` and every missing parent folder, and optionally relates a cipher to it.
    ///
    /// - Empty or whitespace-only names are ignored.
    /// - `\` is treated as a path separator (replaced with `/`) and leading `/`s are removed.
    /// - A folder that already exists (exact name match) is not added again.
    /// - When `cipher_index` is `Some`, the pair `(cipher_index, folder_index)` is recorded. Pass
    ///   the index the cipher has (or will have) in [`ParsedImport::ciphers`]; the legacy code used
    ///   `result.ciphers.length`, i.e. the cipher about to be pushed. Pass `None` for folders that
    ///   only hold sub-folders.
    /// - For `a/b/c`, the parents `a/b` and then `a` are added after the folder itself if missing.
    ///
    /// Returns the folder's index, or `None` when the name was ignored.
    pub(crate) fn process_folder(
        &mut self,
        folder_name: &str,
        cipher_index: Option<usize>,
    ) -> Option<usize> {
        if is_null_or_whitespace(Some(folder_name)) {
            return None;
        }

        let replaced = folder_name.replace('\\', "/");
        let name = replaced.trim_start_matches('/');

        let folder_index = match self.index.get(name) {
            Some(&existing) => existing,
            None => self.push(name.to_owned()),
        };

        if let Some(cipher_index) = cipher_index {
            self.folder_relationships.push((cipher_index, folder_index));
        }

        // For a/b/c/d, create a/b/c, a/b and a (in that order).
        let separators: Vec<usize> = name.match_indices('/').map(|(i, _)| i).collect();
        for &end in separators.iter().rev() {
            if let Some(parent) = name.get(..end)
                && !self.index.contains_key(parent)
            {
                self.push(parent.to_owned());
            }
        }

        Some(folder_index)
    }

    /// The folder paths collected so far, in insertion order.
    pub(crate) fn folders(&self) -> &[String] {
        &self.folders
    }

    /// The `(cipher_index, folder_index)` pairs collected so far.
    pub(crate) fn folder_relationships(&self) -> &[(usize, usize)] {
        &self.folder_relationships
    }

    /// Splits the builder into the `folders` and `folder_relationships` fields of
    /// [`ParsedImport`].
    pub(crate) fn into_parts(self) -> (Vec<String>, Vec<(usize, usize)>) {
        (self.folders, self.folder_relationships)
    }

    /// Builds a [`ParsedImport`] from `ciphers` and the collected folders.
    pub(crate) fn into_parsed_import(self, ciphers: Vec<ImportingCipher>) -> ParsedImport {
        let (folders, folder_relationships) = self.into_parts();
        ParsedImport {
            ciphers,
            folders,
            folder_relationships,
        }
    }

    fn push(&mut self, name: String) -> usize {
        let index = self.folders.len();
        self.index.insert(name.clone(), index);
        self.folders.push(name);
        index
    }

    /// A builder that already holds `folders` and `folder_relationships`, for porting the legacy
    /// tests that start from a pre-populated `ImportResult`.
    #[cfg(test)]
    fn with_existing(folders: &[&str], folder_relationships: &[(usize, usize)]) -> Self {
        let mut builder = Self::new();
        for folder in folders {
            builder.push((*folder).to_owned());
        }
        builder.folder_relationships = folder_relationships.to_vec();
        builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(builder: &FolderBuilder) -> Vec<&str> {
        builder.folders().iter().map(String::as_str).collect()
    }

    #[test]
    fn adds_new_folder_and_relationship() {
        let mut builder = FolderBuilder::with_existing(&["ABC"], &[]);
        assert_eq!(builder.process_folder("Folder1", Some(1)), Some(1));

        assert_eq!(names(&builder), vec!["ABC", "Folder1"]);
        assert_eq!(builder.folder_relationships(), &[(1, 1)]);
    }

    #[test]
    fn does_not_add_duplicate_folders_but_adds_relationship() {
        let mut builder = FolderBuilder::with_existing(&["Folder1"], &[]);
        assert_eq!(builder.process_folder("Folder1", Some(1)), Some(0));

        assert_eq!(names(&builder), vec!["Folder1"]);
        assert_eq!(builder.folder_relationships(), &[(1, 0)]);
    }

    #[test]
    fn creates_missing_parents_after_the_folder_without_duplicates() {
        let mut builder = FolderBuilder::with_existing(&["Ancestor/Parent/Child", "Ancestor"], &[]);
        builder.process_folder("Ancestor/Parent/Child/Grandchild/GreatGrandchild", Some(1));

        assert_eq!(
            names(&builder),
            vec![
                "Ancestor/Parent/Child",
                "Ancestor",
                "Ancestor/Parent/Child/Grandchild/GreatGrandchild",
                "Ancestor/Parent/Child/Grandchild",
                "Ancestor/Parent",
            ]
        );
        assert_eq!(builder.folder_relationships(), &[(1, 2)]);
    }

    #[test]
    fn does_not_affect_existing_relationships() {
        let mut builder =
            FolderBuilder::with_existing(&["Parent", "Parent/Child"], &[(1, 1), (2, 1)]);
        builder.process_folder("Parent/Child/Grandchild", Some(3));

        assert_eq!(
            names(&builder),
            vec!["Parent", "Parent/Child", "Parent/Child/Grandchild"]
        );
        assert_eq!(builder.folder_relationships(), &[(1, 1), (2, 1), (3, 2)]);
    }

    #[test]
    fn no_relationship_when_cipher_index_is_none() {
        let mut builder = FolderBuilder::new();
        assert_eq!(builder.process_folder("Folder1", None), Some(0));

        assert_eq!(names(&builder), vec!["Folder1"]);
        assert!(builder.folder_relationships().is_empty());
    }

    #[test]
    fn replaces_backslashes_with_forward_slashes() {
        let mut builder = FolderBuilder::new();
        builder.process_folder("Parent\\Child\\Grandchild", Some(0));

        assert_eq!(
            names(&builder),
            vec!["Parent/Child/Grandchild", "Parent/Child", "Parent"]
        );
    }

    #[test]
    fn trims_leading_slashes() {
        let mut builder = FolderBuilder::new();
        builder.process_folder("\\Parent\\Child", Some(0));
        builder.process_folder("//Parent/Child", Some(1));

        assert_eq!(names(&builder), vec!["Parent/Child", "Parent"]);
        assert_eq!(builder.folder_relationships(), &[(0, 0), (1, 0)]);
    }

    #[test]
    fn ignores_empty_or_whitespace_names() {
        let mut builder = FolderBuilder::new();
        assert_eq!(builder.process_folder("", Some(0)), None);
        assert_eq!(builder.process_folder("  \t\n", Some(0)), None);

        assert!(builder.folders().is_empty());
        assert!(builder.folder_relationships().is_empty());
    }

    #[test]
    fn dedupes_on_exact_name_only() {
        let mut builder = FolderBuilder::new();
        builder.process_folder("Work", Some(0));
        builder.process_folder("work", Some(1));
        builder.process_folder("Work", Some(2));

        assert_eq!(names(&builder), vec!["Work", "work"]);
        assert_eq!(builder.folder_relationships(), &[(0, 0), (1, 1), (2, 0)]);
    }

    #[test]
    fn ordering_across_calls_matches_legacy() {
        let mut builder = FolderBuilder::new();
        builder.process_folder("a/b/c", Some(0));
        builder.process_folder("a/d", Some(1));
        builder.process_folder("a/b", Some(2));
        builder.process_folder("e", None);

        assert_eq!(names(&builder), vec!["a/b/c", "a/b", "a", "a/d", "e"]);
        assert_eq!(builder.folder_relationships(), &[(0, 0), (1, 3), (2, 1)]);
    }

    #[test]
    fn converts_into_parsed_import() {
        let mut builder = FolderBuilder::new();
        builder.process_folder("a/b", Some(0));

        let parsed = builder.into_parsed_import(Vec::new());
        assert!(parsed.ciphers.is_empty());
        assert_eq!(parsed.folders, vec!["a/b".to_owned(), "a".to_owned()]);
        assert_eq!(parsed.folder_relationships, vec![(0, 0)]);
    }
}
