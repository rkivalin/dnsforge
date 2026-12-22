use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rhai::module_resolvers::FileModuleResolver;
use rhai::{
    Engine, EvalAltResult, GlobalRuntimeState, Module, ModuleResolver, Position, Scope, Shared,
};

use super::MAX_IMPORT_DEPTH;

type Resolved = std::result::Result<Shared<Module>, Box<EvalAltResult>>;

/// The path that the last `import` of a file that isn't there looked for.
///
/// Rhai's error has the path as the script wrote it, whatever its resolver
/// says.
#[derive(Clone, Default)]
pub struct MissingFile(Rc<RefCell<String>>);

impl MissingFile {
    /// Puts the path into `error`, if it is that of the missing file.
    pub fn name_in(&self, mut error: Box<EvalAltResult>) -> Box<EvalAltResult> {
        let mut cause = &mut *error;
        loop {
            match cause {
                EvalAltResult::ErrorInModule(_, inner, _)
                | EvalAltResult::ErrorInFunctionCall(_, _, inner, _) => cause = inner,
                EvalAltResult::ErrorModuleNotFound(path, _) => {
                    path.clone_from(&self.0.borrow());
                    return error;
                }
                _ => return error,
            }
        }
    }
}

/// Resolves the path of an `import` from the folder of the file that the
/// `import` is in, runs each file once, and refuses a file that is still
/// running, as one that imports itself, and one past [`MAX_IMPORT_DEPTH`].
///
/// Rhai's [`FileModuleResolver`] loads the files, but takes a relative path
/// from one folder for all of them, or from the path of the importing file as
/// its own `import` wrote it. Here it gets each path complete, which it then
/// gives to the file as its source.
pub struct ImportResolver {
    files: FileModuleResolver,
    /// The path that each file was first imported by, under its real folder
    /// and its name: `sub/../common.rhai` is `common.rhai`.
    paths: RefCell<HashMap<PathBuf, PathBuf>>,
    /// The files that are running, each imported by the one before it.
    running: RefCell<Vec<String>>,
    missing: MissingFile,
}

impl ImportResolver {
    /// A resolver for the imports of the script `file`, which notes in
    /// `missing` a file that isn't there.
    pub fn new(file: &Path, missing: MissingFile) -> Self {
        let resolver = Self {
            files: FileModuleResolver::new_with_path(""),
            paths: RefCell::default(),
            running: RefCell::default(),
            missing,
        };
        let file = resolver.first_path(file.to_path_buf());
        resolver.running.borrow_mut().push(file);
        resolver
    }

    /// The path of the file that an `import` of `path` in the file `source`
    /// names.
    fn complete(&self, source: Option<&str>, path: &str) -> String {
        let importing = source.and_then(|source| Path::new(source).parent());
        let path = importing.unwrap_or(Path::new("")).join(path);
        self.first_path(self.files.get_file_path(&path.to_string_lossy(), None))
    }

    /// The path that the file at `path` was first named by.
    fn first_path(&self, path: PathBuf) -> String {
        let real = path
            .parent()
            .and_then(|folder| fs::canonicalize(Path::new(".").join(folder)).ok())
            .zip(path.file_name())
            .map(|(folder, name)| folder.join(name));
        let path = match real {
            Some(real) => self.paths.borrow_mut().entry(real).or_insert(path).clone(),
            None => path,
        };
        path.to_string_lossy().into_owned()
    }

    /// Starts an `import` of `path` in the file `source`, and returns the path
    /// of the file that it names, which [`Self::finish`] takes.
    fn start(
        &self,
        source: Option<&str>,
        path: &str,
        position: Position,
    ) -> std::result::Result<String, Box<EvalAltResult>> {
        let path = self.complete(source, path);
        let mut running = self.running.borrow_mut();
        if let Some(first) = running.iter().position(|file| *file == path) {
            let mut files: Vec<&str> = running[first..].iter().map(String::as_str).collect();
            // An import in a function can run when its file has ended.
            files.extend(source.filter(|source| files.last() != Some(source)));
            files.push(&path);
            let message = format!("import cycle: {}", files.join(" -> "));
            return Err(EvalAltResult::ErrorRuntime(message.into(), position).into());
        }
        let file = running.len() + 1;
        if file > MAX_IMPORT_DEPTH {
            let message = format!(
                "import chain too long: {path} is file {file}, and a chain may have \
                 {MAX_IMPORT_DEPTH}"
            );
            return Err(EvalAltResult::ErrorRuntime(message.into(), position).into());
        }
        running.push(path.clone());
        Ok(path)
    }

    /// Ends the `import` of the file `path`, and notes it as missing if
    /// `resolved` says that it is.
    fn finish(&self, path: String, resolved: Resolved) -> Resolved {
        self.running.borrow_mut().pop();
        if let Err(error) = &resolved
            && matches!(**error, EvalAltResult::ErrorModuleNotFound(..))
        {
            self.missing.0.replace(path);
        }
        resolved
    }
}

impl ModuleResolver for ImportResolver {
    fn resolve(
        &self,
        engine: &Engine,
        source: Option<&str>,
        path: &str,
        position: Position,
    ) -> Resolved {
        let path = self.start(source, path, position)?;
        let resolved = self.files.resolve(engine, None, &path, position);
        self.finish(path, resolved)
    }

    // An import that runs in the state of the script counts towards its limits.
    fn resolve_raw(
        &self,
        engine: &Engine,
        global: &mut GlobalRuntimeState,
        scope: &mut Scope,
        path: &str,
        position: Position,
    ) -> Resolved {
        let path = self.start(global.source(), path, position)?;
        let resolved = self
            .files
            .resolve_raw(engine, global, scope, &path, position);
        self.finish(path, resolved)
    }
}
