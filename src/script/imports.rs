use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rhai::module_resolvers::FileModuleResolver;
use rhai::{
    Engine, EvalAltResult, GlobalRuntimeState, Module, ModuleResolver, Position, Scope, Shared,
};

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
/// `import` is in, at any depth, and runs each file once.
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
    missing: MissingFile,
}

impl ImportResolver {
    /// A resolver that notes in `missing` a file that isn't there.
    pub fn new(missing: MissingFile) -> Self {
        Self {
            files: FileModuleResolver::new_with_path(""),
            paths: RefCell::default(),
            missing,
        }
    }

    /// The path of the file that an `import` of `path` in the file `source`
    /// names.
    fn complete(&self, source: Option<&str>, path: &str) -> String {
        let importing = source.and_then(|source| Path::new(source).parent());
        let path = importing.unwrap_or(Path::new("")).join(path);
        let path = self.files.get_file_path(&path.to_string_lossy(), None);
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

    /// Notes `path` as missing if `resolved` says that it is.
    fn note(&self, path: String, resolved: Resolved) -> Resolved {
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
        let path = self.complete(source, path);
        let resolved = self.files.resolve(engine, None, &path, position);
        self.note(path, resolved)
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
        let path = self.complete(global.source(), path);
        let resolved = self
            .files
            .resolve_raw(engine, global, scope, &path, position);
        self.note(path, resolved)
    }
}
