//! The package's pages and components for the application's frontend. They come with the crate, so `cargo update`
//! brings the pages that belong to the handlers; `laravel authentication:ui` writes them into the application, where
//! Vite builds them with its own pages.
//!
//! The pages are built from the application's shadcn/ui components, which shadcn puts at `@/components/ui/<name>` in
//! every application, so they look like the rest of it. The command checks they are there before it writes anything.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use laravel::ErrorContext as _;
use laravel::config::Section;
use laravel::config::app::App;
use laravel::console::{Console, command};

use crate::account::said;
#[cfg(feature = "passkeys")]
use crate::passkeys;
#[cfg(feature = "passkeys")]
use crate::security::PasskeyLinks;
use crate::{AuthenticationUser, magic_link, passwords, registration, sessions, two_factor};

/// A page of the account: kept encrypted in the browser's history, so the back button after signing out shows none of
/// it, and kept in no cache (OWASP ASVS 14.3.2). Its props can hold a secret, such as recovery codes.
pub(crate) fn of_the_account(page: laravel::inertia::Page) -> laravel::inertia::Page {
    page.encrypt_history(true).with_header("cache-control", "no-store")
}

/// Where the package's pages lead, for its handlers that know no user type: `#[laravel::auth::page(..)]` marks only
/// handlers without generic parameters. The provider registers it for the application's users.
#[derive(Debug, Clone, Copy)]
pub struct Links {
    login: Link,
    forgot_password: Link,
    reset_password: Link,
    register: Link,
    confirm_registration: Link,
    challenge: Link,
    magic_link: Link,
    redeem_magic_link: Link,
    #[cfg(feature = "passkeys")]
    login_passkey: Passkey,
    #[cfg(feature = "passkeys")]
    challenge_passkey: Passkey,
}

type Link = fn() -> laravel::Result<String>;

#[cfg(feature = "passkeys")]
type Passkey = fn() -> laravel::Result<PasskeyLinks>;

impl Links {
    pub(crate) fn of<U: AuthenticationUser>() -> Self {
        Self {
            login: || laravel::url::route(sessions::store::<U>, ()),
            forgot_password: || laravel::url::route(passwords::store::<U>, ()),
            reset_password: || laravel::url::route(passwords::update::<U>, ()),
            register: || laravel::url::route(registration::store::<U>, ()),
            confirm_registration: || laravel::url::route(registration::update::<U>, ()),
            challenge: || laravel::url::route(two_factor::challenge::store::<U>, ()),
            magic_link: || laravel::url::route(magic_link::store::<U>, ()),
            redeem_magic_link: || laravel::url::route(magic_link::update::<U>, ()),
            #[cfg(feature = "passkeys")]
            login_passkey: || {
                Ok(PasskeyLinks::new(
                    laravel::url::route(passkeys::sign_in::create, ())?,
                    laravel::url::route(passkeys::sign_in::store::<U>, ())?,
                ))
            },
            #[cfg(feature = "passkeys")]
            challenge_passkey: || {
                Ok(PasskeyLinks::new(
                    laravel::url::route(passkeys::sign_in::challenge_options::<U>, ())?,
                    laravel::url::route(passkeys::sign_in::challenge::<U>, ())?,
                ))
            },
        }
    }

    pub(crate) fn login(&self) -> laravel::Result<String> {
        (self.login)()
    }

    pub(crate) fn forgot_password(&self) -> laravel::Result<String> {
        (self.forgot_password)()
    }

    pub(crate) fn reset_password(&self) -> laravel::Result<String> {
        (self.reset_password)()
    }

    pub(crate) fn register(&self) -> laravel::Result<String> {
        (self.register)()
    }

    pub(crate) fn confirm_registration(&self) -> laravel::Result<String> {
        (self.confirm_registration)()
    }

    pub(crate) fn challenge(&self) -> laravel::Result<String> {
        (self.challenge)()
    }

    pub(crate) fn magic_link(&self) -> laravel::Result<String> {
        (self.magic_link)()
    }

    pub(crate) fn redeem_magic_link(&self) -> laravel::Result<String> {
        (self.redeem_magic_link)()
    }

    #[cfg(feature = "passkeys")]
    pub(crate) fn login_passkey(&self) -> laravel::Result<PasskeyLinks> {
        (self.login_passkey)()
    }

    #[cfg(feature = "passkeys")]
    pub(crate) fn challenge_passkey(&self) -> laravel::Result<PasskeyLinks> {
        (self.challenge_passkey)()
    }
}

/// The folders under `resources/js` that belong to the package.
const FOLDERS: [&str; 2] = ["pages/vendor/authentication", "vendor/authentication"];

macro_rules! ui_file {
    ($path:literal) => {
        ($path, include_str!(concat!("../resources/js/", $path)))
    };
}

/// Every file the package writes, by its path under `resources/js`, the same in this repository and in the
/// application. A test checks the list against the folders.
const FILES: [(&str, &str); 25] = [
    ui_file!("pages/vendor/authentication/ConfirmRegistration.tsx"),
    ui_file!("pages/vendor/authentication/ForgotPassword.tsx"),
    ui_file!("pages/vendor/authentication/Login.tsx"),
    ui_file!("pages/vendor/authentication/MagicLink.tsx"),
    ui_file!("pages/vendor/authentication/NewRecoveryCode.tsx"),
    ui_file!("pages/vendor/authentication/Register.tsx"),
    ui_file!("pages/vendor/authentication/ResetPassword.tsx"),
    ui_file!("pages/vendor/authentication/Security.tsx"),
    ui_file!("pages/vendor/authentication/SecurityLog.tsx"),
    ui_file!("pages/vendor/authentication/TwoFactorChallenge.tsx"),
    ui_file!("pages/vendor/authentication/admin/SecurityLog.tsx"),
    ui_file!("pages/vendor/authentication/admin/Settings.tsx"),
    ui_file!("vendor/authentication/components/ConfirmAccess.tsx"),
    ui_file!("vendor/authentication/components/Devices.tsx"),
    ui_file!("vendor/authentication/components/EventTable.tsx"),
    ui_file!("vendor/authentication/components/Passkeys.tsx"),
    ui_file!("vendor/authentication/components/RecoveryCodes.tsx"),
    ui_file!("vendor/authentication/components/SixDigitCode.tsx"),
    ui_file!("vendor/authentication/components/TwoFactor.tsx"),
    ui_file!("vendor/authentication/fragment.ts"),
    ui_file!("vendor/authentication/frame.tsx"),
    ui_file!("vendor/authentication/i18n.ts"),
    ui_file!("vendor/authentication/passkey.ts"),
    ui_file!("vendor/authentication/toasts.ts"),
    ui_file!("vendor/authentication/ui.tsx"),
];

const COMMAND: &str = "laravel authentication:ui";

/// How every file the command wrote begins, whichever version wrote it. The command replaces and removes only these.
const HEADER: &str = "// Generated by laravel-rust-authentication ";

/// Where an application's shadcn/ui components are imported from, and where they lie below `resources/js`.
const SHADCN_IMPORT: &str = "'@/components/ui/";
const SHADCN_FOLDER: &str = "components/ui";

/// The shadcn/ui components the files import, by name, as `npx shadcn add` takes them.
fn shadcn_components() -> BTreeSet<&'static str> {
    FILES
        .iter()
        .flat_map(|(_, contents)| contents.split(SHADCN_IMPORT).skip(1))
        .filter_map(|rest| rest.split_once('\''))
        .map(|(name, _)| name)
        .collect()
}

/// A file as the application gets it: with a first line that says where it comes from.
fn written(contents: &str) -> String {
    format!(
        "{HEADER}{}. Run `{COMMAND}` after updating it; don't edit this file.\n{contents}",
        env!("CARGO_PKG_VERSION"),
    )
}

/// Write the package's pages into `resources/js`, replacing what an earlier version wrote there.
///
/// Writes nothing while a shadcn/ui component the pages use is missing, or while a file of the application's own or
/// a symbolic link is where a page goes, and says what to do.
#[command("authentication:ui")]
pub async fn write(app: Section<App>, console: &mut Console) -> laravel::Result<u8> {
    let root = app.resource_path("js");

    let missing: Vec<&str> = shadcn_components()
        .into_iter()
        .filter(|name| !root.join(SHADCN_FOLDER).join(format!("{name}.tsx")).exists())
        .collect();
    if !missing.is_empty() {
        let (names, command) = (missing.join(", "), missing.join(" "));
        console.error(said(
            format!(
                "Die Seiten von laravel-rust-authentication brauchen diese shadcn/ui-Komponenten in \
                 resources/js/{SHADCN_FOLDER}: {names}. Füge sie mit `npx shadcn@latest add {command}` hinzu und führe \
                 `{COMMAND}` dann noch einmal aus."
            ),
            format!(
                "The pages of laravel-rust-authentication need these shadcn/ui components in resources/js/{SHADCN_FOLDER}: \
                 {names}. Add them with `npx shadcn@latest add {command}`, then run `{COMMAND}` again."
            ),
        ));
        return Ok(1);
    }

    let in_the_way = in_the_way(&root)?;
    if !in_the_way.is_empty() {
        let paths: Vec<String> = in_the_way
            .iter()
            .map(|(path, reason)| format!("{} ({})", path.display(), reason.reason()))
            .collect();
        let paths = paths.join(", ");
        console.error(said(
            format!(
                "laravel-rust-authentication ersetzt nichts, was nicht von ihm stammt: {paths}. Verschiebe oder lösche \
                 es und führe `{COMMAND}` dann noch einmal aus."
            ),
            format!(
                "laravel-rust-authentication doesn't replace what isn't its own: {paths}. Move or delete it, then run \
                 `{COMMAND}` again."
            ),
        ));
        return Ok(1);
    }

    for (path, contents) in FILES {
        let target = root.join(path);
        write_file(&target, &written(contents)).with_context(|| format!("can't write {}", target.display()))?;
    }
    for folder in FOLDERS {
        let folder = root.join(folder);
        for file in left_over(&folder)? {
            fs::remove_file(&file).with_context(|| format!("can't remove {}", file.display()))?;
            remove_emptied_folders(&file, &folder).with_context(|| format!("can't tidy {}", folder.display()))?;
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    console.success(said(
        format!(
            "Die Seiten von laravel-rust-authentication {version} liegen in resources/js/{}.",
            FOLDERS.join(" und resources/js/"),
        ),
        format!(
            "The pages of laravel-rust-authentication {version} are in resources/js/{}.",
            FOLDERS.join(" and resources/js/"),
        ),
    ));

    Ok(0)
}

/// Why a path keeps the command from writing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum InTheWay {
    SymbolicLink,
    FolderWhereAFileGoes,
    NotWrittenByTheCommand,
    FileWhereAFolderGoes,
    TemporaryFile,
}

impl InTheWay {
    fn reason(self) -> String {
        match self {
            Self::SymbolicLink => said(
                "ein symbolischer Link, durch den der Befehl nicht schreibt",
                "a symbolic link, which the command doesn't write through",
            ),
            Self::FolderWhereAFileGoes => said(
                "ein Ordner, wo der Befehl eine Datei schreibt",
                "a folder where the command writes a file",
            ),
            Self::NotWrittenByTheCommand => said(
                "beginnt nicht mit der Zeile, die sagt, dass der Befehl sie geschrieben hat",
                "doesn't start with the line that says the command wrote it",
            ),
            Self::FileWhereAFolderGoes => said(
                "eine Datei, wo der Befehl einen Ordner braucht",
                "a file where the command needs a folder",
            ),
            Self::TemporaryFile => said(
                "wo der Befehl beim Schreiben eine Datei ablegt: von einem abgebrochenen Lauf übrig, oder deine",
                "where the command puts a file while writing it: left from an interrupted run, or yours",
            ),
        }
    }
}

/// The paths below `root` that keep the command from writing, and why: a file of the application's own where a page
/// or its temporary file goes, or a symbolic link on the way to one, which could lead the writing elsewhere.
fn in_the_way(root: &Path) -> laravel::Result<Vec<(PathBuf, InTheWay)>> {
    let mut found = Vec::new();
    for (path, _) in FILES {
        let target = root.join(path);
        let mut on_the_way = root.to_path_buf();
        for component in Path::new(path).components() {
            on_the_way.push(component);
            let Some(metadata) = metadata(&on_the_way)? else { break };
            let reason = if metadata.is_symlink() {
                Some(InTheWay::SymbolicLink)
            } else if on_the_way == target && metadata.is_dir() {
                Some(InTheWay::FolderWhereAFileGoes)
            } else if on_the_way == target {
                (!written_by_the_command(&target)).then_some(InTheWay::NotWrittenByTheCommand)
            } else {
                (!metadata.is_dir()).then_some(InTheWay::FileWhereAFolderGoes)
            };
            if let Some(reason) = reason {
                found.push((on_the_way.clone(), reason));
                break;
            }
        }
        let temporary = temporary(&target);
        if let Some(metadata) = metadata(&temporary)? {
            let reason = if metadata.is_symlink() {
                InTheWay::SymbolicLink
            } else {
                InTheWay::TemporaryFile
            };
            found.push((temporary, reason));
        }
    }
    found.sort();
    found.dedup();

    Ok(found)
}

fn metadata(path: &Path) -> laravel::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("can't read {}", path.display())),
    }
}

fn written_by_the_command(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|contents| contents.starts_with(HEADER))
}

/// Where [`write_file`] puts a file before it replaces `path`.
fn temporary(path: &Path) -> PathBuf {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".authentication-tmp");
    temporary.into()
}

/// Replace a file in one step, so Vite never sees it half written. The temporary file must not exist yet, so neither
/// a file nor a symbolic link there is written to.
fn write_file(path: &Path, contents: &str) -> io::Result<()> {
    if fs::read_to_string(path).is_ok_and(|current| current == contents) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = temporary(path);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?
        .write_all(contents.as_bytes())?;
    fs::rename(&temporary, path)
}

/// The files an earlier version wrote into `folder` that this one doesn't: plain files with the header. Symbolic links
/// are never followed.
fn left_over(folder: &Path) -> laravel::Result<Vec<PathBuf>> {
    let files = plain_files_in(folder).with_context(|| format!("can't read {}", folder.display()))?;

    Ok(files
        .into_iter()
        .filter(|file| !FILES.iter().any(|(path, _)| file.ends_with(path)) && written_by_the_command(file))
        .collect())
}

/// The plain files below `folder`, through its folders but not through symbolic links.
fn plain_files_in(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            files.extend(plain_files_in(&entry.path())?);
        } else if file_type.is_file() {
            files.push(entry.path());
        }
    }

    Ok(files)
}

/// Remove the folders that removing `file` left empty, up to `root`; empty folders of the application's own stay.
fn remove_emptied_folders(file: &Path, root: &Path) -> io::Result<()> {
    for folder in file.ancestors().skip(1).take_while(|folder| *folder != root) {
        if fs::read_dir(folder)?.next().is_some() {
            break;
        }
        fs::remove_dir(folder)?;
    }

    Ok(())
}

/// Fails the test when the application's copy of the pages, in `resources_js`, isn't the one of this version.
///
/// Call it in a test of the application, so `cargo update` turns the suite red until `laravel authentication:ui` ran.
///
/// ```ignore
/// #[test]
/// fn the_pages_of_the_packages_are_current() {
///     laravel_rust_authentication::assert_ui_current("resources/js");
/// }
/// ```
///
/// # Panics
///
/// When a file is missing, differs, or doesn't belong to the package.
pub fn assert_ui_current(resources_js: impl AsRef<Path>) {
    let root = resources_js.as_ref();
    let mut outdated: Vec<String> = FILES
        .iter()
        .filter(|(path, contents)| fs::read_to_string(root.join(path)).ok() != Some(written(contents)))
        .map(|(path, _)| (*path).to_owned())
        .collect();
    for folder in FOLDERS {
        outdated.extend(
            files_in(&root.join(folder), folder)
                .into_iter()
                .filter(|path| !FILES.iter().any(|(file, _)| file == path)),
        );
    }

    assert!(
        outdated.is_empty(),
        "The pages of laravel-rust-authentication in {} aren't the ones of version {}: {}. Run `{COMMAND}`.",
        root.display(),
        env!("CARGO_PKG_VERSION"),
        outdated.join(", "),
    );
}

/// The files below `folder`, by their path under `resources/js` (`prefix` is `folder`'s).
fn files_in(folder: &Path, prefix: &str) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();

    entries
        .flat_map(|entry| {
            let path = format!("{prefix}/{}", entry.file_name().to_string_lossy());
            if entry.path().is_dir() {
                files_in(&entry.path(), &path)
            } else {
                vec![path]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_every_file_of_the_package_folders() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/js");
        let mut on_disk: Vec<String> = FOLDERS
            .iter()
            .flat_map(|folder| files_in(&root.join(folder), folder))
            .collect();
        on_disk.sort();
        let listed: Vec<&str> = FILES.iter().map(|(path, _)| *path).collect();

        assert_eq!(on_disk, listed);
    }

    #[test]
    fn the_pages_need_the_shadcn_components_they_import() {
        assert_eq!(
            shadcn_components().into_iter().collect::<Vec<_>>(),
            [
                "alert",
                "badge",
                "button",
                "checkbox",
                "field",
                "input",
                "input-otp",
                "label",
                "radio-group",
                "switch"
            ]
        );
    }
}
