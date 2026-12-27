//! The three words people are told a tunnel's level in (decision 11 of docs/PRIVATE-CLIENT.md):
//!
//! | word        | who reaches it                                                              |
//! |-------------|-----------------------------------------------------------------------------|
//! | `public`    | anyone with the address                                                     |
//! | `protected` | people it's shared with, after signing in: a website, SSH or a desktop      |
//! | `private`   | people it's shared with, only through `magicpipes up`                       |
//!
//! The wire keeps its own words (`public`, `private`, `client_only` in [`Visibility`]): an older
//! peer reads them unchanged. Only what people and scripts are shown uses these, from [`Level::of`],
//! in the CLI's `--json`, the API's tunnel JSON and the pages.

use crate::proto::{Kind, Visibility};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Public,
    Protected,
    Private,
}

impl Level {
    /// The word for a tunnel of `kind` stored at `visibility`, `up_only` when it is reached only
    /// through `magicpipes up` (on a private name, or a website, an SSH machine or a desktop kept
    /// `client_only`). A port has no
    /// sign-in of its own, so a port that isn't public is reached only through `up` too.
    pub fn of(kind: Kind, visibility: Visibility, up_only: bool) -> Level {
        match visibility {
            _ if up_only => Level::Private,
            Visibility::ClientOnly => Level::Private,
            Visibility::Public => Level::Public,
            Visibility::Private if kind.has_port() => Level::Private,
            Visibility::Private => Level::Protected,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Public => "public",
            Level::Protected => "protected",
            Level::Private => "private",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_at_every_level_has_its_word() {
        use Kind::*;
        use Visibility::{ClientOnly, Private, Public};
        let kinds = [Http, Tcp, Udp, Ssh, Rdp, Vnc];
        for kind in kinds {
            let signs_in = !kind.has_port();
            assert_eq!(Level::of(kind, Public, false), Level::Public, "{kind:?}");
            // Public on a private name can't be stored, but if it were, it still isn't public.
            assert_eq!(Level::of(kind, Public, true), Level::Private, "{kind:?}");
            let shared = if signs_in { Level::Protected } else { Level::Private };
            assert_eq!(Level::of(kind, Private, false), shared, "{kind:?}");
            assert_eq!(Level::of(kind, Private, true), Level::Private, "{kind:?}");
            assert_eq!(Level::of(kind, ClientOnly, false), Level::Private, "{kind:?}");
            assert_eq!(Level::of(kind, ClientOnly, true), Level::Private, "{kind:?}");
        }
        let words: Vec<&str> = [Level::Public, Level::Protected, Level::Private].iter().map(|l| l.as_str()).collect();
        assert_eq!(words, ["public", "protected", "private"]);
    }
}
